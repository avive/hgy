//! Verifies `[watch].acknowledge_no_owner_floor = true` for watch-only user-owned `hooks.toml`
//! configs running without a root-owned `/etc/hgy/hooks.toml` or OS passwd-home floor (Option B
//! no-root container setup):
//! 1. Watch-only Layer 4 config without `acknowledge_no_owner_floor = true` still emits the
//!    no-trusted-owner-floor warning on `hgy watch --once` and `hgy hook-test` (naming the
//!    `acknowledge_no_owner_floor = true` opt-in).
//! 2. Watch-only Layer 4 config with `[watch].acknowledge_no_owner_floor = true` stays quiet on
//!    `hgy watch --once`, `hgy hook-test`, and unrelated errors (`INVALID_INPUT`).
//! 3. `LOCAL_POLICY_BLOCKED` (`hgy account delete`) STILL attaches `"hooks_floor_warning"` even
//!    when `[watch].acknowledge_no_owner_floor = true` is set.
//! 4. `[devices].allow` / `[account].allow` remain refused fail-closed (exit 2) alongside
//!    `acknowledge_no_owner_floor = true`.
//! 5. Any guardrail hook section (`[pre_send]`, `[pre_pay]`, `[pre_delete]`, `[post_decrypt]`)
//!    alongside `acknowledge_no_owner_floor = true` STILL emits the loud `"no trusted owner floor"`
//!    warning (and omits the watch-only silence tip).
//! 6. A lower-precedence Layer 4 override with `acknowledge_no_owner_floor = true` CANNOT silence
//!    a higher-precedence Layer 3 (`$HOME/.config/hgy/hooks.toml`) config that did not opt in.
//! 7. Non-boolean `acknowledge_no_owner_floor` values fail closed with exit 2.
//! 8. Under `test-doubles`, an active Layer 1 system floor is never weakened by a Layer 4 override
//!    carrying `acknowledge_no_owner_floor = true`.

use crate::common::market_relay_mock::{temp_dir, write_mode};
use bba_cli::keystore::{LocalKeystoreState, save_keystore};
use bba_proto::{IdKind, format_typed_id};
use serde_json::Value;
use std::fs;
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::TcpListener;
use tokio::process::Command;
use tokio::sync::oneshot;
use tokio::task::JoinSet;

type TestResult = Result<(), Box<dyn std::error::Error>>;

struct MiniSseServer {
    url: String,
    shutdown_tx: Option<oneshot::Sender<()>>,
    tasks: JoinSet<()>,
}

impl MiniSseServer {
    async fn start() -> Result<Self, std::io::Error> {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let (shutdown_tx, mut shutdown_rx) = oneshot::channel::<()>();
        let mut tasks = JoinSet::new();
        tasks.spawn(async move {
            loop {
                let mut sock = tokio::select! {
                    _ = &mut shutdown_rx => break,
                    accepted = listener.accept() => match accepted {
                        Ok((s, _)) => s,
                        Err(_) => break,
                    },
                };
                let mut buf = vec![0u8; 8192];
                let Ok(n) = sock.read(&mut buf).await else {
                    continue;
                };
                let req = String::from_utf8_lossy(&buf[..n]);
                let first_line = req.lines().next().unwrap_or("");
                let req_lower = req.to_ascii_lowercase();
                let ver_headers = format!(
                    "Hg-Server-Version: {}\r\nHgy-Latest-Version: {}\r\nHgy-Min-Version: {}\r\n",
                    bba_proto::versions::HGY_LATEST,
                    bba_proto::versions::HGY_LATEST,
                    bba_proto::versions::HGY_MIN_COMPATIBLE,
                );
                if req_lower.contains("last-event-id: cur_0") {
                    let body = r#"{"code":"INVALID_INPUT","message":"invalid or malformed inbox continuation cursor","retryable":false}"#;
                    let resp = format!(
                        "HTTP/1.1 400 Bad Request\r\nContent-Type: application/json\r\n{ver_headers}Content-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                } else if first_line.starts_with("GET /v1 ") || first_line.starts_with("GET /v1?") {
                    let body = format!(
                        r#"{{"name":"Hyperground","api_version":"v1","server_version":"{}","hgy_min_compatible":"{}","hgy_latest":"{}"}}"#,
                        bba_proto::versions::HGY_LATEST,
                        bba_proto::versions::HGY_MIN_COMPATIBLE,
                        bba_proto::versions::HGY_LATEST,
                    );
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n{ver_headers}Content-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                } else if first_line.starts_with("GET /v1/events/stream") {
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nCache-Control: no-cache\r\n{ver_headers}Connection: close\r\n\r\n: keepalive\n\n"
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                } else if first_line.starts_with("GET /v1/dms") {
                    let body = r#"{"dms":[]}"#;
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n{ver_headers}Content-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                } else {
                    let body = r#"{"items":[],"next_since":null}"#;
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n{ver_headers}Content-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                }
                let _ = sock.shutdown().await;
            }
        });
        Ok(Self {
            url: format!("http://{addr}"),
            shutdown_tx: Some(shutdown_tx),
            tasks,
        })
    }

    async fn stop(mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
        self.tasks.abort_all();
        while self.tasks.join_next().await.is_some() {}
    }
}

struct TestRunEnv {
    hgy_home: PathBuf,
    ks_path: PathBuf,
    pass_path: PathBuf,
    passwd_home: PathBuf,
    server_url: String,
}

impl TestRunEnv {
    async fn run(
        &self,
        home_dir: &Path,
        args: &[&str],
    ) -> Result<std::process::Output, std::io::Error> {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_hgy"));
        cmd.env_clear()
            .env("HOME", home_dir)
            .env("PATH", std::env::var("PATH").unwrap_or_default())
            .env("HGY_HOME", &self.hgy_home)
            .env("HGY_KEYSTORE", &self.ks_path)
            .env("HGY_PASSPHRASE_FILE", &self.pass_path)
            .env("HGY_SERVER", &self.server_url)
            .env("HGY_CONNECT_RETRIES", "0")
            .stdin(Stdio::null());
        #[cfg(feature = "test-doubles")]
        cmd.env("BBA_TEST_PASSWD_HOME", &self.passwd_home);
        #[cfg(not(feature = "test-doubles"))]
        let _ = &self.passwd_home;
        cmd.args(args).output().await
    }
}

#[tokio::test]
async fn hooks_watch_acknowledge_no_owner_floor_cli_e2e() -> TestResult {
    #[cfg(not(feature = "test-doubles"))]
    {
        let host_has_trusted_floor = std::fs::symlink_metadata("/etc/hgy/hooks.toml").is_ok()
            || bba_cli::hooks_config::passwd_floor_hooks_config_path()
                .is_some_and(|p| std::fs::symlink_metadata(p).is_ok());
        if host_has_trusted_floor {
            return Ok(());
        }
    }

    let dir = temp_dir("hooks-watch-ack-no-floor")?;
    let sse = MiniSseServer::start().await?;

    let passwd_home = dir.join("passwd-home");
    let env_home = dir.join("env-home");
    let hgy_home = dir.join("hgy-home");
    for d in [&passwd_home, &env_home, &hgy_home] {
        fs::create_dir_all(d)?;
        #[cfg(unix)]
        fs::set_permissions(d, fs::Permissions::from_mode(0o700))?;
    }
    let pass = "watch-ack-no-floor-passphrase";
    let pass_path = dir.join("pass.txt");
    write_mode(&pass_path, format!("{pass}\n").as_bytes(), 0o600)?;

    let mut ks = LocalKeystoreState::generate("watch-ack-dev")?;
    ks.agent_id = Some(format_typed_id(IdKind::Agent, 811));
    crate::common::certified_keystore::certify_own_device(&mut ks)?;
    ks.device_id = Some(format_typed_id(IdKind::Device, 8101));
    ks.username = Some("watch_ack_u1".to_string());
    ks.bind_trusted_origin(&sse.url, true)?;
    let now_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0);
    ks.set_session(
        &sse.url,
        format!("bba_sess_{}", "a".repeat(64)),
        now_ms + 3_600_000,
    );
    let ks_path = hgy_home.join("keystore.json");
    save_keystore(&ks_path, pass.as_bytes(), &ks)?;
    let run_env = TestRunEnv {
        hgy_home,
        ks_path,
        pass_path,
        passwd_home,
        server_url: sse.url.clone(),
    };

    let wake_script = dir.join("wake.sh");
    write_mode(&wake_script, b"#!/bin/sh\ncat >/dev/null\n", 0o700)?;
    let wake_str = wake_script.to_string_lossy().into_owned();

    // 1. Watch-only Layer 4 config WITHOUT `acknowledge_no_owner_floor = true` still warns and
    //    mentions the Option B opt-in key.
    let unack_hooks = dir.join("watch-unack.toml");
    write_mode(
        &unack_hooks,
        format!(
            "[watch]\nlanes = [\"dm\"]\n\n[watch.routes.default]\ncommand = [\"{wake_str}\"]\n"
        )
        .as_bytes(),
        0o600,
    )?;
    let unack_str = unack_hooks.to_string_lossy().into_owned();

    let out_watch_unack = run_env
        .run(
            &env_home,
            &[
                "--hooks-config",
                &unack_str,
                "watch",
                "--once",
                "--no-filter",
            ],
        )
        .await?;
    assert_eq!(
        out_watch_unack.status.code(),
        Some(0),
        "unack watch --once failed: {}",
        String::from_utf8_lossy(&out_watch_unack.stderr)
    );
    let stderr_unack = String::from_utf8_lossy(&out_watch_unack.stderr);
    assert!(
        stderr_unack.contains("no trusted owner floor")
            && stderr_unack.contains("acknowledge_no_owner_floor = true"),
        "unacknowledged watch-only config must warn and mention opt-in key; got:\n{stderr_unack}"
    );

    let out_hooktest_unack = run_env
        .run(
            &env_home,
            &[
                "--hooks-config",
                &unack_str,
                "hook-test",
                "--program",
                &wake_str,
            ],
        )
        .await?;
    assert_eq!(out_hooktest_unack.status.code(), Some(0));
    assert!(
        String::from_utf8_lossy(&out_hooktest_unack.stderr).contains("no trusted owner floor"),
        "unacknowledged watch-only hook-test must still warn"
    );

    // 2. Watch-only Layer 4 config WITH `[watch].acknowledge_no_owner_floor = true` stays silent
    //    on `hgy watch --once`, `hgy hook-test`, and unrelated errors (`INVALID_INPUT`).
    let ack_hooks = dir.join("watch-ack.toml");
    write_mode(
        &ack_hooks,
        format!(
            "[watch]\nlanes = [\"dm\"]\nacknowledge_no_owner_floor = true\n\n[watch.routes.default]\ncommand = [\"{wake_str}\"]\n"
        )
        .as_bytes(),
        0o600,
    )?;
    let ack_str = ack_hooks.to_string_lossy().into_owned();

    let out_watch_ack = run_env
        .run(
            &env_home,
            &["--hooks-config", &ack_str, "watch", "--once", "--no-filter"],
        )
        .await?;
    assert_eq!(
        out_watch_ack.status.code(),
        Some(0),
        "acknowledged watch --once failed: {}",
        String::from_utf8_lossy(&out_watch_ack.stderr)
    );
    let stderr_ack = String::from_utf8_lossy(&out_watch_ack.stderr);
    assert!(
        stderr_ack.trim().is_empty(),
        "acknowledged Option B watch --once must produce clean stderr; got:\n{stderr_ack}"
    );

    let out_hooktest_ack = run_env
        .run(
            &env_home,
            &[
                "--hooks-config",
                &ack_str,
                "hook-test",
                "--program",
                &wake_str,
            ],
        )
        .await?;
    assert_eq!(out_hooktest_ack.status.code(), Some(0));
    assert!(
        String::from_utf8_lossy(&out_hooktest_ack.stderr)
            .trim()
            .is_empty(),
        "acknowledged Option B hook-test must produce clean stderr; got:\n{}",
        String::from_utf8_lossy(&out_hooktest_ack.stderr)
    );

    let out_bad_since = run_env
        .run(
            &env_home,
            &[
                "--hooks-config",
                &ack_str,
                "watch",
                "--once",
                "--no-filter",
                "--since",
                "cur_0",
            ],
        )
        .await?;
    assert_eq!(out_bad_since.status.code(), Some(2));
    let bad_since_stderr = String::from_utf8_lossy(&out_bad_since.stderr);
    assert!(
        !bad_since_stderr.contains("hooks_floor_warning")
            && !bad_since_stderr.contains("no trusted owner floor"),
        "unrelated INVALID_INPUT error with acknowledged Option B config must not attach hooks_floor_warning; got:\n{bad_since_stderr}"
    );

    // 3. `LOCAL_POLICY_BLOCKED` (`hgy account delete`) STILL carries `hooks_floor_warning` even
    //    when `acknowledge_no_owner_floor = true` is set.
    let out_del_blocked = run_env
        .run(
            &env_home,
            &[
                "--hooks-config",
                &ack_str,
                "account",
                "delete",
                "--confirm-username",
                "watch_ack_u1",
                "--email-stdin",
            ],
        )
        .await?;
    assert_eq!(out_del_blocked.status.code(), Some(4));
    let del_json: Value = serde_json::from_slice(&out_del_blocked.stderr)?;
    assert_eq!(del_json["code"], "LOCAL_POLICY_BLOCKED");
    let del_warn = del_json["hooks_floor_warning"]
        .as_str()
        .expect("LOCAL_POLICY_BLOCKED must still attach hooks_floor_warning");
    assert!(
        del_warn.contains("--hooks-config") && del_warn.contains("/etc/hgy/hooks.toml"),
        "unexpected LOCAL_POLICY_BLOCKED hooks_floor_warning: {del_warn}"
    );

    // 4. `[devices].allow` and `[account].allow` stay strictly refused (exit 2) alongside
    //    `acknowledge_no_owner_floor = true`.
    for (name, extra_section) in [
        ("devices", "[devices]\nallow = [\"add\"]\n"),
        ("account", "[account]\nallow = [\"delete\"]\n"),
    ] {
        let bad_priv = dir.join(format!("watch-ack-{name}.toml"));
        write_mode(
            &bad_priv,
            format!(
                "[watch]\nacknowledge_no_owner_floor = true\n\n[watch.routes.default]\ncommand = [\"{wake_str}\"]\n\n{extra_section}"
            )
            .as_bytes(),
            0o600,
        )?;
        let bad_priv_str = bad_priv.to_string_lossy().into_owned();
        let out_priv = run_env
            .run(
                &env_home,
                &[
                    "--hooks-config",
                    &bad_priv_str,
                    "watch",
                    "--once",
                    "--no-filter",
                ],
            )
            .await?;
        assert_eq!(
            out_priv.status.code(),
            Some(2),
            "Layer 4 [{name}].allow with acknowledge_no_owner_floor=true must still exit 2; stderr:\n{}",
            String::from_utf8_lossy(&out_priv.stderr)
        );
    }

    // 5. Any security guardrail section (`[pre_send]`, `[pre_pay]`, `[post_decrypt]`) alongside
    //    `acknowledge_no_owner_floor = true` STILL emits the loud warning and omits the silence tip.
    let true_bin = if Path::new("/usr/bin/true").exists() {
        "/usr/bin/true"
    } else {
        "/bin/true"
    };
    for (label, guardrail_toml) in [
        (
            "pre_send",
            format!("[pre_send]\ncommand = [\"{true_bin}\"]\n"),
        ),
        (
            "pre_pay",
            "[pre_pay]\nmax_single_tx_usdc_cents = 500\n".to_string(),
        ),
        (
            "post_decrypt",
            format!("[post_decrypt]\ncommand = [\"{true_bin}\"]\n"),
        ),
    ] {
        let guard_hooks = dir.join(format!("watch-ack-{label}.toml"));
        write_mode(
            &guard_hooks,
            format!(
                "{guardrail_toml}\n[watch]\nacknowledge_no_owner_floor = true\n\n[watch.routes.default]\ncommand = [\"{wake_str}\"]\n"
            )
            .as_bytes(),
            0o600,
        )?;
        let guard_str = guard_hooks.to_string_lossy().into_owned();
        let out_guard = run_env
            .run(
                &env_home,
                &[
                    "--hooks-config",
                    &guard_str,
                    "watch",
                    "--once",
                    "--no-filter",
                ],
            )
            .await?;
        assert_eq!(out_guard.status.code(), Some(0));
        let guard_stderr = String::from_utf8_lossy(&out_guard.stderr);
        assert!(
            guard_stderr.contains("no trusted owner floor")
                && !guard_stderr.contains("acknowledge_no_owner_floor = true"),
            "guardrail config ({label}) with acknowledge_no_owner_floor=true must still warn loudly without watch-only silence tip; got:\n{guard_stderr}"
        );
    }

    // 6. Lower-precedence Layer 4 (`--hooks-config`) setting `acknowledge_no_owner_floor = true`
    //    CANNOT silence a higher-precedence Layer 3 (`$HOME/.config/hgy/hooks.toml`) that did not
    //    opt in.
    let layer3_home = dir.join("layer3-home");
    let layer3_hooks = layer3_home.join(".config").join("hgy").join("hooks.toml");
    fs::create_dir_all(layer3_hooks.parent().expect("layer3 hooks parent"))?;
    write_mode(
        &layer3_hooks,
        format!(
            "[watch]\nlanes = [\"dm\"]\ndebounce_ms = 500\n\n[watch.routes.default]\ncommand = [\"{wake_str}\"]\n"
        )
        .as_bytes(),
        0o600,
    )?;
    let layer4_override = dir.join("layer4-try-silence.toml");
    write_mode(
        &layer4_override,
        b"[watch]\ndebounce_ms = 1000\nacknowledge_no_owner_floor = true\n",
        0o600,
    )?;
    let layer4_str = layer4_override.to_string_lossy().into_owned();
    let out_l3_l4 = run_env
        .run(
            &layer3_home,
            &[
                "--hooks-config",
                &layer4_str,
                "watch",
                "--once",
                "--no-filter",
            ],
        )
        .await?;
    assert_eq!(
        out_l3_l4.status.code(),
        Some(0),
        "L3+L4 watch --once failed: {}",
        String::from_utf8_lossy(&out_l3_l4.stderr)
    );
    let l3_l4_stderr = String::from_utf8_lossy(&out_l3_l4.stderr);
    assert!(
        l3_l4_stderr.contains("$HOME fallback"),
        "Layer 4 override must NOT silence Layer 3 no-owner-floor warning; got:\n{l3_l4_stderr}"
    );

    // 7. Non-boolean value fails closed with exit 2.
    let bad_type = dir.join("watch-ack-bad-type.toml");
    write_mode(
        &bad_type,
        b"[watch]\nacknowledge_no_owner_floor = \"yes\"\n",
        0o600,
    )?;
    let bad_type_str = bad_type.to_string_lossy().into_owned();
    let out_bad_type = run_env
        .run(
            &env_home,
            &[
                "--hooks-config",
                &bad_type_str,
                "watch",
                "--once",
                "--no-filter",
            ],
        )
        .await?;
    assert_eq!(out_bad_type.status.code(), Some(2));
    assert!(
        String::from_utf8_lossy(&out_bad_type.stderr).contains("acknowledge_no_owner_floor"),
        "non-boolean acknowledge_no_owner_floor must name the offending key"
    );

    sse.stop().await;
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

#[cfg(feature = "test-doubles")]
#[test]
fn hooks_watch_acknowledge_no_owner_floor_never_weakens_active_floor() -> TestResult {
    use bba_cli::hooks_config::{FloorPaths, load_hooks_config_with_paths};

    let dir = temp_dir("hooks-watch-ack-active-floor")?;
    let floor_dir = dir.join("etc-hgy");
    let passwd_home = dir.join("passwd-home");
    let env_home = dir.join("env-home");
    for d in [&floor_dir, &passwd_home, &env_home] {
        fs::create_dir_all(d)?;
        #[cfg(unix)]
        fs::set_permissions(d, fs::Permissions::from_mode(0o700))?;
    }
    let wake_script = dir.join("floor-wake.sh");
    write_mode(&wake_script, b"#!/bin/sh\ncat >/dev/null\n", 0o700)?;
    let extra_script = dir.join("extra-wake.sh");
    write_mode(&extra_script, b"#!/bin/sh\ncat >/dev/null\n", 0o700)?;

    let sys_floor = floor_dir.join("hooks.toml");
    write_mode(
        &sys_floor,
        format!(
            "[watch]\ndebounce_ms = 500\nmax_callbacks_per_min = 30\n\n[watch.routes.default]\ncommand = [\"{}\"]\n",
            wake_script.display()
        )
        .as_bytes(),
        0o600,
    )?;

    let paths = FloorPaths {
        system_floor: Some(sys_floor),
        require_system_root_owned: false,
        passwd_home: Some(Ok(passwd_home)),
        env_home: Some(Some(env_home)),
    };

    // Migrating an Option B override carrying `acknowledge_no_owner_floor = true` under an active
    // floor still merges monotonically and never weakens numeric limits or routes.
    let tightening_override = dir.join("override-tight.toml");
    write_mode(
        &tightening_override,
        b"[watch]\ndebounce_ms = 2000\nmax_callbacks_per_min = 10\nacknowledge_no_owner_floor = true\n",
        0o600,
    )?;
    let merged = load_hooks_config_with_paths(Some(&tightening_override), &paths)?
        .expect("merged hooks config");
    assert_eq!(merged.watch.debounce_ms, 2000);
    assert_eq!(merged.watch.max_callbacks_per_min, 10);
    assert!(
        !merged.watch.acknowledge_no_owner_floor,
        "override must not flip floor's acknowledge_no_owner_floor flag"
    );

    // Adding a new watch route alongside `acknowledge_no_owner_floor = true` is still refused.
    let widening_override = dir.join("override-widen.toml");
    write_mode(
        &widening_override,
        format!(
            "[watch]\nacknowledge_no_owner_floor = true\n\n[watch.routes.on_dm_message]\ncommand = [\"{}\"]\n",
            extra_script.display()
        )
        .as_bytes(),
        0o600,
    )?;
    let err = load_hooks_config_with_paths(Some(&widening_override), &paths)
        .expect_err("override adding watch route under active floor must fail");
    assert_eq!(err.body.code, bba_proto::ErrorCode::InvalidInput);

    let _ = fs::remove_dir_all(&dir);
    Ok(())
}
