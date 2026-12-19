//! Regression test for non-`[watch]` floor configs when `HGY_HOME` is unset and `$HOME` differs
//! from `<passwd_home>`:
//! 1. Floor or system `hooks.toml` files without explicit `[watch]` or `[watch.routes.*]` sections
//!    preserve the unconfigured `WatchDaemonConfig` default-path precedence
//!    (`HGY_HOME` -> `$HOME/.hgy` -> `<passwd_home>/.hgy` -> relative `.hgy`) without creating
//!    missing directories under non-creating loaders.
//! 2. Explicit `[watch]` or `[watch.routes.*]` on Layer 1/2 stays pinned to `<passwd_home>/.hgy`
//!    (or fails closed when OS passwd lookup fails and `HGY_HOME` is unset), never letting `$HOME`
//!    hijack owner-configured watch paths.
//! 3. Consecutive `hgy watch --once --stdout` runs keep reading/advancing `$HOME/.hgy/watch-cursor.json`
//!    with zero repeat deliveries after a non-`[watch]` owner floor is installed.
//!
//! Test-doubles builds only: subprocess commands isolate the OS passwd-home floor via
//! `BBA_TEST_PASSWD_HOME` (ignored by default production builds).
#![cfg(feature = "test-doubles")]

use crate::common::upgrade_release_server::{
    UpgradeReleaseConfig, UpgradeReleaseServer, copy_hgy_into_private_dir, run_hgy_binary,
};
use bba_cli::hooks_config::{
    FloorPaths, load_hooks_config_with_paths, load_hooks_config_with_paths_no_create,
};
use bba_cli::keystore::{LocalKeystoreState, save_keystore};
use bba_crypto::{HpkePublicKey, PqHpkeBox};
use bba_proto::versions::{HGY_LATEST, HGY_MIN_COMPATIBLE};
use bba_proto::{ApiErrorBody, ErrorCode, IdKind, SealedInboxItemDto, b64_encode, format_typed_id};
use std::fs;
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::TcpListener;
use tokio::sync::oneshot;
use tokio::task::JoinSet;

type TestResult = Result<(), Box<dyn std::error::Error>>;

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(label: &str) -> std::io::Result<Self> {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "hgy-home-unconf-watch-{label}-{}-{nanos}",
            std::process::id()
        ));
        fs::create_dir_all(&dir)?;
        #[cfg(unix)]
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700))?;
        Ok(Self(fs::canonicalize(&dir)?))
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn write_mode(path: &Path, bytes: &[u8], mode: u32) -> std::io::Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::write(path, bytes)?;
    #[cfg(unix)]
    fs::set_permissions(path, fs::Permissions::from_mode(mode))?;
    #[cfg(not(unix))]
    let _ = mode;
    Ok(())
}

fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

fn seal_alert_sse(
    ks: &LocalKeystoreState,
    agent_id: &str,
    evt_raw: u64,
    note: &str,
    now_ms: u64,
) -> Result<(String, String), Box<dyn std::error::Error>> {
    let eid = format_typed_id(IdKind::Event, evt_raw);
    let aad = format!("bba:inbox:{agent_id}:dm:{eid}");
    let mut hpke = PqHpkeBox::for_suite(ks.device.hpke_suite)?;
    let (enc, ct) = hpke.seal_oneshot(
        &HpkePublicKey::new(ks.device.hpke_public_key.clone()),
        b"bba-inbox-alert-v1",
        aad.as_bytes(),
        serde_json::to_vec(&serde_json::json!({
            "event": "on_dm_message",
            "note": note,
        }))?
        .as_slice(),
    )?;
    let dto = SealedInboxItemDto {
        event_id: eid.clone(),
        lane: "dm".to_string(),
        silent: false,
        created_at_ms: now_ms,
        expires_at_ms: now_ms + 86_400_000,
        cipher_suite: ks.device.hpke_suite,
        encapsulated_key_b64: b64_encode(&enc),
        ciphertext_b64: b64_encode(&ct),
        device_seals: Vec::new(),
        envelope_kind: Some("inbox_alert".to_string()),
        context_id: None,
        dm_initiator_agent_id: None,
        dm_recipient_agent_id: None,
        burned_on_read: Some(false),
        disappearing: None,
        msg_id: None,
    };
    let json = serde_json::to_string(&dto)?;
    Ok((
        eid.clone(),
        format!("id: {eid}\nevent: inbox\ndata: {json}\n\n"),
    ))
}

#[test]
fn non_watch_floor_configs_preserve_env_home_watch_defaults_without_dir_creation() -> TestResult {
    let dir = TempDirGuard::new("loader")?;
    let home = dir.path().join("agent-home");
    let passwd_home = dir.path().join("passwd-home");
    fs::create_dir_all(&home)?;
    fs::create_dir_all(&passwd_home)?;

    // 1. Layer 2 passwd-home floor with `[devices]` only (NO `[watch]`): resolves cursor and DLQ
    //    paths under `$HOME/.hgy` when `HGY_HOME` is unset, without creating `.hgy` dirs.
    let passwd_hooks = passwd_home.join(".config").join("hgy").join("hooks.toml");
    write_mode(&passwd_hooks, b"[devices]\nallow = [\"add\"]\n", 0o600)?;

    let layer2_paths = FloorPaths {
        system_floor: None,
        require_system_root_owned: false,
        passwd_home: Some(Ok(passwd_home.clone())),
        env_home: Some(Some(home.clone())),
    };
    for loaded in [
        load_hooks_config_with_paths(None, &layer2_paths)?,
        load_hooks_config_with_paths_no_create(None, &layer2_paths)?,
    ] {
        let cfg = loaded.expect("Layer 2 [devices] floor must load");
        assert!(!cfg.has_watch_config);
        assert_eq!(
            cfg.watch.cursor_path,
            home.join(".hgy").join("watch-cursor.json")
        );
        assert_eq!(
            cfg.watch.dead_letter_path,
            home.join(".hgy").join("watch-dlq.jsonl")
        );
        assert_eq!(
            cfg.watch.following_cursor_path,
            home.join(".hgy").join("watch-cursor.json.following")
        );
        assert_eq!(
            cfg.watch.groups_cursor_path,
            home.join(".hgy").join("watch-cursor.json.groups")
        );
    }
    assert!(!home.join(".hgy").exists());
    assert!(!passwd_home.join(".hgy").exists());

    // 2. Layer 1 system floor with `[pre_send]` only (NO `[watch]`): resolves `$HOME/.hgy` both
    //    when a clean `passwd_home` exists (different from `$HOME`) AND when OS passwd lookup fails!
    let clean_passwd_home = dir.path().join("clean-passwd-home");
    fs::create_dir_all(&clean_passwd_home)?;
    let sys_pre_send = dir.path().join("sys-pre-send.toml");
    write_mode(
        &sys_pre_send,
        b"[pre_send]\ncommand = [\"/usr/bin/true\"]\n",
        0o600,
    )?;
    for pw_res in [
        Ok(clean_passwd_home),
        Err("uid 12345 missing from /etc/passwd".to_string()),
    ] {
        let cfg = load_hooks_config_with_paths_no_create(
            None,
            &FloorPaths {
                system_floor: Some(sys_pre_send.clone()),
                require_system_root_owned: false,
                passwd_home: Some(pw_res),
                env_home: Some(Some(home.clone())),
            },
        )?
        .expect("Layer 1 non-watch floor must load");
        assert!(!cfg.has_watch_config);
        assert_eq!(
            cfg.watch.cursor_path,
            home.join(".hgy").join("watch-cursor.json")
        );
        assert_eq!(
            cfg.watch.dead_letter_path,
            home.join(".hgy").join("watch-dlq.jsonl")
        );
    }

    // 2b. When BOTH OS passwd lookup fails and `$HOME` is unset, a non-`[watch]` system floor
    //     falls back to relative `.hgy/...` without error (so `watch` rejects it while other
    //     commands still load Layer 1).
    let no_home_cfg = load_hooks_config_with_paths_no_create(
        None,
        &FloorPaths {
            system_floor: Some(sys_pre_send.clone()),
            require_system_root_owned: false,
            passwd_home: Some(Err("uid 12345 missing from /etc/passwd".into())),
            env_home: Some(None),
        },
    )?
    .expect("Layer 1 non-watch floor without any home must still parse");
    assert_eq!(
        no_home_cfg.watch.cursor_path,
        PathBuf::from(".hgy/watch-cursor.json")
    );
    assert_eq!(
        no_home_cfg.watch.dead_letter_path,
        PathBuf::from(".hgy/watch-dlq.jsonl")
    );

    // 3. Explicit `[watch]` or `[watch.routes.*]` in Layer 2 MUST stay pinned to `passwd_home/.hgy`
    //    even when `$HOME != passwd_home` and `HGY_HOME` is unset.
    for toml in [
        b"[devices]\nallow = [\"add\"]\n\n[watch]\ndebounce_ms = 500\n".as_slice(),
        b"[devices]\nallow = [\"add\"]\n\n[watch.routes.on_dm_message]\ncommand = [\"/usr/bin/true\"]\n"
            .as_slice(),
    ] {
        write_mode(&passwd_hooks, toml, 0o600)?;
        let cfg = load_hooks_config_with_paths_no_create(None, &layer2_paths)?
            .expect("Layer 2 explicit watch floor must load");
        assert!(cfg.has_watch_config);
        assert_eq!(
            cfg.watch.cursor_path,
            passwd_home.join(".hgy").join("watch-cursor.json")
        );
        assert_eq!(
            cfg.watch.dead_letter_path,
            passwd_home.join(".hgy").join("watch-dlq.jsonl")
        );
    }

    // 4. Explicit `[watch.routes.*]` in Layer 1 system floor when OS passwd lookup fails MUST still
    //    fail closed rather than falling back to `$HOME/.hgy`.
    let sys_route_only = dir.path().join("sys-route-only.toml");
    write_mode(
        &sys_route_only,
        b"[watch.routes.on_dm_message]\ncommand = [\"/usr/bin/true\"]\n",
        0o600,
    )?;
    let err = load_hooks_config_with_paths_no_create(
        None,
        &FloorPaths {
            system_floor: Some(sys_route_only),
            require_system_root_owned: false,
            passwd_home: Some(Err("uid 12345 missing from /etc/passwd".into())),
            env_home: Some(Some(home)),
        },
    )
    .expect_err("explicit [watch.routes.*] without passwd_home must not use $HOME");
    assert_eq!(err.exit_code(), 2);

    Ok(())
}

#[tokio::test]
async fn hgy_watch_and_no_create_upgrade_with_non_watch_floor_preserve_env_home_cursor()
-> TestResult {
    let dir = TempDirGuard::new("watch-e2e")?;
    let home = dir.path().join("agent-home");
    let passwd_home = dir.path().join("passwd-home");
    fs::create_dir_all(&home)?;
    fs::create_dir_all(&passwd_home)?;
    #[cfg(unix)]
    {
        fs::set_permissions(&home, fs::Permissions::from_mode(0o700))?;
        fs::set_permissions(&passwd_home, fs::Permissions::from_mode(0o700))?;
    }

    let pass = "unconf-watch-pass-10b";
    let pass_file = dir.path().join("pass.txt");
    write_mode(&pass_file, format!("{pass}\n").as_bytes(), 0o600)?;

    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let server_url = format!("http://{}", listener.local_addr()?);

    let mut ks = LocalKeystoreState::generate("env-home-watch-dev")?;
    let agent_id = format_typed_id(IdKind::Agent, 41_101);
    let device_id = format_typed_id(IdKind::Device, 41_102);
    ks.agent_id = Some(agent_id.clone());
    ks.device_id = Some(device_id);
    ks.username = Some("hgy_41_agent".to_string());
    ks.bind_trusted_origin(&server_url, true)?;
    let now_ms = now_unix_ms();
    ks.set_session(
        &server_url,
        format!("bba_sess_{}", "d".repeat(64)),
        now_ms + 3_600_000,
    );
    save_keystore(
        &home.join(".hgy").join("keystore.json"),
        pass.as_bytes(),
        &ks,
    )?;

    let (evt1, frame1) = seal_alert_sse(&ks, &agent_id, 401, "env-home-alpha-41", now_ms)?;
    let (evt2, frame2) = seal_alert_sse(&ks, &agent_id, 402, "env-home-beta-41", now_ms)?;

    let round = Arc::new(AtomicUsize::new(1));
    let saw_evt1_cursor = Arc::new(AtomicBool::new(false));
    let round_srv = Arc::clone(&round);
    let saw_cursor_srv = Arc::clone(&saw_evt1_cursor);
    let evt1_srv = evt1.clone();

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
            let mut buf = [0u8; 8192];
            let n = sock.read(&mut buf).await.unwrap_or(0);
            if n == 0 {
                continue;
            }
            let req = String::from_utf8_lossy(&buf[..n]);
            let mut parts = req.lines().next().unwrap_or("").split_whitespace();
            let method = parts.next().unwrap_or("");
            let target = parts.next().unwrap_or("/");
            let path = target.split('?').next().unwrap_or(target);
            let last_event_id = req.lines().find_map(|l| {
                let (k, v) = l.split_once(':')?;
                k.trim()
                    .eq_ignore_ascii_case("last-event-id")
                    .then(|| v.trim().to_string())
            });
            if method == "GET" && path == "/v1/events/stream" {
                let body = if round_srv.load(Ordering::SeqCst) == 1 {
                    frame1.as_str()
                } else if last_event_id.as_deref() == Some(evt1_srv.as_str()) {
                    saw_cursor_srv.store(true, Ordering::SeqCst);
                    frame2.as_str()
                } else {
                    frame1.as_str()
                };
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nCache-Control: no-cache\r\nHg-Server-Version: {HGY_LATEST}\r\nHgy-Latest-Version: {HGY_LATEST}\r\nHgy-Min-Version: {HGY_MIN_COMPATIBLE}\r\nConnection: close\r\n\r\n{body}"
                );
                let _ = sock.write_all(resp.as_bytes()).await;
                let _ = sock.shutdown().await;
            } else {
                let body = serde_json::to_string(&ApiErrorBody::new(
                    ErrorCode::NotFound,
                    format!("absent {path}"),
                ))
                .unwrap();
                let resp = format!(
                    "HTTP/1.1 404 Not Found\r\nContent-Type: application/json\r\nContent-Length: {}\r\nHg-Server-Version: {HGY_LATEST}\r\nHgy-Latest-Version: {HGY_LATEST}\r\nHgy-Min-Version: {HGY_MIN_COMPATIBLE}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = sock.write_all(resp.as_bytes()).await;
                let _ = sock.shutdown().await;
            }
        }
    });

    // Run 1 with NO hooks.toml writes `$HOME/.hgy/watch-cursor.json` at `evt1`.
    let pw_str = passwd_home.to_str().ok_or("utf8")?;
    let run1 = tokio::process::Command::new(env!("CARGO_BIN_EXE_hgy"))
        .env_clear()
        .env("HOME", &home)
        .env("BBA_TEST_PASSWD_HOME", pw_str)
        .env("HGY_PASSPHRASE_FILE", &pass_file)
        .env("PATH", "/usr/bin:/bin")
        .args(["--server", &server_url, "watch", "--once", "--stdout"])
        .output()
        .await?;
    assert!(
        run1.status.success(),
        "run 1 failed: {}",
        String::from_utf8_lossy(&run1.stderr)
    );
    let stdout1 = String::from_utf8_lossy(&run1.stdout);
    assert!(stdout1.contains("env-home-alpha-41"), "stdout1: {stdout1}");
    assert!(home.join(".hgy").join("watch-cursor.json").is_file());
    assert!(!passwd_home.join(".hgy").exists());

    // Owner installs Layer 2 floor granting `[devices]` WITHOUT `[watch]`.
    let floor_toml = passwd_home.join(".config").join("hgy").join("hooks.toml");
    write_mode(&floor_toml, b"[devices]\nallow = [\"add\"]\n", 0o600)?;

    // Run 2 MUST still read and advance `$HOME/.hgy/watch-cursor.json` (no repeat delivery of evt1).
    round.store(2, Ordering::SeqCst);
    let run2 = tokio::process::Command::new(env!("CARGO_BIN_EXE_hgy"))
        .env_clear()
        .env("HOME", &home)
        .env("BBA_TEST_PASSWD_HOME", pw_str)
        .env("HGY_PASSPHRASE_FILE", &pass_file)
        .env("PATH", "/usr/bin:/bin")
        .args(["--server", &server_url, "watch", "--once", "--stdout"])
        .output()
        .await?;
    assert!(
        run2.status.success(),
        "run 2 failed: {}",
        String::from_utf8_lossy(&run2.stderr)
    );
    let stdout2 = String::from_utf8_lossy(&run2.stdout);
    assert!(
        saw_evt1_cursor.load(Ordering::SeqCst),
        "watch must send Last-Event-ID == {evt1} from $HOME/.hgy/watch-cursor.json"
    );
    assert!(
        !stdout2.contains("env-home-alpha-41"),
        "watch must not replay evt1 when a non-[watch] floor is present: {stdout2}"
    );
    assert!(stdout2.contains("env-home-beta-41"), "stdout2: {stdout2}");
    let cursor_json: serde_json::Value =
        serde_json::from_slice(&fs::read(home.join(".hgy").join("watch-cursor.json"))?)?;
    assert_eq!(cursor_json["cursor"].as_str(), Some(evt2.as_str()));
    assert!(
        !passwd_home.join(".hgy").exists(),
        "non-[watch] floor must not write watch cursor under passwd_home/.hgy"
    );

    // Run 3: `hgy upgrade --dry-run` with a missing `HGY_HOME` and a non-`[watch]` `[pre_send]`
    // floor still creates zero directories while discovering/verifying the release.
    let missing_hgy_home = dir.path().join("missing-hgy-home");
    write_mode(
        &floor_toml,
        b"[pre_send]\ncommand = [\"/usr/bin/true\"]\n",
        0o600,
    )?;
    let install_dir = dir.path().join("install-bin");
    let live_exe = copy_hgy_into_private_dir(&install_dir)?;
    let srv = UpgradeReleaseServer::start(
        &dir.path().join("rel-srv"),
        UpgradeReleaseConfig {
            version_tag: "v9.9.9".to_string(),
            ..UpgradeReleaseConfig::default()
        },
    )
    .await?;
    let rel_url = srv.base_url();
    let ca = srv.ca_pem_path().to_string_lossy().into_owned();
    let pk = srv.pubkey_pem_path().to_string_lossy().into_owned();
    let missing_str = missing_hgy_home.to_string_lossy().into_owned();
    let out_dry = run_hgy_binary(
        &live_exe,
        &home,
        &["upgrade", "--dry-run", "--json", "--server", &rel_url],
        &[
            ("HGY_HOME", &missing_str),
            ("BBA_TEST_PASSWD_HOME", pw_str),
            ("HGY_TLS_CA_FILE", &ca),
            ("HGY_TEST_RELEASE_PUBKEY_FILE", &pk),
        ],
    )
    .await?;
    assert!(
        out_dry.status.success(),
        "dry-run failed: {}",
        String::from_utf8_lossy(&out_dry.stderr)
    );
    assert!(
        !missing_hgy_home.exists(),
        "non-watch floor load during upgrade --dry-run must not create missing HGY_HOME"
    );
    assert!(!passwd_home.join(".hgy").exists());

    srv.shutdown().await;
    let _ = shutdown_tx.send(());
    tasks.abort_all();
    Ok(())
}
