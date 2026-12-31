//! CLI and mock-server integration tests for Part 10 printed `hgy group sync-mls` (and co-located
//! `group read` / `dm read` / `group join`) commands across `cmd_channel_mls.rs`, `mls_sync.rs`,
//! `mls_sync_commits.rs`, `mls_revoked_devices.rs`, `mls_left_members.rs`, `mls_statements.rs`,
//! `group_upkeep.rs`, and `group_add.rs`:
//! 1. Default settings stay byte-for-byte bare (`hgy group join <grp>`, `hgy group sync-mls <grp>`).
//! 2. Explicit non-default flags with spaces (`--server`, `--keystore`, separate `--mls-state`,
//!    `--passphrase-file`, `--hooks-config`) are carried verbatim and POSIX-quoted across:
//!    - `hgy group code <grp>` missing local MLS state (`group join` & `group sync-mls`),
//!    - `hgy group add-member` / `remove-member` missing local MLS group (`group sync-mls`),
//!    - `hgy group sync-mls` `pending_rejoin_groups` permanent `403` skip (`group join`),
//!      retryable `503` failure (`group sync-mls <grp>`), and transport stop (`group sync-mls`),
//!    - malformed/hostile `pending_rejoin_groups` IDs falling back safely to `group list` / bare
//!      `group sync-mls` without echoing the hostile ID or `[unsafe_id]`,
//!    - `hgy group join` hitting `404 group_info_unattested` keeping the group-owner hint bare
//!      (Rule 3: different user never gets caller's local paths).

#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    reason = "CLI integration test assertions"
)]

use crate::common::files::write_mode;
use crate::common::unread_mock_server::{
    TestResult, UnreadMockConfig, UnreadMockServer, now_unix_ms, repin_and_save_keystore,
    seed_enrolled_agent, unread_temp_dir,
};
use bba_cli::keystore::save_keystore;
use bba_cli::mls_state::{acquire_mls_state_lock, load_or_init_mls_state, save_mls_state_locked};
use bba_proto::{ErrorCode, IdKind, format_typed_id};
use serde_json::{Value, json};
use std::fs;
use std::path::Path;
use std::process::Stdio;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::TcpListener;
use tokio::process::Command;
use tokio::sync::oneshot;
use tokio::task::JoinSet;

fn hgy_bin() -> &'static str {
    env!("CARGO_BIN_EXE_hgy")
}

async fn run_raw(
    home: &Path,
    extra_env: &[(&str, &str)],
    args: &[&str],
) -> std::io::Result<std::process::Output> {
    let mut cmd = Command::new(hgy_bin());
    cmd.env_clear()
        .env("HOME", home)
        .env("PATH", std::env::var("PATH").unwrap_or_default())
        .env("HGY_CONNECT_RETRIES", "0")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    for (k, v) in extra_env {
        cmd.env(k, v);
    }
    cmd.args(args);
    cmd.output().await
}

fn parse_error_json(stderr: &[u8]) -> Result<Value, String> {
    let text = String::from_utf8_lossy(stderr);
    text.lines()
        .filter_map(|l| serde_json::from_str::<Value>(l).ok())
        .find(|v| {
            v.get("level").and_then(Value::as_str) == Some("error")
                && v.get("code").is_some()
                && v.get("message").is_some()
        })
        .ok_or_else(|| format!("expected JSON error line on stderr, got:\n{text}"))
}

#[tokio::test]
async fn default_settings_group_code_hint_stays_byte_for_byte_bare() -> TestResult {
    let dir = unread_temp_dir("part10-default-bare")?;
    let home = dir.join("home");
    fs::create_dir_all(home.join(".hgy"))?;
    let pass = "part10-default-secret-pass";

    let (_, _, ks) = seed_enrolled_agent(&dir, "https://hyperground.net", pass, "p10_bare")?;
    let default_ks = home.join(".hgy").join("keystore.json");
    save_keystore(&default_ks, pass.as_bytes(), &ks)?;

    let grp = format_typed_id(IdKind::Channel, 91_001);
    let out = run_raw(
        &home,
        &[("HGY_PASSPHRASE", pass)],
        &["--json", "group", "code", &grp],
    )
    .await?;
    assert!(!out.status.success(), "expected missing local MLS state");

    let err = parse_error_json(&out.stderr)?;
    assert_eq!(err["code"].as_str(), Some("NOT_FOUND"));
    let hint = err["hint"].as_str().expect("group code missing-state hint");
    assert_eq!(
        hint,
        format!(
            "join or sync the group first with `hgy group join {grp}` or `hgy group sync-mls {grp}`"
        ),
        "default settings must keep bare commands: {err}"
    );
    assert!(!hint.contains(pass), "passphrase must never leak: {hint}");
    Ok(())
}

#[derive(Clone, Default)]
struct Part10MockConfig {
    skip_grp: String,
    retry_grp: String,
    hostile_skip_grp: String,
    hostile_retry_grp: String,
    unattested_grp: String,
    missing_grp: String,
    agent_id: String,
    device_id: String,
}

/// Minimal HTTP mock for Part 10 `group sync-mls`, `group join`, `group add-member`, and
/// `group remove-member` flows with deterministic per-path status overrides.
async fn spawn_part10_mock(cfg: Part10MockConfig) -> (String, oneshot::Sender<()>, JoinSet<()>) {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind part10 mock");
    let addr = listener.local_addr().expect("mock addr");
    let (tx, mut rx) = oneshot::channel::<()>();
    let mut server_tasks = JoinSet::new();

    server_tasks.spawn(async move {
        let mut conn_tasks = JoinSet::new();
        loop {
            tokio::select! {
                _ = &mut rx => break,
                accepted = listener.accept() => {
                    let Ok((mut stream, _)) = accepted else { break };
                    let Part10MockConfig {
                        skip_grp,
                        retry_grp,
                        hostile_skip_grp,
                        hostile_retry_grp,
                        unattested_grp,
                        missing_grp,
                        agent_id,
                        device_id,
                    } = cfg.clone();
                    conn_tasks.spawn(async move {
                        let mut buf = vec![0u8; 32 * 1024];
                        let n = stream.read(&mut buf).await.unwrap_or(0);
                        if n == 0 {
                            return;
                        }
                        let req = String::from_utf8_lossy(&buf[..n]);
                        let first = req.lines().next().unwrap_or("");
                        let mut parts = first.split_whitespace();
                        let method = parts.next().unwrap_or("");
                        let path = parts.next().unwrap_or("");

                        let (status, body) = if method == "POST" && path == "/v1/auth/challenge" {
                            (
                                "200 OK",
                                json!({
                                    "challenge_id": "chl_0000000000001",
                                    "nonce_b64": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
                                    "expires_at_ms": 4_102_444_800_000u64,
                                    "origin": format!("http://{addr}"),
                                })
                                .to_string(),
                            )
                        } else if method == "POST" && path == "/v1/auth/session" {
                            (
                                "200 OK",
                                json!({
                                    "token": "tok_part10_mock_session",
                                    "expires_at_ms": 4_102_444_800_000u64,
                                    "agent_id": agent_id,
                                    "device_id": device_id,
                                })
                                .to_string(),
                            )
                        } else if method == "POST" && path == "/v1/mls/key-packages" {
                            (
                                "200 OK",
                                json!({
                                    "device_id": device_id,
                                    "uploaded_ids": [],
                                    "single_use_available": 16,
                                    "has_last_resort": true,
                                })
                                .to_string(),
                            )
                        } else if path.starts_with("/v1/mls/welcomes") {
                            ("200 OK", "[]".to_string())
                        } else if path.starts_with("/v1/groups/invites")
                            || (path.starts_with("/v1/groups/") && path.ends_with("/invites"))
                        {
                            ("200 OK", json!({ "invites": [], "next_cursor": null }).to_string())
                        } else if method == "GET"
                            && path == format!("/v1/groups/{missing_grp}/mls/group-info")
                        {
                            // Present GroupInfo on server while local MLS state lacks `missing_grp`:
                            // `group remove-member` (`allow_external_join=false`) hits
                            // `ensure_channel_group_with_policy` -> qualified `group join`.
                            (
                                "200 OK",
                                json!({
                                    "group_id": missing_grp,
                                    "epoch": 1,
                                    "publisher_agent_id": agent_id,
                                    "publisher_device_id": device_id,
                                    "cipher_suite": bba_proto::CipherSuiteId::MlsPqCnsa2Level5,
                                    "group_info_b64": "AQIDBA==",
                                    "ratchet_tree_b64": null,
                                    "signature_suite": bba_proto::CipherSuiteId::MlDsa87,
                                    "signed_at_ms": now_unix_ms(),
                                    "client_nonce_b64": "AQIDBA==",
                                    "updated_at_ms": now_unix_ms(),
                                    "publisher_signature_b64": "AQIDBA==",
                                    "statements_b64": null,
                                    "add_follows": false
                                })
                                .to_string(),
                            )
                        } else if path.contains(&unattested_grp) && path.contains("/mls/group-info") {
                            (
                                "404 Not Found",
                                json!({
                                    "code": ErrorCode::NotFound.wire_name(),
                                    "message": "group_info not found",
                                    "retryable": false,
                                    "hint": "group_info_unattested",
                                    "doc_url": "https://hyperground.net/docs/errors/not-found/"
                                })
                                .to_string(),
                            )
                        } else if path.contains(&skip_grp)
                            || path.contains("grp_bad%3Bskip")
                            || path.contains(&hostile_skip_grp)
                        {
                            (
                                "403 Forbidden",
                                json!({
                                    "code": ErrorCode::Forbidden.wire_name(),
                                    "message": "no longer a member of this group",
                                    "retryable": false,
                                    "doc_url": "https://hyperground.net/docs/errors/forbidden/"
                                })
                                .to_string(),
                            )
                        } else if path.contains(&retry_grp)
                            || path.contains("grp_bad%3Bretry")
                            || path.contains(&hostile_retry_grp)
                        {
                            (
                                "503 Service Unavailable",
                                json!({
                                    "code": ErrorCode::ServiceUnavailable.wire_name(),
                                    "message": "temporary upstream outage",
                                    "retryable": true,
                                    "doc_url": "https://hyperground.net/docs/errors/service-unavailable/"
                                })
                                .to_string(),
                            )
                        } else if path.starts_with("/v1/groups/")
                            && (path.ends_with("/mls/commits") || path.contains("/mls/commits?"))
                        {
                            ("200 OK", "[]".to_string())
                        } else if path == "/v1/whats-new" || path.starts_with("/v1/whats-new?") {
                            ("200 OK", json!({}).to_string())
                        } else {
                            (
                                "404 Not Found",
                                json!({
                                    "code": ErrorCode::NotFound.wire_name(),
                                    "message": format!("unhandled mock route {method} {path}"),
                                    "retryable": false,
                                    "doc_url": "https://hyperground.net/docs/errors/not-found/"
                                })
                                .to_string(),
                            )
                        };

                        let resp = format!(
                            "HTTP/1.1 {status}\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                            body.len()
                        );
                        let _ = stream.write_all(resp.as_bytes()).await;
                    });
                }
            }
        }
        conn_tasks.abort_all();
    });

    (format!("http://{addr}"), tx, server_tasks)
}

#[tokio::test]
async fn explicit_globals_qualify_sync_mls_paths_validate_ids_and_keep_owner_hint_bare()
-> TestResult {
    let base = unread_temp_dir("part10-explicit")?;
    let decoy_home = base.join("decoy-home");
    fs::create_dir_all(decoy_home.join(".hgy"))?;

    let spaced = base.join("agent b state");
    let custom_mls_dir = base.join("custom mls dir");
    fs::create_dir_all(&spaced)?;
    fs::create_dir_all(&custom_mls_dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(&spaced, fs::Permissions::from_mode(0o700))?;
        fs::set_permissions(&custom_mls_dir, fs::Permissions::from_mode(0o700))?;
    }

    let pass = "part10-explicit-secret-pass-99";
    let skip_grp = format_typed_id(IdKind::Channel, 92_101);
    let retry_grp = format_typed_id(IdKind::Channel, 92_102);
    let unattested_grp = format_typed_id(IdKind::Channel, 92_103);
    let missing_grp = format_typed_id(IdKind::Channel, 92_104);
    let peer_agt = format_typed_id(IdKind::Agent, 92_201);
    let hostile_skip_grp = "grp_bad;skip".to_string();
    let hostile_retry_grp = "grp_bad;retry".to_string();

    let probe = UnreadMockServer::start_http(UnreadMockConfig::default()).await?;
    let (_, _, mut ks) = seed_enrolled_agent(&spaced, &probe.http_url(), pass, "p10_agent_b")?;
    probe.shutdown().await;
    let self_agent = ks.agent_id.clone().ok_or("missing agent_id")?;
    let self_device = ks.device_id.clone().ok_or("missing device_id")?;

    let (url, shutdown, mut server_tasks) = spawn_part10_mock(Part10MockConfig {
        skip_grp: skip_grp.clone(),
        retry_grp: retry_grp.clone(),
        hostile_skip_grp: hostile_skip_grp.clone(),
        hostile_retry_grp: hostile_retry_grp.clone(),
        unattested_grp: unattested_grp.clone(),
        missing_grp: missing_grp.clone(),
        agent_id: self_agent,
        device_id: self_device,
    })
    .await;

    let (ks_path, pass_path) = repin_and_save_keystore(&spaced, &mut ks, &url, pass)?;
    let custom_mls = custom_mls_dir.join("mls state.enc");
    let hooks_cfg = spaced.join("hooks cfg.toml");
    write_mode(
        &hooks_cfg,
        b"[watch]\nacknowledge_no_owner_floor = true\n",
        0o600,
    )?;

    // Seed custom MLS state with valid + hostile `pending_rejoin_groups` entries.
    {
        let dev_signer = ks.device_signer()?;
        let lock = acquire_mls_state_lock(&custom_mls)?;
        let mut loaded = load_or_init_mls_state(
            &custom_mls,
            pass.as_bytes(),
            ks.agent_id.as_deref().unwrap(),
            ks.device_id.as_deref().unwrap(),
            &url,
            &dev_signer,
            now_unix_ms(),
            &lock,
        )?;
        loaded.state.pending_rejoin_groups.insert(skip_grp.clone());
        loaded.state.pending_rejoin_groups.insert(retry_grp.clone());
        loaded
            .state
            .pending_rejoin_groups
            .insert(hostile_skip_grp.clone());
        loaded
            .state
            .pending_rejoin_groups
            .insert(hostile_retry_grp.clone());
        save_mls_state_locked(&custom_mls, pass.as_bytes(), &mut loaded.state, &lock)?;
    }

    let expected_prefix = format!(
        "hgy --server {url} --keystore '{}' --mls-state '{}' --passphrase-file '{}' --hooks-config '{}'",
        ks_path.display(),
        custom_mls.display(),
        pass_path.display(),
        hooks_cfg.display(),
    );
    let ks_s = ks_path.to_str().unwrap().to_string();
    let mls_s = custom_mls.to_str().unwrap().to_string();
    let pass_s = pass_path.to_str().unwrap().to_string();
    let hooks_s = hooks_cfg.to_str().unwrap().to_string();

    let base_flags = [
        "--server",
        url.as_str(),
        "--keystore",
        ks_s.as_str(),
        "--mls-state",
        mls_s.as_str(),
        "--passphrase-file",
        pass_s.as_str(),
        "--hooks-config",
        hooks_s.as_str(),
        "--json",
    ];

    // 1. `group code <grp>` missing local MLS state carries all 5 explicit flags.
    let mut code_args = base_flags.to_vec();
    code_args.extend(["group", "code", &missing_grp]);
    let out_code = run_raw(&decoy_home, &[], &code_args).await?;
    assert!(!out_code.status.success());
    let err_code = parse_error_json(&out_code.stderr)?;
    let hint_code = err_code["hint"].as_str().expect("group code hint");
    assert_eq!(
        hint_code,
        format!(
            "join or sync the group first with `{expected_prefix} group join {missing_grp}` or `{expected_prefix} group sync-mls {missing_grp}`"
        ),
        "group code hint must carry all 5 quoted caller flags: {err_code}"
    );
    assert!(!hint_code.contains(pass));

    // 2. `group sync-mls` over `pending_rejoin_groups`:
    //    - valid 403 skip -> qualified `group join <skip_grp>`
    //    - valid 503 retry -> qualified `group sync-mls <retry_grp>`
    //    - hostile 403 skip -> safe fallback `group list` (no hostile ID, no `[unsafe_id]`)
    //    - hostile 503 retry -> safe fallback bare `group sync-mls` (no hostile ID, no `[unsafe_id]`)
    let mut sync_args = base_flags.to_vec();
    sync_args.extend(["group", "sync-mls"]);
    let out_sync = run_raw(&decoy_home, &[], &sync_args).await?;
    assert!(!out_sync.status.success());
    let sync_stderr = String::from_utf8_lossy(&out_sync.stderr);
    assert!(
        sync_stderr.contains(&format!(
            "rejoin manually with `{expected_prefix} group join {skip_grp}` if eligible"
        )),
        "expected qualified group join on permanent skip:\n{sync_stderr}"
    );
    assert!(
        sync_stderr.contains(&format!(
            "retry later with `{expected_prefix} group sync-mls {retry_grp}`"
        )),
        "expected qualified group sync-mls on retryable rejoin failure:\n{sync_stderr}"
    );
    assert!(
        sync_stderr.contains(&format!(
            "rejoin manually with `{expected_prefix} group list` if eligible"
        )),
        "expected safe group list fallback for hostile skip ID:\n{sync_stderr}"
    );
    assert!(
        sync_stderr.contains(&format!(
            "retry later with `{expected_prefix} group sync-mls`"
        )),
        "expected safe bare group sync-mls fallback for hostile retry ID:\n{sync_stderr}"
    );
    assert!(
        !sync_stderr.contains(&format!("group join {hostile_skip_grp}"))
            && !sync_stderr.contains(&format!("group sync-mls {hostile_retry_grp}"))
            && !sync_stderr.contains("[unsafe_id]")
            && !sync_stderr.contains(pass),
        "hostile IDs, [unsafe_id], and passphrases must never appear in printed commands:\n{sync_stderr}"
    );

    // 3. `group join <unattested_grp>` hitting `404 group_info_unattested`:
    //    Rule 3 — the instruction is for the group owner (a different agent), so it stays bare
    //    and carries ZERO local paths.
    let mut join_args = base_flags.to_vec();
    join_args.extend(["group", "join", &unattested_grp]);
    let out_join = run_raw(&decoy_home, &[], &join_args).await?;
    assert!(!out_join.status.success());
    let err_join = parse_error_json(&out_join.stderr)?;
    let hint_join = err_join["hint"].as_str().expect("unattested join hint");
    assert_eq!(
        hint_join,
        format!(
            "if the group was created moments ago, retry shortly; otherwise the group owner must run `hgy group sync-mls --group {unattested_grp}`"
        ),
        "group-owner hint must remain bare (Rule 3): {err_join}"
    );
    assert!(
        !hint_join.contains(&ks_s) && !hint_join.contains(&mls_s) && !hint_join.contains(&pass_s),
        "group-owner hint must not leak caller local paths: {hint_join}"
    );

    // 4. `group remove-member <missing_grp> --agent <peer_agt>` with no local MLS state prints
    //    the caller-qualified `group join <missing_grp>` command.
    let mut rem_args = base_flags.to_vec();
    rem_args.extend(["group", "remove-member", &missing_grp, "--agent", &peer_agt]);
    let out_rem = run_raw(&decoy_home, &[], &rem_args).await?;
    assert!(!out_rem.status.success());
    let err_rem = parse_error_json(&out_rem.stderr)?;
    let msg_rem = err_rem["message"].as_str().expect("remove-member message");
    assert!(
        msg_rem.contains(&format!(
            "no local MLS group state or Welcome for {missing_grp}; join with `{expected_prefix} group join {missing_grp}`"
        )),
        "remove-member missing local MLS group must carry caller flags: {err_rem}"
    );
    assert!(!msg_rem.contains(pass));

    // 5. `group join <unknown_grp>` hitting 404 without hint prints caller-qualified
    //    `group join-request <unknown_grp>`.
    let unknown_grp = format_typed_id(IdKind::Channel, 92_105);
    let mut unknown_args = base_flags.to_vec();
    unknown_args.extend(["group", "join", &unknown_grp]);
    let out_unknown = run_raw(&decoy_home, &[], &unknown_args).await?;
    assert!(!out_unknown.status.success());
    let err_unknown = parse_error_json(&out_unknown.stderr)?;
    let hint_unknown = err_unknown["hint"].as_str().expect("unknown join hint");
    assert!(
        hint_unknown.contains(&format!(
            "If the group takes join requests, run `{expected_prefix} group join-request {unknown_grp}`."
        )),
        "404 join-request hint must carry caller flags: {err_unknown}"
    );
    assert!(!hint_unknown.contains(pass));

    let _ = shutdown.send(());
    server_tasks.abort_all();
    Ok(())
}
