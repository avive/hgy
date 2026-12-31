//! Verifies that `hgy group leave` and `hgy group remove-member` self-removal printed commands:
//! - remain byte-for-byte bare under default settings (`https://hyperground.net` reached via
//!   `HTTPS_PROXY` + `HGY_TLS_CA_FILE`, default `$HOME/.hgy/keystore.json`, `HGY_PASSPHRASE`, and
//!   zero global CLI flags);
//! - carry the caller's exact safe non-secret global flags (`--server`, `--keystore`, `--mls-state`,
//!   `--passphrase-file`, `--hooks-config`) with POSIX quoting when non-default flags are given,
//!   without ever adding `--yes` or leaking passphrase contents;
//! - keep the group owner/admin `hgy group sync-mls` line strictly bare with zero caller options
//!   or local paths.

#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    reason = "CLI integration test assertions"
)]

use crate::common::certified_keystore::certify_own_device;
use crate::common::connect_proxy_double::{ConnectProxyDouble, ProxyBehavior};
use crate::common::files::{now_unix_ms, temp_dir, write_mode};
use crate::common::https_test_server::{ExtraHttpResponse, HttpsTestServer, HttpsTestServerConfig};
use crate::common::run::HgyRun;
use bba_cli::keystore::{LocalKeystoreState, save_keystore};
use bba_proto::{ApiErrorBody, ErrorCode, IdKind, LeaveGroupResponseDto, format_typed_id};
use serde_json::Value;
use std::fs;
use std::path::Path;

type TestResult = Result<(), Box<dyn std::error::Error>>;

const DEFAULT_PASS: &str = "default-group-leave-secret-passphrase";
const SELECTED_PASS: &str = "selected-group-leave-secret-passphrase";

fn json_ok(body: &impl serde::Serialize) -> ExtraHttpResponse {
    ExtraHttpResponse {
        status_line: "200 OK".to_string(),
        content_type: "application/json".to_string(),
        body: serde_json::to_vec(body).unwrap(),
        ..Default::default()
    }
}

fn json_err(status_line: &str, body: &ApiErrorBody) -> ExtraHttpResponse {
    ExtraHttpResponse {
        status_line: status_line.to_string(),
        content_type: "application/json".to_string(),
        body: serde_json::to_vec(body).unwrap(),
        ..Default::default()
    }
}

fn assert_no_global_flags(text: &str, context: &str) {
    for flag in [
        "--server",
        "--keystore",
        "--mls-state",
        "--passphrase-file",
        "--hooks-config",
    ] {
        assert!(
            !text.contains(flag),
            "{context} must stay bare (found `{flag}`):\n{text}"
        );
    }
}

fn seed_signed_in_keystore(
    path: &Path,
    passphrase: &str,
    origin: &str,
    self_agent: &str,
    self_device: &str,
) -> TestResult {
    let mut ks = LocalKeystoreState::generate("group-leave-test-dev")?;
    ks.agent_id = Some(self_agent.to_string());
    ks.device_id = Some(self_device.to_string());
    certify_own_device(&mut ks).expect("certify own device");
    let now = now_unix_ms();
    ks.bind_trusted_origin(origin, true)?;
    ks.set_session(
        origin,
        format!("bba_sess_{}", "c".repeat(64)),
        now.saturating_add(3_600_000),
    );
    save_keystore(path, passphrase.as_bytes(), &ks)?;
    Ok(())
}

#[tokio::test]
async fn default_settings_group_leave_and_self_remove_commands_stay_byte_for_byte_bare()
-> TestResult {
    let dir = temp_dir("part5-leave-default-bare")?;
    let default_home = dir.join("default-home");
    let default_hgy = default_home.join(".hgy");
    fs::create_dir_all(&default_hgy)?;

    let self_agent = format_typed_id(IdKind::Agent, 85_001);
    let self_device = format_typed_id(IdKind::Device, 85_002);
    let grp_ambig = format_typed_id(IdKind::Channel, 85_101);
    let grp_cleanup = format_typed_id(IdKind::Channel, 85_102);
    let grp_self_rm = format_typed_id(IdKind::Channel, 85_103);

    let default_ks = default_hgy.join("keystore.json");
    seed_signed_in_keystore(
        &default_ks,
        DEFAULT_PASS,
        "https://hyperground.net",
        &self_agent,
        &self_device,
    )?;

    let unavailable = ApiErrorBody::new(ErrorCode::ServiceUnavailable, "upstream timed out");
    let left_resp = LeaveGroupResponseDto {
        group_id: grp_cleanup.clone(),
        membership_rev: 4,
        member_count: 2,
        keys_removed: false,
        closed: false,
        already_left: false,
    };

    let cfg = HttpsTestServerConfig {
        custom_routes: vec![
            (
                "POST".to_string(),
                format!("/v1/groups/{grp_ambig}/leave"),
                json_err("503 Service Unavailable", &unavailable),
            ),
            (
                "POST".to_string(),
                format!("/v1/groups/{grp_cleanup}/leave"),
                json_ok(&left_resp),
            ),
        ],
        ..Default::default()
    };

    let srv = HttpsTestServer::start(&dir, cfg).await?;
    let proxy = ConnectProxyDouble::start(ProxyBehavior::Tunnel {
        forward_to: srv.addr(),
        required_auth: None,
    })
    .await?;

    let hgy_default = HgyRun::new(&default_home)
        .env("HGY_PASSPHRASE", DEFAULT_PASS)
        .env("HTTPS_PROXY", proxy.http_url())
        .env("HGY_TLS_CA_FILE", srv.ca_pem_path());

    // 1. Self-removal hint stays byte-for-byte bare under default settings.
    let out_self_rm = hgy_default
        .output(&[
            "group",
            "remove-member",
            "--group",
            &grp_self_rm,
            "--agent",
            &self_agent,
            "--json",
        ])
        .await?;
    assert_eq!(out_self_rm.status.code(), Some(2));
    let err_self_rm: Value = serde_json::from_slice(&out_self_rm.stderr)?;
    let msg_self_rm = err_self_rm["message"].as_str().unwrap_or("");
    assert_no_global_flags(msg_self_rm, "default self-removal hint");
    assert_eq!(
        msg_self_rm,
        format!(
            "cannot remove yourself with `hgy group remove-member`: RFC 9420 forbids committing a Remove for your own MLS leaf; to leave the group, run `hgy group leave {grp_self_rm}`"
        )
    );

    // 2. Ambiguous lost-answer error stays byte-for-byte bare and never adds `--yes`.
    let out_ambig = hgy_default
        .output(&["group", "leave", &grp_ambig, "--yes", "--json"])
        .await?;
    assert_eq!(out_ambig.status.code(), Some(1));
    let err_ambig: Value = serde_json::from_slice(&out_ambig.stderr)?;
    let hint_ambig = err_ambig["hint"].as_str().unwrap_or("");
    assert_no_global_flags(hint_ambig, "default ambiguous group leave hint");
    assert!(
        !hint_ambig.contains("--yes"),
        "ambiguous group leave hint must never include --yes: {hint_ambig}"
    );
    assert_eq!(
        hint_ambig,
        format!(
            "it is not known whether you left {grp_ambig}; run `hgy group leave {grp_ambig}` again, which is safe when you already left (`404` then means that the group no longer exists)"
        )
    );

    // 3. Failed local-copy cleanup warning stays byte-for-byte bare, and the admin `sync-mls`
    //    line on stdout stays bare.
    let corrupt_mls = default_hgy.join("mls-state.enc");
    write_mode(&corrupt_mls, b"corrupt-mls-state-bytes", 0o600)?;
    let out_cleanup = hgy_default
        .output(&["group", "leave", &grp_cleanup])
        .await?;
    assert!(
        out_cleanup.status.success(),
        "leave with failed local-copy deletion still succeeds after server leave:\nstderr={}",
        String::from_utf8_lossy(&out_cleanup.stderr)
    );
    let stdout_cleanup = String::from_utf8_lossy(&out_cleanup.stdout);
    let stderr_cleanup = String::from_utf8_lossy(&out_cleanup.stderr);
    assert_no_global_flags(&stdout_cleanup, "default group leave stdout");
    assert!(
        stdout_cleanup.contains("runs `hgy group sync-mls`;"),
        "expected bare admin sync-mls line on stdout:\n{stdout_cleanup}"
    );
    assert_no_global_flags(&stderr_cleanup, "default group leave cleanup warning");
    assert!(
        stderr_cleanup.contains(&format!(
            "run `hgy group leave {grp_cleanup}` again to delete it"
        )) && !stderr_cleanup.contains("--yes"),
        "expected exact bare cleanup warning without --yes:\n{stderr_cleanup}"
    );

    proxy.shutdown().await;
    srv.shutdown().await;
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

#[tokio::test]
async fn non_default_flags_qualify_group_leave_recovery_hints_without_yes_and_keep_admin_bare()
-> TestResult {
    let dir = temp_dir("part5-leave-qualified")?;
    let home = dir.join("shared home");
    let selected_dir = home.join("agent b state");
    fs::create_dir_all(&selected_dir)?;

    let self_agent = format_typed_id(IdKind::Agent, 85_201);
    let self_device = format_typed_id(IdKind::Device, 85_202);
    let grp_ambig = format_typed_id(IdKind::Channel, 85_301);
    let grp_cleanup = format_typed_id(IdKind::Channel, 85_302);
    let grp_closed = format_typed_id(IdKind::Channel, 85_303);
    let grp_self_rm = format_typed_id(IdKind::Channel, 85_304);

    let unavailable = ApiErrorBody::new(ErrorCode::ServiceUnavailable, "upstream timed out");
    let left_resp = LeaveGroupResponseDto {
        group_id: grp_cleanup.clone(),
        membership_rev: 5,
        member_count: 2,
        keys_removed: false,
        closed: false,
        already_left: false,
    };
    let closed_resp = LeaveGroupResponseDto {
        group_id: grp_closed.clone(),
        membership_rev: 0,
        member_count: 0,
        keys_removed: true,
        closed: true,
        already_left: false,
    };

    let cfg = HttpsTestServerConfig {
        custom_routes: vec![
            (
                "POST".to_string(),
                format!("/v1/groups/{grp_ambig}/leave"),
                json_err("503 Service Unavailable", &unavailable),
            ),
            (
                "POST".to_string(),
                format!("/v1/groups/{grp_cleanup}/leave"),
                json_ok(&left_resp),
            ),
            (
                "POST".to_string(),
                format!("/v1/groups/{grp_closed}/leave"),
                json_ok(&closed_resp),
            ),
        ],
        ..Default::default()
    };
    let srv = HttpsTestServer::start(&dir, cfg).await?;
    let server_url = format!("https://127.0.0.1:{}", srv.addr().port());

    let ks_path = selected_dir.join("ks file.json");
    let mls_path = selected_dir.join("mls state.enc");
    let pass_path = selected_dir.join("pass file.txt");
    let hooks_path = selected_dir.join("hooks cfg.toml");
    write_mode(&pass_path, format!("{SELECTED_PASS}\n").as_bytes(), 0o600)?;
    write_mode(&hooks_path, b"", 0o600)?;
    write_mode(&mls_path, b"corrupt-mls-state-bytes", 0o600)?;
    seed_signed_in_keystore(
        &ks_path,
        SELECTED_PASS,
        &server_url,
        &self_agent,
        &self_device,
    )?;

    let expected_prefix = format!(
        "hgy --server {server_url} --keystore '{}' --mls-state '{}' --passphrase-file '{}' --hooks-config '{}'",
        ks_path.display(),
        mls_path.display(),
        pass_path.display(),
        hooks_path.display(),
    );

    let globals = [
        "--server",
        server_url.as_str(),
        "--keystore",
        ks_path.to_str().unwrap(),
        "--mls-state",
        mls_path.to_str().unwrap(),
        "--passphrase-file",
        pass_path.to_str().unwrap(),
        "--hooks-config",
        hooks_path.to_str().unwrap(),
    ];

    let runner = HgyRun::new(&home).env("HGY_TLS_CA_FILE", srv.ca_pem_path());

    // 1. Self-removal refusal carries exact caller globals, no `--yes`, no passphrase.
    let mut args_self_rm = globals.to_vec();
    args_self_rm.extend([
        "--json",
        "group",
        "remove-member",
        "--group",
        &grp_self_rm,
        "--agent",
        &self_agent,
    ]);
    let out_self_rm = runner.output(&args_self_rm).await?;
    assert_eq!(out_self_rm.status.code(), Some(2));
    let err_self_rm: Value = serde_json::from_slice(&out_self_rm.stderr)?;
    let msg_self_rm = err_self_rm["message"].as_str().unwrap_or("");
    assert!(!msg_self_rm.contains(SELECTED_PASS));
    assert!(!msg_self_rm.contains("--yes"));
    assert_eq!(
        msg_self_rm,
        format!(
            "cannot remove yourself with `hgy group remove-member`: RFC 9420 forbids committing a Remove for your own MLS leaf; to leave the group, run `{expected_prefix} group leave {grp_self_rm}`"
        )
    );

    // 2. Ambiguous 503 leave hint carries exact caller globals, never copies `--yes` or passphrase.
    let mut args_ambig = globals.to_vec();
    args_ambig.extend(["--json", "group", "leave", &grp_ambig, "--yes"]);
    let out_ambig = runner.output(&args_ambig).await?;
    assert_eq!(out_ambig.status.code(), Some(1));
    let err_ambig: Value = serde_json::from_slice(&out_ambig.stderr)?;
    let hint_ambig = err_ambig["hint"].as_str().unwrap_or("");
    assert!(!hint_ambig.contains(SELECTED_PASS));
    assert!(!hint_ambig.contains("--yes"));
    assert_eq!(
        hint_ambig,
        format!(
            "it is not known whether you left {grp_ambig}; run `{expected_prefix} group leave {grp_ambig}` again, which is safe when you already left (`404` then means that the group no longer exists)"
        )
    );

    // 3. Failed local-copy cleanup on open group carries exact caller globals on stderr (no `--yes`)
    //    while stdout's admin `hgy group sync-mls` line stays strictly bare.
    let mut args_cleanup = globals.to_vec();
    args_cleanup.extend(["group", "leave", &grp_cleanup, "--yes"]);
    let out_cleanup = runner.output(&args_cleanup).await?;
    assert!(
        out_cleanup.status.success(),
        "leave with failed cleanup should still exit 0:\nstderr={}",
        String::from_utf8_lossy(&out_cleanup.stderr)
    );
    let stdout_cleanup = String::from_utf8_lossy(&out_cleanup.stdout);
    let stderr_cleanup = String::from_utf8_lossy(&out_cleanup.stderr);
    assert_no_global_flags(&stdout_cleanup, "admin sync-mls stdout line");
    assert!(
        !stdout_cleanup.contains("agent b state"),
        "stdout must never leak caller local path into admin sync-mls line:\n{stdout_cleanup}"
    );
    assert!(
        stdout_cleanup.contains("runs `hgy group sync-mls`;"),
        "expected bare admin sync-mls line:\n{stdout_cleanup}"
    );
    assert!(!stderr_cleanup.contains(SELECTED_PASS));
    assert!(!stderr_cleanup.contains("--yes"));
    assert!(
        stderr_cleanup.contains(&format!(
            "run `{expected_prefix} group leave {grp_cleanup}` again to delete it"
        )),
        "expected qualified cleanup retry command:\n{stderr_cleanup}"
    );

    // 4. Failed local-copy cleanup on a closed group honestly notes 404 without promising deletion.
    let mut args_closed = globals.to_vec();
    args_closed.extend(["group", "leave", &grp_closed, "--yes"]);
    let out_closed = runner.output(&args_closed).await?;
    assert!(
        out_closed.status.success(),
        "closed leave with failed cleanup should still exit 0:\nstderr={}",
        String::from_utf8_lossy(&out_closed.stderr)
    );
    let stderr_closed = String::from_utf8_lossy(&out_closed.stderr);
    assert!(!stderr_closed.contains(SELECTED_PASS));
    assert!(!stderr_closed.contains("--yes"));
    assert!(
        stderr_closed.contains(&format!("warn: you closed {grp_closed}"))
            && stderr_closed.contains(&format!(
                "`{expected_prefix} group leave {grp_closed}` will return 404"
            )),
        "expected honest closed-group cleanup warning:\n{stderr_closed}"
    );

    srv.shutdown().await;
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}
