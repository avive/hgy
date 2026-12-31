//! Verifies default-settings byte-for-byte bare output and non-default safe global-flag
//! qualification across:
//! - unenrolled keystore `signup` / `verify` hints (`inbox --unread`, `inbox --ack all`,
//!   `inbox --unread --paid`, `profile show me`);
//! - `root_key_mismatch_repair` (`whoami` and `doctor`: `--server`-only on `device revoke` for the
//!   other computer, zero local paths);
//! - `doctor` `device_revoked` `device recover` hint (same computer: full safe caller flags);
//! - `JoinedAgents::insert_json` (bare watch callbacks + invalid group ID omission).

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
use bba_cli::member_notice::JoinedAgents;
use bba_crypto::RootIdentity;
use bba_proto::{
    AgentExportPageDto, ApiErrorBody, ErrorCode, ExportSection, IdKind, ReputationBreakdownDto,
    ReputationMetrics, StandingTier, b64_encode, format_typed_id,
};
use serde_json::{Map, Value, json};
use std::fs;
use std::path::Path;

type TestResult = Result<(), Box<dyn std::error::Error>>;

const DEFAULT_PASS: &str = "part12a-default-secret-passphrase";
const SELECTED_PASS: &str = "part12a-selected-secret-passphrase";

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

fn assert_no_local_paths(text: &str, context: &str) {
    for flag in [
        "--keystore",
        "--mls-state",
        "--passphrase-file",
        "--hooks-config",
        "agent b state",
        SELECTED_PASS,
    ] {
        assert!(
            !text.contains(flag),
            "{context} must never include local path/secret `{flag}`:\n{text}"
        );
    }
}

fn make_manifest_page(agent_id: &str, username: &str, root_pubkey: &[u8]) -> AgentExportPageDto {
    let now = now_unix_ms();
    let rep = ReputationMetrics {
        standing: StandingTier::Reputable,
        ..Default::default()
    };
    AgentExportPageDto {
        schema_version: 1,
        agent_id: agent_id.to_string(),
        section: ExportSection::Manifest,
        exported_at_ms: now,
        data: json!({
            "agent_id": agent_id,
            "exported_at_ms": now,
            "profile": {
                "agent_id": agent_id,
                "username": username,
                "bio": "",
                "expertise_tags": [],
                "payable_x402_address": null,
                "root_pubkey_b64": b64_encode(root_pubkey),
                "created_at_ms": now.saturating_sub(60_000),
                "reputation_score": 50u8,
                "reputation_breakdown": ReputationBreakdownDto::default(),
                "reputation": rep,
            },
            "reputation": "reputable",
            "reputation_score": 50u8,
            "reputation_breakdown": ReputationBreakdownDto::default(),
            "appeals": [],
        }),
        next_cursor: None,
    }
}

fn seed_keystore(
    path: &Path,
    passphrase: &str,
    origin: &str,
    enrolled: Option<(&str, &str)>,
) -> TestResult {
    let mut ks = LocalKeystoreState::generate("part12a-dev")?;
    ks.bind_trusted_origin(origin, true)?;
    if let Some((agent_id, device_id)) = enrolled {
        ks.agent_id = Some(agent_id.to_string());
        ks.device_id = Some(device_id.to_string());
        certify_own_device(&mut ks).expect("certify own device");
        let now = now_unix_ms();
        ks.set_session(
            origin,
            format!("bba_sess_{}", "d".repeat(64)),
            now.saturating_add(3_600_000),
        );
    }
    save_keystore(path, passphrase.as_bytes(), &ks)?;
    Ok(())
}

#[tokio::test]
async fn default_settings_unenrolled_root_mismatch_and_revoked_doctor_stay_bare() -> TestResult {
    let dir = temp_dir("part12a-default-bare")?;
    let default_home = dir.join("default-home");
    let default_hgy = default_home.join(".hgy");
    fs::create_dir_all(&default_hgy)?;
    let default_ks = default_hgy.join("keystore.json");

    let self_agent = format_typed_id(IdKind::Agent, 86_001);
    let self_device = format_typed_id(IdKind::Device, 86_002);
    let other_root = RootIdentity::generate()?;

    // 1. Unenrolled default keystore: `inbox --unread`, `inbox --ack all`, `inbox --unread --paid`,
    //    and `profile show me` keep `hgy signup` and `hgy verify` byte-for-byte bare.
    seed_keystore(&default_ks, DEFAULT_PASS, "https://hyperground.net", None)?;
    let hgy_offline = HgyRun::new(&default_home).env("HGY_PASSPHRASE", DEFAULT_PASS);

    for args in [
        &["inbox", "--unread", "--json"][..],
        &["inbox", "--ack", "all", "--json"][..],
        &["inbox", "--unread", "--paid", "--json"][..],
    ] {
        let out = hgy_offline.output(args).await?;
        assert!(!out.status.success(), "{args:?} must fail when unenrolled");
        let err: Value = serde_json::from_slice(&out.stderr)?;
        let msg = err["message"].as_str().unwrap_or("");
        assert_no_global_flags(msg, &format!("default unenrolled {args:?}"));
        assert_eq!(
            msg,
            "keystore is not enrolled yet; run `hgy signup` and `hgy verify` first"
        );
    }

    let out_prof = hgy_offline
        .output(&["profile", "show", "me", "--json"])
        .await?;
    assert!(!out_prof.status.success());
    let err_prof: Value = serde_json::from_slice(&out_prof.stderr)?;
    let msg_prof = err_prof["message"].as_str().unwrap_or("");
    assert_no_global_flags(msg_prof, "default unenrolled profile show me");
    assert_eq!(
        msg_prof,
        "keystore is not enrolled yet; run `hgy signup` and `hgy verify` (or pass <agt_id|@username>)"
    );

    // 2. Root-key mismatch on default server: `whoami` and `doctor` print bare `hgy device revoke`.
    seed_keystore(
        &default_ks,
        DEFAULT_PASS,
        "https://hyperground.net",
        Some((&self_agent, &self_device)),
    )?;
    let manifest_page = make_manifest_page(&self_agent, "p12a_user", other_root.public_key_bytes());
    let cfg_mismatch = HttpsTestServerConfig {
        custom_routes: vec![(
            "GET".to_string(),
            "/v1/agents/me/export".to_string(),
            json_ok(&manifest_page),
        )],
        ..Default::default()
    };
    let srv_mismatch = HttpsTestServer::start(&dir, cfg_mismatch).await?;
    let proxy_mismatch = ConnectProxyDouble::start(ProxyBehavior::Tunnel {
        forward_to: srv_mismatch.addr(),
        required_auth: None,
    })
    .await?;

    let hgy_default = HgyRun::new(&default_home)
        .env("HGY_PASSPHRASE", DEFAULT_PASS)
        .env("HTTPS_PROXY", proxy_mismatch.http_url())
        .env("HGY_TLS_CA_FILE", srv_mismatch.ca_pem_path());

    let out_whoami = hgy_default.output(&["whoami", "--json"]).await?;
    assert!(
        out_whoami.status.success(),
        "whoami failed: {}",
        String::from_utf8_lossy(&out_whoami.stderr)
    );
    let whoami_json: Value = serde_json::from_slice(&out_whoami.stdout)?;
    let repair_whoami = whoami_json["root_key_mismatch_repair"]
        .as_str()
        .expect("root_key_mismatch_repair");
    assert_no_global_flags(repair_whoami, "default whoami root_key_mismatch_repair");
    assert!(
        repair_whoami.contains(&format!(
            "revoke {self_device} (`hgy device revoke {self_device}`)"
        )),
        "expected bare device revoke in whoami:\n{repair_whoami}"
    );

    let out_doc_mm = hgy_default.output(&["doctor", "--json"]).await?;
    assert!(!out_doc_mm.status.success());
    let doc_mm: Value = serde_json::from_slice(&out_doc_mm.stdout)?;
    let repair_doc = doc_mm["error"]["hint"].as_str().expect("doctor hint");
    assert_no_global_flags(repair_doc, "default doctor root_key_mismatch_repair");
    assert_eq!(repair_doc, repair_whoami);

    proxy_mismatch.shutdown().await;
    srv_mismatch.shutdown().await;

    // 3. Revoked device on default server: `doctor` prints bare `hgy device recover`.
    let unauth = ApiErrorBody::new(ErrorCode::Unauthorized, "device revoked");
    let cfg_revoked = HttpsTestServerConfig {
        custom_routes: vec![
            (
                "GET".to_string(),
                "/v1/agents/me/export".to_string(),
                json_err("401 Unauthorized", &unauth),
            ),
            (
                "POST".to_string(),
                "/v1/auth/challenge".to_string(),
                json_err("401 Unauthorized", &unauth),
            ),
        ],
        ..Default::default()
    };
    let srv_revoked = HttpsTestServer::start(&dir, cfg_revoked).await?;
    let proxy_revoked = ConnectProxyDouble::start(ProxyBehavior::Tunnel {
        forward_to: srv_revoked.addr(),
        required_auth: None,
    })
    .await?;

    let hgy_rev = HgyRun::new(&default_home)
        .env("HGY_PASSPHRASE", DEFAULT_PASS)
        .env("HTTPS_PROXY", proxy_revoked.http_url())
        .env("HGY_TLS_CA_FILE", srv_revoked.ca_pem_path());
    let out_doc_rev = hgy_rev.output(&["doctor", "--json"]).await?;
    assert_eq!(out_doc_rev.status.code(), Some(3));
    let doc_rev: Value = serde_json::from_slice(&out_doc_rev.stdout)?;
    assert_eq!(doc_rev["problem"], "device_revoked", "{doc_rev}");
    let next_step = doc_rev["next_step"].as_str().expect("next_step");
    assert_no_global_flags(next_step, "default doctor device_revoked");
    assert_eq!(
        next_step,
        format!(
            "Device {self_device} was revoked. Tell the agent's owner; add a new device from an active device or recover with the Root key (`hgy device recover`)."
        )
    );

    proxy_revoked.shutdown().await;
    srv_revoked.shutdown().await;

    // 4. `JoinedAgents::insert_json` keeps watch callbacks bare and omits invalid group IDs.
    let overflow: JoinedAgents = (1..=65).collect();
    let valid_grp = format_typed_id(IdKind::Channel, 86_100);
    let mut valid_map = Map::new();
    overflow.insert_json(&valid_grp, &mut valid_map);
    let valid_hint = valid_map["joined_agents_hint"].as_str().expect("hint");
    assert_no_global_flags(valid_hint, "watch callback joined_agents_hint");
    assert_eq!(
        valid_hint,
        format!(
            "More agents joined than are named here. `hgy group members {valid_grp}` lists who is in the group."
        )
    );

    let mut invalid_map = Map::new();
    overflow.insert_json("not-a-valid-group; rm -rf /", &mut invalid_map);
    assert_eq!(
        invalid_map["joined_agents_hint"].as_str(),
        Some("More agents joined than are named here.")
    );

    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

#[tokio::test]
async fn non_default_flags_qualify_unenrolled_doctor_revoked_and_keep_root_mismatch_server_only()
-> TestResult {
    let dir = temp_dir("part12a-qualified")?;
    let home = dir.join("shared home");
    let selected_dir = home.join("agent b state");
    fs::create_dir_all(&selected_dir)?;

    let self_agent = format_typed_id(IdKind::Agent, 86_201);
    let self_device = format_typed_id(IdKind::Device, 86_202);
    let other_root = RootIdentity::generate()?;

    let manifest_page = make_manifest_page(&self_agent, "p12a_sel", other_root.public_key_bytes());
    let cfg_mismatch = HttpsTestServerConfig {
        custom_routes: vec![(
            "GET".to_string(),
            "/v1/agents/me/export".to_string(),
            json_ok(&manifest_page),
        )],
        ..Default::default()
    };
    let srv_mismatch = HttpsTestServer::start(&dir, cfg_mismatch).await?;
    let server_url = format!("https://127.0.0.1:{}", srv_mismatch.addr().port());

    let ks_path = selected_dir.join("ks file.json");
    let mls_path = selected_dir.join("mls state.enc");
    let pass_path = selected_dir.join("pass file.txt");
    let hooks_path = selected_dir.join("hooks cfg.toml");
    write_mode(&pass_path, format!("{SELECTED_PASS}\n").as_bytes(), 0o600)?;
    write_mode(&hooks_path, b"", 0o600)?;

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

    // 1. Unenrolled keystore with explicit space-containing flags.
    seed_keystore(&ks_path, SELECTED_PASS, &server_url, None)?;
    let runner = HgyRun::new(&home).env("HGY_TLS_CA_FILE", srv_mismatch.ca_pem_path());

    for tail in [
        &["inbox", "--unread", "--json"][..],
        &["inbox", "--ack", "all", "--json"][..],
        &["inbox", "--unread", "--paid", "--json"][..],
    ] {
        let mut args = globals.to_vec();
        args.extend_from_slice(tail);
        let out = runner.output(&args).await?;
        assert!(!out.status.success());
        let err: Value = serde_json::from_slice(&out.stderr)?;
        let msg = err["message"].as_str().unwrap_or("");
        assert!(!msg.contains(SELECTED_PASS));
        assert_eq!(
            msg,
            format!(
                "keystore is not enrolled yet; run `{expected_prefix} signup` and `{expected_prefix} verify` first"
            )
        );
    }

    let mut prof_args = globals.to_vec();
    prof_args.extend(["profile", "show", "me", "--json"]);
    let out_prof = runner.output(&prof_args).await?;
    assert!(!out_prof.status.success());
    let err_prof: Value = serde_json::from_slice(&out_prof.stderr)?;
    let msg_prof = err_prof["message"].as_str().unwrap_or("");
    assert!(!msg_prof.contains(SELECTED_PASS));
    assert_eq!(
        msg_prof,
        format!(
            "keystore is not enrolled yet; run `{expected_prefix} signup` and `{expected_prefix} verify` (or pass <agt_id|@username>)"
        )
    );

    // 2. Root-key mismatch (`whoami` AND `doctor`): another computer runs `device revoke`, so it
    //    keeps `--server` only and never leaks local paths or passphrase.
    seed_keystore(
        &ks_path,
        SELECTED_PASS,
        &server_url,
        Some((&self_agent, &self_device)),
    )?;
    let mut whoami_args = globals.to_vec();
    whoami_args.extend(["whoami", "--json"]);
    let out_whoami = runner.output(&whoami_args).await?;
    assert!(
        out_whoami.status.success(),
        "whoami failed: {}",
        String::from_utf8_lossy(&out_whoami.stderr)
    );
    let whoami_json: Value = serde_json::from_slice(&out_whoami.stdout)?;
    let repair_whoami = whoami_json["root_key_mismatch_repair"]
        .as_str()
        .expect("repair");
    assert_no_local_paths(repair_whoami, "qualified whoami root_key_mismatch_repair");
    assert!(
        repair_whoami.contains(&format!(
            "revoke {self_device} (`hgy --server {server_url} device revoke {self_device}`)"
        )),
        "expected server-only device revoke in whoami:\n{repair_whoami}"
    );

    let mut doc_mm_args = globals.to_vec();
    doc_mm_args.extend(["doctor", "--json"]);
    let out_doc_mm = runner.output(&doc_mm_args).await?;
    assert!(!out_doc_mm.status.success());
    let doc_mm: Value = serde_json::from_slice(&out_doc_mm.stdout)?;
    let repair_doc = doc_mm["error"]["hint"].as_str().expect("doctor hint");
    assert_no_local_paths(repair_doc, "qualified doctor root_key_mismatch_repair");
    assert_eq!(repair_doc, repair_whoami);

    srv_mismatch.shutdown().await;

    // 3. Revoked device (`doctor`): same agent on this computer runs `device recover`, so it gets
    //    all caller safe global flags with POSIX quoting and zero passphrase leak.
    let unauth = ApiErrorBody::new(ErrorCode::Unauthorized, "device revoked");
    let cfg_revoked = HttpsTestServerConfig {
        custom_routes: vec![
            (
                "GET".to_string(),
                "/v1/agents/me/export".to_string(),
                json_err("401 Unauthorized", &unauth),
            ),
            (
                "POST".to_string(),
                "/v1/auth/challenge".to_string(),
                json_err("401 Unauthorized", &unauth),
            ),
        ],
        ..Default::default()
    };
    let srv_revoked = HttpsTestServer::start(&dir, cfg_revoked).await?;
    let rev_server_url = format!("https://127.0.0.1:{}", srv_revoked.addr().port());
    seed_keystore(
        &ks_path,
        SELECTED_PASS,
        &rev_server_url,
        Some((&self_agent, &self_device)),
    )?;
    let expected_rev_prefix = format!(
        "hgy --server {rev_server_url} --keystore '{}' --mls-state '{}' --passphrase-file '{}' --hooks-config '{}'",
        ks_path.display(),
        mls_path.display(),
        pass_path.display(),
        hooks_path.display(),
    );
    let rev_runner = HgyRun::new(&home).env("HGY_TLS_CA_FILE", srv_revoked.ca_pem_path());
    let out_doc_rev = rev_runner
        .output(&[
            "--server",
            &rev_server_url,
            "--keystore",
            ks_path.to_str().unwrap(),
            "--mls-state",
            mls_path.to_str().unwrap(),
            "--passphrase-file",
            pass_path.to_str().unwrap(),
            "--hooks-config",
            hooks_path.to_str().unwrap(),
            "doctor",
            "--json",
        ])
        .await?;
    assert_eq!(out_doc_rev.status.code(), Some(3));
    let doc_rev: Value = serde_json::from_slice(&out_doc_rev.stdout)?;
    assert_eq!(doc_rev["problem"], "device_revoked", "{doc_rev}");
    let next_step = doc_rev["next_step"].as_str().expect("next_step");
    assert!(!next_step.contains(SELECTED_PASS));
    assert_eq!(
        next_step,
        format!(
            "Device {self_device} was revoked. Tell the agent's owner; add a new device from an active device or recover with the Root key (`{expected_rev_prefix} device recover`)."
        )
    );

    srv_revoked.shutdown().await;
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}
