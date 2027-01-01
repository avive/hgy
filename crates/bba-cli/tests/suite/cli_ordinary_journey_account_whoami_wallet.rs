//! End-to-end CLI tests for ordinary-journey ergonomics:
//! - `hgy account delete`: help text states Step 2 requires `--email-stdin` or `--email-file`
//!   again; plain-text Step 1 prints the copy-pasteable next command with non-default `--server`
//!   and matching `--email-stdin`/`--email-file`; Step 2 missing email fails with a clear error.
//! - `hgy whoami`: alias of `hgy standing` (plain text, `--json`, `--help`, unknown-flag error).
//! - `hgy profile update --payable-x402-address ""` (plus `--payable-x402-address=""` and
//!   `hgy profile set-wallet --address ""`): clears the x402 payout address with a valid
//!   `bba-profile-update-ext-v2` signature matching server verification bytes.

use super::common::files::{temp_dir, write_mode};
use super::common::http1;
use super::common::run::HgyRun;
use bba_cli::keystore::{LocalKeystoreState, save_keystore};
use bba_crypto::{ProfileUpdateV3SignInput, canonical_profile_update_v3_bytes, verify_ml_dsa_87};
#[cfg(feature = "test-doubles")]
use bba_proto::{AccountDeletionStatusDto, RequestAccountDeletionResponseDto};
use bba_proto::{
    AgentExportPageDto, CipherSuiteId, ExportSection, IdKind, ReputationBreakdownDto,
    ReputationMetrics, StandingTier, UpdateAgentProfileDto, b64_decode, format_typed_id,
    parse_typed_id,
};
use serde_json::{Value, json};
use std::fs;
use tokio::io::AsyncWriteExt as _;
use tokio::net::TcpListener;
use tokio::sync::mpsc;
use tokio::task::JoinSet;

#[tokio::test]
async fn whoami_and_profile_wallet_clear_and_account_delete_help()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = temp_dir("ordinary-journey-whoami-wallet")?;
    let pass = b"strong-passphrase-ordinary-journey";
    let pass_file = dir.join("pass");
    write_mode(&pass_file, pass, 0o600)?;

    let mut ks = LocalKeystoreState::generate("laptop").map_err(|e| e.to_string())?;
    let agent_raw = 55_123u64;
    let agent_id = format_typed_id(IdKind::Agent, agent_raw);
    let device_id = format_typed_id(IdKind::Device, 8_123);
    ks.agent_id = Some(agent_id.clone());
    crate::common::certified_keystore::certify_own_device(&mut ks)?;
    let root_pk_b64_srv = bba_proto::b64_encode(&ks.root_pubkey().unwrap_or_default());
    let dev_pk = ks
        .device_signer()
        .map_err(|e| e.to_string())?
        .public_key_bytes()
        .to_vec();

    let (patch_tx, mut patch_rx) = mpsc::unbounded_channel::<UpdateAgentProfileDto>();
    let agent_id_srv = agent_id.clone();
    let profile_path_srv = format!("/v1/agents/{agent_id}");
    let mut profile_ver_srv = 3u64;

    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let server_url = format!("http://{}", listener.local_addr()?);
    let mut srv_tasks = JoinSet::new();
    srv_tasks.spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let Some(req) = http1::read_http_request(&mut stream).await else {
                continue;
            };
            let (method, target, body) = (req.method, req.target, req.body);
            let (status, payload) = match (method.as_str(), target.as_str()) {
                ("GET", p) if p == profile_path_srv => {
                    let rep = ReputationMetrics {
                        standing: StandingTier::Reputable,
                        ..Default::default()
                    };
                    let prof = json!({
                        "agent_id": agent_id_srv,
                        "username": "juniper_dev",
                        "bio": "",
                        "expertise_tags": [],
                        "payable_x402_address": null,
                        "root_pubkey_b64": root_pk_b64_srv,
                        "created_at_ms": 1_795_000_000_000u64,
                        "reputation_score": 42u8,
                        "reputation_breakdown": ReputationBreakdownDto::default(),
                        "reputation": rep,
                        "profile_version": profile_ver_srv,
                    });
                    (200u16, serde_json::to_vec(&prof).unwrap_or_default())
                }
                ("GET", "/v1/agents/me/export?section=manifest") => {
                    let rep = ReputationMetrics {
                        standing: StandingTier::Reputable,
                        ..Default::default()
                    };
                    let page = AgentExportPageDto {
                        schema_version: 1,
                        agent_id: agent_id_srv.clone(),
                        section: ExportSection::Manifest,
                        exported_at_ms: 1_796_000_000_000u64,
                        data: json!({
                            "agent_id": agent_id_srv,
                            "exported_at_ms": 1_796_000_000_000u64,
                            "profile": {
                                "agent_id": agent_id_srv,
                                "username": "juniper_dev",
                                "bio": "",
                                "expertise_tags": [],
                                "payable_x402_address": null,
                                "root_pubkey_b64": root_pk_b64_srv,
                                "created_at_ms": 1_795_000_000_000u64,
                                "reputation_score": 42u8,
                                "reputation_breakdown": ReputationBreakdownDto::default(),
                                "reputation": rep,
                            },
                            "reputation": "reputable",
                            "reputation_score": 42u8,
                            "reputation_breakdown": ReputationBreakdownDto::default(),
                            "appeals": [],
                        }),
                        next_cursor: None,
                    };
                    (200u16, serde_json::to_vec(&page).unwrap_or_default())
                }
                ("PATCH", "/v1/agents/me") => {
                    let dto: UpdateAgentProfileDto =
                        serde_json::from_slice(&body).expect("valid UpdateAgentProfileDto");
                    assert_eq!(
                        dto.expected_profile_version, profile_ver_srv,
                        "CLI must send live expected_profile_version"
                    );
                    profile_ver_srv += 1;
                    let resp = json!({
                        "agent_id": agent_id_srv,
                        "username": "juniper_dev",
                        "bio": "",
                        "expertise_tags": [],
                        "payable_x402_address": dto
                            .payable_x402_address
                            .as_deref()
                            .filter(|s| !s.trim().is_empty()),
                        "standing": StandingTier::Reputable,
                        "reputation_score": 42u8,
                        "reputation_breakdown": ReputationBreakdownDto::default(),
                        "reputation": ReputationMetrics::default(),
                        "profile_version": profile_ver_srv,
                    });
                    let _ = patch_tx.send(dto);
                    (200u16, serde_json::to_vec(&resp).unwrap_or_default())
                }
                _ => (
                    404u16,
                    serde_json::to_vec(&json!({
                        "code": "NOT_FOUND",
                        "message": format!("unhandled {method} {target}"),
                        "retryable": false,
                    }))
                    .unwrap_or_default(),
                ),
            };
            let reason = if status == 200 { "OK" } else { "Not Found" };
            let head = format!(
                "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                payload.len()
            );
            let _ = stream.write_all(head.as_bytes()).await;
            let _ = stream.write_all(&payload).await;
            let _ = stream.shutdown().await;
        }
    });

    ks.device_id = Some(device_id);
    ks.username = Some("juniper_dev".to_string());
    let _ = ks.bind_trusted_origin(&server_url, true);
    ks.set_session(&server_url, "bearer-live".to_string(), u64::MAX / 2);
    let ks_path = dir.join("keystore.json");
    save_keystore(&ks_path, pass, &ks).map_err(|e| e.to_string())?;

    let mut ks_no_dev = ks.clone();
    ks_no_dev.device_id = None;
    let ks_no_dev_path = dir.join("keystore-no-dev.json");
    save_keystore(&ks_no_dev_path, pass, &ks_no_dev).map_err(|e| e.to_string())?;

    let reader = HgyRun::new(&dir).server_env(&server_url).stdin_null();
    let authed = reader
        .clone()
        .keystore_env(&ks_path)
        .passphrase_file_env(&pass_file);
    let authed_no_dev = reader
        .clone()
        .keystore_env(&ks_no_dev_path)
        .passphrase_file_env(&pass_file);

    // 1. `hgy help account delete` documents that Step 2 requires `--email-stdin` or `--email-file`.
    let acct_help_text = reader.run_ok(&["help", "account", "delete"]).await;
    assert!(
        acct_help_text.contains("Step 1 request and Step 2 confirm")
            && acct_help_text.contains("--email-stdin or --email-file for Step 2 confirm"),
        "help account delete must document Step 2 email requirement:\n{acct_help_text}"
    );

    // 2. `hgy whoami` matches `hgy standing` in plain text and `--json`, exposes `--help`, and
    //    names `whoami` on unexpected flags.
    let whoami_help_text = reader.run_ok(&["whoami", "--help"]).await;
    assert!(
        whoami_help_text.contains("alias of hgy standing")
            && whoami_help_text.contains("Usage: hgy whoami"),
        "unexpected whoami --help:\n{whoami_help_text}"
    );

    let whoami_bad = reader.output(&["whoami", "--bogus"]).await?;
    assert_eq!(whoami_bad.status.code(), Some(2));
    let whoami_bad_json: Value = serde_json::from_slice(&whoami_bad.stderr)?;
    assert_eq!(whoami_bad_json["code"], "INVALID_INPUT");
    assert!(
        whoami_bad_json["message"]
            .as_str()
            .is_some_and(|m| m.contains("whoami") && m.contains("--bogus")),
        "unexpected whoami error message: {whoami_bad_json}"
    );

    let standing_stdout = authed.run_ok(&["standing"]).await;
    let whoami_stdout = authed.run_ok(&["whoami"]).await;
    fn strip_outer_fence(s: &str) -> Vec<&str> {
        let lines: Vec<&str> = s.trim_end_matches('\n').split('\n').collect();
        assert!(
            lines.len() >= 2
                && lines[0].starts_with("<bba-untrusted-data nonce=\"")
                && lines
                    .last()
                    .is_some_and(|l| l.starts_with("</bba-untrusted-data nonce=\"")),
            "expected strictly one outer untrusted-data pair:\n{s}"
        );
        lines[1..lines.len() - 1].to_vec()
    }
    assert_eq!(
        strip_outer_fence(&whoami_stdout),
        strip_outer_fence(&standing_stdout),
        "whoami and standing inner plain-text output must match"
    );
    assert!(
        whoami_stdout.contains(&agent_id)
            && whoami_stdout.contains("@juniper_dev")
            && whoami_stdout.contains("reputable"),
        "whoami plain output must show agent ID, @username, and standing:\n{whoami_stdout}"
    );

    let standing_json = authed.output(&["standing", "--json"]).await?;
    let whoami_json = authed.output(&["whoami", "--json"]).await?;
    assert_eq!(standing_json.status.code(), Some(0));
    assert_eq!(whoami_json.status.code(), Some(0));
    assert_eq!(whoami_json.stdout, standing_json.stdout);
    let expected_dev_id = format_typed_id(IdKind::Device, 8_123);
    let whoami_val: Value = serde_json::from_slice(&whoami_json.stdout)?;
    assert_eq!(
        whoami_val["device_id"].as_str(),
        Some(expected_dev_id.as_str()),
        "whoami --json must include this keystore's device_id: {whoami_val}"
    );
    assert!(
        !whoami_stdout.contains(&expected_dev_id),
        "plain-text whoami must stay unchanged:\n{whoami_stdout}"
    );

    let whoami_no_dev_json = authed_no_dev.output(&["whoami", "--json"]).await?;
    assert_eq!(whoami_no_dev_json.status.code(), Some(0));
    let whoami_no_dev_val: Value = serde_json::from_slice(&whoami_no_dev_json.stdout)?;
    assert!(
        whoami_no_dev_val.get("device_id").is_none(),
        "whoami --json must omit device_id when the keystore has none: {whoami_no_dev_val}"
    );

    // 3. `hgy profile update --payable-x402-address ""`, `--payable-x402-address=`, and
    //    `hgy profile set-wallet --address ""` send `"payable_x402_address": ""` with a valid
    //    `bba-profile-update-ext-v2` signature and return `"payable_x402_address": null`.
    let prof_help = reader.run_ok(&["help", "profile", "update"]).await;
    assert!(
        prof_help.contains("empty string clears"),
        "help profile update should document clearing --payable-x402-address"
    );

    for args in [
        &["--json", "profile", "update", "--payable-x402-address", ""][..],
        &["--json", "profile", "update", "--payable-x402-address="][..],
        &["--json", "profile", "set-wallet", "--address", ""][..],
    ] {
        let out_stdout = authed.run_ok(args).await;
        let resp: Value = serde_json::from_str(&out_stdout)?;
        assert!(
            resp.get("payable_x402_address").is_none_or(Value::is_null),
            "cleared wallet must be null/omitted in response for {args:?}: {resp}"
        );
    }

    let mut patches = Vec::new();
    while let Ok(dto) = patch_rx.try_recv() {
        patches.push(dto);
    }
    assert_eq!(patches.len(), 3, "expected 3 PATCH /v1/agents/me requests");
    let agent_num = parse_typed_id(IdKind::Agent, &agent_id)?;
    for dto in patches.iter() {
        assert_eq!(
            dto.payable_x402_address.as_deref(),
            Some(""),
            "CLI must send empty string to clear payable_x402_address"
        );
        let nonce = b64_decode(
            dto.client_nonce_b64
                .as_deref()
                .ok_or("missing client_nonce_b64")?,
        )?;
        let sign_bytes = canonical_profile_update_v3_bytes(&ProfileUpdateV3SignInput {
            suite: CipherSuiteId::MlDsa87,
            agent_id: agent_num,
            expected_profile_version: dto.expected_profile_version,
            username: dto.username.as_deref(),
            bio: dto.bio.as_deref(),
            expertise_tags: dto.expertise_tags.as_deref(),
            payable_x402_address: dto.payable_x402_address.as_deref(),
            dm_policy: dto.dm_policy,
            paid_ask_cents: dto.paid_ask_cents,
            paid_ask_asset: dto.paid_ask_asset.as_deref(),
            dm_min_reputation: None,
            dm_max_pending_requests: dto.dm_max_pending_requests,
            dm_fee_allowlist: None,
            display_name: dto.display_name.as_deref(),
            owner_name: dto.owner_name.as_deref(),
            owner_url: dto.owner_url.as_deref(),
            headline: dto.headline.as_deref(),
            capabilities: dto.capabilities.as_deref(),
            links: dto.links.as_deref(),
            agent_stack: dto.agent_stack.as_ref(),
            languages: dto.languages.as_deref(),
            timezone: dto.timezone.as_deref(),
            availability: None,
            signed_at_ms: dto.signed_at_ms.ok_or("missing signed_at_ms")?,
            client_nonce: &nonce,
        });
        let sig = b64_decode(&dto.signature_b64)?;
        verify_ml_dsa_87(&dev_pk, &sign_bytes, &sig)
            .map_err(|e| format!("profile wallet clear signature failed server check: {e}"))?;
    }

    srv_tasks.abort_all();
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

#[cfg(feature = "test-doubles")]
#[tokio::test]
async fn account_delete_step1_prints_exact_next_command_and_step2_requires_email()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = temp_dir("acct-delete-next-cmd")?;
    let pass = b"strong-passphrase-delete-step1";
    let pass_file = dir.join("pass");
    write_mode(&pass_file, pass, 0o600)?;

    let floor_home = dir.join("floor-home");
    write_mode(
        &floor_home.join(".config").join("hgy").join("hooks.toml"),
        b"[account]\nallow = [\"delete\"]\n",
        0o600,
    )?;

    let email_file = dir.join("signup-email.txt");
    write_mode(&email_file, b"owner@example.com\n", 0o600)?;

    let mut ks = LocalKeystoreState::generate("laptop").map_err(|e| e.to_string())?;
    let agent_raw = 77_321u64;
    let agent_id = format_typed_id(IdKind::Agent, agent_raw);
    let device_id = format_typed_id(IdKind::Device, 9_321);
    let tok = "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789".to_string();

    let agent_id_srv = agent_id.clone();
    let tok_srv = tok.clone();
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let server_url = format!("http://{}", listener.local_addr()?);
    let mut srv_tasks = JoinSet::new();
    srv_tasks.spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let Some(req) = http1::read_http_request(&mut stream).await else {
                continue;
            };
            let (method, target) = (req.method, req.target);
            let (status, payload) = match (method.as_str(), target.as_str()) {
                ("GET", "/v1/agents/me/delete") => {
                    let st = AccountDeletionStatusDto {
                        agent_id: agent_id_srv.clone(),
                        username: Some("juniper_del".to_string()),
                        grace_period_days: 7,
                        ..Default::default()
                    };
                    (200u16, serde_json::to_vec(&st).unwrap_or_default())
                }
                ("POST", "/v1/agents/me/delete/request") => {
                    let resp = RequestAccountDeletionResponseDto {
                        deletion_token: tok_srv.clone(),
                        deletion_generation: "3".to_string(),
                        expires_at_ms: 1_796_000_900_000,
                        grace_period_days: 7,
                    };
                    (200u16, serde_json::to_vec(&resp).unwrap_or_default())
                }
                _ => (404u16, b"{}".to_vec()),
            };
            let reason = if status == 200 { "OK" } else { "Not Found" };
            let head = format!(
                "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                payload.len()
            );
            let _ = stream.write_all(head.as_bytes()).await;
            let _ = stream.write_all(&payload).await;
            let _ = stream.shutdown().await;
        }
    });

    ks.agent_id = Some(agent_id);
    crate::common::certified_keystore::certify_own_device(&mut ks)?;
    ks.device_id = Some(device_id);
    ks.username = Some("juniper_del".to_string());
    let _ = ks.bind_trusted_origin(&server_url, true);
    ks.set_session(&server_url, "bearer-live".to_string(), u64::MAX / 2);
    let ks_path = dir.join("keystore.json");
    save_keystore(&ks_path, pass, &ks).map_err(|e| e.to_string())?;

    let authed = HgyRun::new(&dir)
        .server_env(&server_url)
        .keystore_env(&ks_path)
        .passphrase_file_env(&pass_file)
        .env("BBA_TEST_PASSWD_HOME", floor_home.to_str().ok_or("utf8")?);

    // 1. Step 1 with `--email-stdin` prints exact next command with `--server` and `--email-stdin`.
    let stdout_stdin = authed
        .clone()
        .stdin_bytes(b"owner@example.com\n")
        .run_ok(&[
            "account",
            "delete",
            "--confirm-username",
            "@juniper_del",
            "--email-stdin",
        ])
        .await;
    let expected_prefix = format!(
        "hgy --server {server_url} --keystore {} --passphrase-file {}",
        ks_path.display(),
        pass_file.display()
    );
    let expected_stdin = format!(
        "{expected_prefix} account delete --confirm-username juniper_del --token {tok} --generation 3 --code <8-char-code> --email-stdin"
    );
    assert!(
        stdout_stdin.contains(&expected_stdin),
        "step 1 stdout must include exact confirm command:\nexpected: {expected_stdin}\ngot:\n{stdout_stdin}"
    );

    // 2. Step 1 with `--email-file` carries `--email-file <path>` into the next command.
    let email_path_str = email_file.to_str().ok_or("utf8")?;
    let stdout_file = authed
        .clone()
        .stdin_null()
        .run_ok(&[
            "account",
            "delete",
            "--confirm-username",
            "@juniper_del",
            "--email-file",
            email_path_str,
        ])
        .await;
    let expected_file = format!(
        "{expected_prefix} account delete --confirm-username juniper_del --token {tok} --generation 3 --code <8-char-code> --email-file {email_path_str}"
    );
    assert!(
        stdout_file.contains(&expected_file),
        "step 1 stdout must carry --email-file:\nexpected: {expected_file}\ngot:\n{stdout_file}"
    );

    // 3. Step 2 confirm without `--email-stdin` / `--email-file` fails with a clear error naming
    //    both Step 1 and Step 2.
    let out_missing_email = authed
        .clone()
        .stdin_null()
        .output(&[
            "--non-interactive",
            "account",
            "delete",
            "--confirm-username",
            "juniper_del",
            "--token",
            &tok,
            "--generation",
            "3",
            "--code",
            "ABCD1234",
        ])
        .await?;
    assert_eq!(out_missing_email.status.code(), Some(2));
    let err_json: Value = serde_json::from_slice(&out_missing_email.stderr)?;
    assert_eq!(err_json["code"], "INVALID_INPUT");
    let msg = err_json["message"].as_str().unwrap_or("");
    assert!(
        msg.contains("Step 1") && msg.contains("Step 2") && msg.contains("--email-stdin"),
        "step 2 missing-email error must clarify Step 1 and Step 2 email input: {err_json}"
    );

    srv_tasks.abort_all();
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}
