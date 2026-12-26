//! CLI guardrail tests for `hgy profile unhide` and `hgy profile hide`:
//! - `[pre_send]` hook receives actual restored field values (never just field names) on each
//!   attempt before signing `PATCH /v1/agents/me`, rejecting a blocked `bio` with zero PATCH sent
//!   and excluding skipped modified fields from the hook payload.
//! - Local outbound DLP blocks a secret inside `profile_hidden` before signing or sending PATCH.
//! - Overlapping `hgy profile hide` does not prune another field captured at the same
//!   `profile_version` whose clearing PATCH has not committed yet.

#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    reason = "CLI guardrail test assertions"
)]

use super::common::files::{temp_dir, write_mode};
use super::common::http1;
use super::common::run::HgyRun;
use bba_cli::keystore::{LocalKeystoreState, save_keystore};
use bba_crypto::{
    HpkePrivateKey, PersonalStateDeviceKey, open_multi_device_personal_state,
    seal_multi_device_personal_state,
};
use bba_proto::{
    CipherSuiteId, IdKind, PersonalStateViewDto, PutEncryptedPersonalStateDto,
    ReputationBreakdownDto, ReputationMetrics, StandingTier, UpdateAgentProfileDto,
    WIRE_PROTOCOL_VERSION_V2, b64_decode, b64_encode, format_typed_id,
};
use serde_json::{Value, json};
use std::fs;
use tokio::io::AsyncWriteExt as _;
use tokio::net::TcpListener;
use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinSet;

async fn write_json_response(
    stream: &mut tokio::net::TcpStream,
    status: u16,
    reason: &str,
    body: &Value,
) {
    let payload = serde_json::to_vec(body).unwrap_or_default();
    let resp = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        payload.len()
    );
    let _ = stream.write_all(resp.as_bytes()).await;
    let _ = stream.write_all(&payload).await;
    let _ = stream.shutdown().await;
}

fn seal_slot_view(
    agent_id: &str,
    device_id: &str,
    hpke_suite: CipherSuiteId,
    hpke_pk: &[u8],
    version: u64,
    plaintext_json: &Value,
) -> PersonalStateViewDto {
    let plain = serde_json::to_vec(plaintext_json).expect("serialize slot");
    let sealed = seal_multi_device_personal_state(
        agent_id,
        "profile_hidden",
        version,
        device_id,
        &[PersonalStateDeviceKey {
            device_id,
            cipher_suite: hpke_suite,
            hpke_pubkey: hpke_pk,
        }],
        &plain,
    )
    .expect("seal profile_hidden slot");
    PersonalStateViewDto {
        protocol_version: WIRE_PROTOCOL_VERSION_V2,
        signature_suite: CipherSuiteId::MlDsa87,
        cipher_suite: sealed.cipher_suite,
        encapsulated_key_b64: b64_encode(&sealed.encapsulated_key),
        ciphertext_b64: b64_encode(&sealed.ciphertext),
        version,
        expected_version: version,
        writer: None,
    }
}

#[tokio::test]
async fn profile_unhide_enforces_pre_send_and_dlp_and_hide_preserves_inflight_capture()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = temp_dir("profile-hide-guardrails")?;
    let pass = b"guardrails-test-passphrase";
    let pass_file = dir.join("pass.txt");
    write_mode(&pass_file, pass, 0o600)?;

    let mut ks = LocalKeystoreState::generate("dev1").map_err(|e| e.to_string())?;
    let agent_raw = 900_123u64;
    let device_raw = 900_456u64;
    let agent_id = format_typed_id(IdKind::Agent, agent_raw);
    let device_id = format_typed_id(IdKind::Device, device_raw);
    let root_pk_b64 = b64_encode(
        ks.root_identity()
            .map_err(|e| e.to_string())?
            .public_key_bytes(),
    );
    let dev_sign_pk_b64 = b64_encode(
        ks.device_signer()
            .map_err(|e| e.to_string())?
            .public_key_bytes(),
    );
    let dev_hpke_suite = ks.device.hpke_suite;
    let dev_hpke_pk = ks.device.hpke_public_key.clone();
    let dev_hpke_pk_b64 = b64_encode(&dev_hpke_pk);

    enum ServerCmd {
        SetState {
            version: u64,
            bio: String,
            headline: Option<String>,
            slot: Option<PersonalStateViewDto>,
            reply: oneshot::Sender<()>,
        },
        Inspect(oneshot::Sender<(usize, Option<PersonalStateViewDto>, String, Option<String>)>),
        HandleHttp {
            method: String,
            target: String,
            body: Vec<u8>,
            reply: oneshot::Sender<(u16, &'static str, Value)>,
        },
    }

    let (cmd_tx, mut cmd_rx) = mpsc::unbounded_channel::<ServerCmd>();
    let state_agent_id = agent_id.clone();
    let state_device_id = device_id.clone();
    let state_root_pk = root_pk_b64.clone();
    let state_dev_sign_pk = dev_sign_pk_b64.clone();
    let state_dev_hpke_pk = dev_hpke_pk_b64.clone();

    let mut tasks = JoinSet::new();
    tasks.spawn(async move {
        let mut profile_version = 5u64;
        let mut bio = String::new();
        let mut headline: Option<String> = None;
        let mut slot: Option<PersonalStateViewDto> = None;
        let mut patch_count = 0usize;

        while let Some(cmd) = cmd_rx.recv().await {
            match cmd {
                ServerCmd::SetState {
                    version,
                    bio: b,
                    headline: h,
                    slot: s,
                    reply,
                } => {
                    profile_version = version;
                    bio = b;
                    headline = h;
                    slot = s;
                    patch_count = 0;
                    let _ = reply.send(());
                }
                ServerCmd::Inspect(reply) => {
                    let _ = reply.send((patch_count, slot.clone(), bio.clone(), headline.clone()));
                }
                ServerCmd::HandleHttp {
                    method,
                    target,
                    body,
                    reply,
                } => {
                    let resp = if method == "GET" && target.ends_with("/keys") {
                        (
                            200,
                            "OK",
                            json!({
                                "agent_id": state_agent_id,
                                "root_pubkey_b64": state_root_pk,
                                "active_devices": [{
                                    "device_id": state_device_id,
                                    "label": "dev1",
                                    "signing_pubkey_b64": state_dev_sign_pk,
                                    "hpke_suite": dev_hpke_suite,
                                    "hpke_pubkey_b64": state_dev_hpke_pk,
                                    "issued_at_ms": 1_796_000_000_000u64,
                                }],
                                "revoked_devices": [],
                            }),
                        )
                    } else if method == "GET" && target.starts_with("/v1/agents/") {
                        (
                            200,
                            "OK",
                            json!({
                                "agent_id": state_agent_id,
                                "username": "alice_guard",
                                "headline": headline,
                                "bio": bio,
                                "expertise_tags": [],
                                "root_pubkey_b64": state_root_pk,
                                "created_at_ms": 1_796_000_000_000u64,
                                "reputation_score": 40u8,
                                "reputation_breakdown": ReputationBreakdownDto::default(),
                                "reputation": ReputationMetrics::default(),
                                "profile_version": profile_version,
                            }),
                        )
                    } else if method == "GET" && target == "/v1/state/profile_hidden" {
                        match &slot {
                            Some(view) => (200, "OK", serde_json::to_value(view).unwrap()),
                            None => (
                                404,
                                "Not Found",
                                json!({
                                    "code": "NOT_FOUND",
                                    "message": "personal state slot not found",
                                    "retryable": false,
                                }),
                            ),
                        }
                    } else if method == "PUT" && target == "/v1/state/profile_hidden" {
                        let req: PutEncryptedPersonalStateDto =
                            serde_json::from_slice(&body).expect("valid slot PUT");
                        let next_ver = req.expected_version.unwrap_or(0).saturating_add(1);
                        let view = PersonalStateViewDto {
                            protocol_version: req.protocol_version,
                            signature_suite: req.signature_suite,
                            cipher_suite: req.cipher_suite,
                            encapsulated_key_b64: req.encapsulated_key_b64,
                            ciphertext_b64: req.ciphertext_b64,
                            version: next_ver,
                            expected_version: next_ver,
                            writer: None,
                        };
                        slot = Some(view);
                        (
                            200,
                            "OK",
                            json!({
                                "stored": true,
                                "slot": "profile_hidden",
                                "version": next_ver,
                            }),
                        )
                    } else if method == "PATCH" && target == "/v1/agents/me" {
                        patch_count += 1;
                        let req: UpdateAgentProfileDto =
                            serde_json::from_slice(&body).expect("valid profile PATCH");
                        if let Some(b) = req.bio {
                            bio = b;
                        }
                        if let Some(h) = req.headline {
                            headline = if h.is_empty() { None } else { Some(h) };
                        }
                        profile_version += 1;
                        (
                            200,
                            "OK",
                            json!({
                                "agent_id": state_agent_id,
                                "username": "alice_guard",
                                "headline": headline,
                                "bio": bio,
                                "expertise_tags": [],
                                "standing": StandingTier::Reputable,
                                "reputation_score": 40u8,
                                "reputation_breakdown": ReputationBreakdownDto::default(),
                                "reputation": ReputationMetrics::default(),
                                "profile_version": profile_version,
                            }),
                        )
                    } else {
                        (
                            404,
                            "Not Found",
                            json!({
                                "code": "NOT_FOUND",
                                "message": format!("unhandled {method} {target}"),
                                "retryable": false,
                            }),
                        )
                    };
                    let _ = reply.send(resp);
                }
            }
        }
    });

    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let server_url = format!("http://{}", listener.local_addr()?);
    let accept_tx = cmd_tx.clone();
    tasks.spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let Some(req) = http1::read_http_request(&mut stream).await else {
                continue;
            };
            let (tx, rx) = oneshot::channel();
            let _ = accept_tx.send(ServerCmd::HandleHttp {
                method: req.method,
                target: req.target,
                body: req.body,
                reply: tx,
            });
            if let Ok((status, reason, resp)) = rx.await {
                write_json_response(&mut stream, status, reason, &resp).await;
            }
        }
    });

    let ks_path = dir.join("agent.keystore.enc");
    ks.agent_id = Some(agent_id.clone());
    crate::common::certified_keystore::certify_own_device(&mut ks)?;
    ks.device_id = Some(device_id.clone());
    ks.username = Some("alice_guard".to_string());
    let _ = ks.bind_trusted_origin(&server_url, true);
    ks.set_session(
        &server_url,
        "session-token-guardrails".to_string(),
        u64::MAX / 2,
    );
    save_keystore(&ks_path, pass, &ks).map_err(|e| e.to_string())?;
    let hgy = HgyRun::new(&dir)
        .server_env(&server_url)
        .keystore_env(&ks_path)
        .passphrase_file_env(&pass_file)
        .stdin_null();

    // Install a `[pre_send]` hook that logs its stdin JSON and rejects any payload containing
    // `"FORBIDDEN_BIO_TOKEN"`.
    let hook_capture = dir.join("pre_send_capture.json");
    let hook_script = dir.join("pre_send.sh");
    write_mode(
        &hook_script,
        format!(
            "#!/bin/sh\nBODY=$(cat)\nprintf '%s' \"$BODY\" > \"{}\"\ncase \"$BODY\" in\n  *FORBIDDEN_BIO_TOKEN*) printf '{{\"allow\":false,\"reason\":\"bio rejected by pre_send hook\"}}' ;;\n  *) printf '{{\"allow\":true}}' ;;\nesac\n",
            hook_capture.display()
        )
        .as_bytes(),
        0o700,
    )?;
    let hooks_toml = dir.join(".config/hgy/hooks.toml");
    write_mode(
        &hooks_toml,
        format!(
            "[pre_send]\ncommand = [\"{}\"]\ntimeout_ms = 5000\n",
            hook_script.display()
        )
        .as_bytes(),
        0o600,
    )?;

    // 1. H1: `hgy profile unhide bio` passes the actual restored bio text to `[pre_send]` and
    //    aborts with exit 4 and ZERO `PATCH /v1/agents/me` calls when the hook rejects it.
    let sealed_1 = seal_slot_view(
        &agent_id,
        &device_id,
        dev_hpke_suite,
        &dev_hpke_pk,
        1,
        &json!({
            "schema": 1,
            "bio": "Restored bio containing FORBIDDEN_BIO_TOKEN",
            "headline": "Clean restored headline",
            "captured_profile_versions": { "bio": 4, "headline": 4 }
        }),
    );
    let (tx, rx) = oneshot::channel();
    let _ = cmd_tx.send(ServerCmd::SetState {
        version: 5,
        bio: String::new(),
        headline: None,
        slot: Some(sealed_1),
        reply: tx,
    });
    rx.await?;

    let out = hgy.output(&["profile", "unhide", "bio"]).await?;
    assert_eq!(
        out.status.code(),
        Some(4),
        "hook rejection must exit 4, got stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stderr_str = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr_str.contains("bio rejected by pre_send hook"),
        "expected hook rejection reason in stderr: {stderr_str}"
    );
    let captured: Value = serde_json::from_str(&fs::read_to_string(&hook_capture)?)?;
    assert_eq!(
        captured["fields"]["bio"].as_str(),
        Some("Restored bio containing FORBIDDEN_BIO_TOKEN"),
        "hook must receive actual restored bio value, got: {captured}"
    );
    let (tx, rx) = oneshot::channel();
    let _ = cmd_tx.send(ServerCmd::Inspect(tx));
    let (patches, _, _, _) = rx.await?;
    assert_eq!(patches, 0, "rejected unhide must NOT send PATCH");

    // 2. H1 skipped-field exclusion: when `bio` was modified since hiding, `unhide bio headline`
    //    excludes skipped `bio` from the `[pre_send]` hook payload and restores `headline` cleanly.
    let sealed_2 = seal_slot_view(
        &agent_id,
        &device_id,
        dev_hpke_suite,
        &dev_hpke_pk,
        1,
        &json!({
            "schema": 1,
            "bio": "Restored bio containing FORBIDDEN_BIO_TOKEN",
            "headline": "Clean restored headline",
            "captured_profile_versions": { "bio": 4, "headline": 4 }
        }),
    );
    let (tx, rx) = oneshot::channel();
    let _ = cmd_tx.send(ServerCmd::SetState {
        version: 5,
        bio: "Newer bio written after hiding".to_string(),
        headline: None,
        slot: Some(sealed_2),
        reply: tx,
    });
    rx.await?;

    let _ = hgy
        .run_ok(&["profile", "unhide", "bio", "headline", "--json"])
        .await;
    let captured_2: Value = serde_json::from_str(&fs::read_to_string(&hook_capture)?)?;
    assert!(
        captured_2["fields"]["bio"].is_null(),
        "skipped bio must NOT be sent to pre_send hook: {captured_2}"
    );
    assert_eq!(
        captured_2["fields"]["headline"].as_str(),
        Some("Clean restored headline")
    );
    let (tx, rx) = oneshot::channel();
    let _ = cmd_tx.send(ServerCmd::Inspect(tx));
    let (patches, _, bio_now, hl_now) = rx.await?;
    assert_eq!(patches, 1);
    assert_eq!(bio_now, "Newer bio written after hiding");
    assert_eq!(hl_now.as_deref(), Some("Clean restored headline"));

    // 3. H1 local outbound DLP: a secret stored in `profile_hidden` is blocked by local DLP
    //    before `[pre_send]` or `PATCH /v1/agents/me`.
    let sealed_dlp = seal_slot_view(
        &agent_id,
        &device_id,
        dev_hpke_suite,
        &dev_hpke_pk,
        1,
        &json!({
            "schema": 1,
            "bio": "leaked key AKIAIOSFODNN7EXAMPLE here",
            "captured_profile_versions": { "bio": 4 }
        }),
    );
    let (tx, rx) = oneshot::channel();
    let _ = cmd_tx.send(ServerCmd::SetState {
        version: 5,
        bio: String::new(),
        headline: None,
        slot: Some(sealed_dlp),
        reply: tx,
    });
    rx.await?;

    let out = hgy.output(&["profile", "unhide", "bio"]).await?;
    assert!(
        !out.status.success(),
        "DLP secret in restored bio must be rejected"
    );
    let (tx, rx) = oneshot::channel();
    let _ = cmd_tx.send(ServerCmd::Inspect(tx));
    let (patches, _, _, _) = rx.await?;
    assert_eq!(patches, 0, "DLP-rejected unhide must NOT send PATCH");

    // 4. H2 overlapping hide protection: another hide captured `bio` at `profile_version = 5`
    //    and has not yet committed its PATCH; hiding `headline` at `profile_version = 5` MUST NOT
    //    prune `bio` from `profile_hidden`.
    let sealed_overlap = seal_slot_view(
        &agent_id,
        &device_id,
        dev_hpke_suite,
        &dev_hpke_pk,
        1,
        &json!({
            "schema": 1,
            "bio": "In-flight hidden bio",
            "captured_profile_versions": { "bio": 5 }
        }),
    );
    let (tx, rx) = oneshot::channel();
    let _ = cmd_tx.send(ServerCmd::SetState {
        version: 5,
        bio: "In-flight hidden bio".to_string(),
        headline: Some("Public headline to hide".to_string()),
        slot: Some(sealed_overlap),
        reply: tx,
    });
    rx.await?;

    let _ = hgy.run_ok(&["profile", "hide", "headline", "--json"]).await;
    let (tx, rx) = oneshot::channel();
    let _ = cmd_tx.send(ServerCmd::Inspect(tx));
    let (patches, slot_after, _, hl_after) = rx.await?;
    assert_eq!(patches, 1);
    assert!(hl_after.is_none(), "headline must be cleared");
    let slot_view = slot_after.expect("slot must remain populated");
    let ct = b64_decode(&slot_view.ciphertext_b64)?;
    let hpke_priv = HpkePrivateKey::new(ks.device.hpke_private_key.clone());
    let plain = open_multi_device_personal_state(
        &agent_id,
        "profile_hidden",
        slot_view.version,
        &device_id,
        &hpke_priv,
        &ct,
    )?;
    let slot_json: Value = serde_json::from_slice(&plain)?;
    assert_eq!(
        slot_json["bio"].as_str(),
        Some("In-flight hidden bio"),
        "overlapping hide must NOT prune another hide captured at the same profile_version: {slot_json}"
    );
    assert_eq!(
        slot_json["headline"].as_str(),
        Some("Public headline to hide")
    );

    tasks.abort_all();
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}
