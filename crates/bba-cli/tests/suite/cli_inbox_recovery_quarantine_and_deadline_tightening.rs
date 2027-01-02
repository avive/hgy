//! Focused hardening tests for:
//! - Quarantined/timed-out `[post_decrypt]` hooks and `UnsupportedVersion` MLS notices retaining
//!   local recovery copies for follow-up reads on both `hgy inbox` and direct `hgy dm read`
//!   (with an empty server) while keeping existing quarantine output intact.
//! - Inspection-time persistence of server-observed `burned_on_read` flags and shorter
//!   `expires_at_ms` deadlines into already-retained recovery entries under lock without refreshing
//!   `saved_at_ms` or resurrecting drained rows (even for opaque `--json` MLS rows).
//! - Watch DLQ `CallbackFailure` retention clamping and lock-protected pruning on `hgy watch`
//!   startup and `hgy watch --replay-dlq` across burned, timed disappearing, and non-disappearing
//!   messages.

use crate::common::callback_capture::CallbackCapture;
use crate::common::files::{now_unix_ms, temp_dir, write_mode};
use crate::common::http1::format_imf_fixdate;
use crate::common::run::hgy_bin;
use crate::common::sender_statements::{sender_keystore, sign_inbox_request};
use crate::common::shown_keys::keys_answer;
use bba_cli::hooks_state::{
    WatchDlqEntry, WatchDlqEntryKind, append_watch_dlq_entry,
    callback_failure_retain_deadlines_for_item_at_server_time, claim_watch_dlq_batch_at,
    prune_expired_watch_dlq_recovery_entries_at,
};
use bba_cli::inbox_recovery::{
    INBOX_RECOVERY_TTL_MS, InboxRecoveryContext, MAX_INBOX_RECOVERY_REFETCHABLE_ITEMS,
    RecoveredSuppressedMlsMessage, drain_recovered_inbox_items, drain_recovered_mls_messages,
    load_recovered_inbox_items_for_lane, preflight_mls_recovery, resolve_inbox_recovery_paths,
    save_suppressed_inbox_items, save_suppressed_inbox_items_with_cursors,
    save_suppressed_mls_messages, tighten_existing_recovered_inbox_deadlines,
    tighten_existing_recovered_inbox_deadlines_cached, tighten_existing_recovered_mls_deadlines,
};
use bba_cli::keystore::{LocalKeystoreState, save_keystore};
use bba_cli::mls_state::{acquire_mls_state_lock, load_or_init_mls_state};
use bba_crypto::{
    ExpectedMlsDeviceIdentity, HpkePublicKey, MlsAgentClient, PqHpkeBox, RootIdentity,
    WelcomeJoinOutcome, seal_dm_request,
};
use bba_proto::{
    ApiErrorBody, CipherSuiteId, DEFAULT_RELAY_RETENTION_MS, DmListResponseDto, DmStatus,
    DmViewDto, EncryptedGroupMessageViewDto, ErrorCode, IdKind, InboxRetentionTier,
    MlsAppPayloadV2, SealedInboxItemDto, b64_encode, encode_mls_app_payload_v2, format_typed_id,
    parse_typed_id,
};
use std::collections::BTreeMap;
use std::fs;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use tokio::io::{AsyncBufReadExt as _, AsyncWriteExt as _, BufReader};
use tokio::net::TcpListener;
use tokio::process::Command;
use tokio::sync::oneshot;
use tokio::task::JoinSet;

#[allow(
    clippy::too_many_arguments,
    reason = "test helper constructs a valid PQ-HPKE dm_request SealedInboxItemDto with explicit metadata"
)]
fn seal_dm_request_item(
    event_id: &str,
    dm_id: &str,
    sender: &LocalKeystoreState,
    recipient_agent_id: &str,
    recipient_ks: &LocalKeystoreState,
    created_at_ms: u64,
    expires_at_ms: u64,
    burned_on_read: Option<bool>,
    plaintext: &str,
) -> Result<SealedInboxItemDto, Box<dyn std::error::Error>> {
    let sender_agent_id = sender.agent_id.as_deref().ok_or("the sender's ID")?;
    let init_raw = parse_typed_id(IdKind::Agent, sender_agent_id)?;
    let recip_raw = parse_typed_id(IdKind::Agent, recipient_agent_id)?;
    let (enc, ct) = seal_dm_request(
        init_raw,
        recip_raw,
        recipient_ks.device.hpke_suite,
        &recipient_ks.device.hpke_public_key,
        plaintext.as_bytes(),
    )?;
    let mut item = SealedInboxItemDto {
        event_id: event_id.to_string(),
        lane: "dm".to_string(),
        silent: false,
        created_at_ms,
        expires_at_ms,
        cipher_suite: recipient_ks.device.hpke_suite,
        encapsulated_key_b64: b64_encode(&enc),
        ciphertext_b64: b64_encode(&ct),
        device_seals: Vec::new(),
        envelope_kind: Some("dm_request".to_string()),
        context_id: Some(dm_id.to_string()),
        dm_initiator_agent_id: Some(sender_agent_id.to_string()),
        dm_recipient_agent_id: Some(recipient_agent_id.to_string()),
        burned_on_read,
        disappearing: None,
        msg_id: None,
        sender_proof: None,
        milestone_submitted: None,
        bounty_id: None,
    };
    sign_inbox_request(sender, &mut item);
    Ok(item)
}

#[allow(
    clippy::too_many_arguments,
    reason = "test helper constructs a valid PQ-HPKE inbox_alert SealedInboxItemDto with explicit metadata"
)]
fn seal_inbox_alert_item(
    event_id: &str,
    lane: &str,
    recipient_agent_id: &str,
    recipient_ks: &LocalKeystoreState,
    created_at_ms: u64,
    expires_at_ms: u64,
    burned_on_read: Option<bool>,
    plaintext: &str,
) -> Result<SealedInboxItemDto, Box<dyn std::error::Error>> {
    let aad = format!("bba:inbox:{recipient_agent_id}:{lane}:{event_id}");
    let mut hpke = PqHpkeBox::for_suite(recipient_ks.device.hpke_suite)?;
    let (enc, ct) = hpke.seal_oneshot(
        &HpkePublicKey::new(recipient_ks.device.hpke_public_key.clone()),
        b"bba-inbox-alert-v1",
        aad.as_bytes(),
        plaintext.as_bytes(),
    )?;
    Ok(SealedInboxItemDto {
        event_id: event_id.to_string(),
        lane: lane.to_string(),
        silent: false,
        created_at_ms,
        expires_at_ms,
        cipher_suite: recipient_ks.device.hpke_suite,
        encapsulated_key_b64: b64_encode(&enc),
        ciphertext_b64: b64_encode(&ct),
        device_seals: Vec::new(),
        envelope_kind: Some("inbox_alert".to_string()),
        context_id: None,
        dm_initiator_agent_id: None,
        dm_recipient_agent_id: None,
        burned_on_read,
        disappearing: None,
        msg_id: None,
        sender_proof: None,
        milestone_submitted: None,
        bounty_id: None,
    })
}

async fn start_dynamic_mock_server(
    routes: BTreeMap<String, (u16, Vec<u8>)>,
    inbox_phase1_body: Vec<u8>,
    inbox_empty_flag: Arc<AtomicBool>,
) -> Result<(String, oneshot::Sender<()>, JoinSet<()>), Box<dyn std::error::Error>> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let (stop_tx, mut stop_rx) = oneshot::channel::<()>();
    let mut tasks = JoinSet::new();
    tasks.spawn(async move {
        loop {
            tokio::select! {
                biased;
                _ = &mut stop_rx => break,
                accepted = listener.accept() => {
                    let Ok((mut stream, _)) = accepted else {
                        break;
                    };
                    let mut reader = BufReader::new(&mut stream);
                    let mut req_line = String::new();
                    if reader.read_line(&mut req_line).await.unwrap_or(0) == 0 {
                        continue;
                    }
                    let mut req_parts = req_line.split_whitespace();
                    let method = req_parts.next().unwrap_or("GET").to_string();
                    let path = req_parts.next().unwrap_or("/").to_string();
                    loop {
                        let mut hdr = String::new();
                        if reader.read_line(&mut hdr).await.unwrap_or(0) == 0
                            || hdr == "\r\n"
                            || hdr == "\n"
                        {
                            break;
                        }
                    }
                    let path_no_query = path.split('?').next().unwrap_or(&path);
                    if method == "HEAD" && path_no_query == "/v1" {
                        let date_hdr = format_imf_fixdate(now_unix_ms());
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nDate: {date_hdr}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                        );
                        let _ = stream.write_all(resp.as_bytes()).await;
                        let _ = stream.flush().await;
                        continue;
                    }
                    if path_no_query == "/v1/events/stream" {
                        let resp = "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: close\r\n\r\n: keepalive\n\n";
                        let _ = stream.write_all(resp.as_bytes()).await;
                        let _ = stream.flush().await;
                        continue;
                    }
                    let (status, body) = if path_no_query == "/v1/inbox" {
                        if inbox_empty_flag.load(Ordering::SeqCst) {
                            (200, b"[]".to_vec())
                        } else {
                            (200, inbox_phase1_body.clone())
                        }
                    } else {
                        routes
                            .get(&path)
                            .or_else(|| routes.get(path_no_query))
                            .cloned()
                            .unwrap_or_else(|| {
                                let err = ApiErrorBody::new(ErrorCode::NotFound, "mock route not found");
                                (404, serde_json::to_vec(&err).unwrap_or_default())
                            })
                    };
                    let reason = match status {
                        200 => "OK",
                        404 => "Not Found",
                        _ => "Error",
                    };
                    let resp_head = format!(
                        "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        body.len()
                    );
                    let _ = stream.write_all(resp_head.as_bytes()).await;
                    let _ = stream.write_all(&body).await;
                    let _ = stream.flush().await;
                }
            }
        }
    });
    Ok((format!("http://{addr}"), stop_tx, tasks))
}

#[tokio::test]
async fn timed_out_post_decrypt_hook_and_unsupported_version_retain_recovery_for_retry()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = temp_dir("quarantine-retry")?;
    let pass = "quarantine-retry-pass-99";
    let ks_path = dir.join("keystore.json");
    let mls_path = dir.join("mls-state.enc");
    let hooks_path = dir.join("hooks.toml");
    let timeout_script = dir.join("timeout_hook.sh");
    let allow_script = dir.join("allow_hook.sh");
    write_mode(&timeout_script, b"#!/bin/sh\nsleep 2\n", 0o700)?;
    write_mode(
        &allow_script,
        b"#!/bin/sh\nprintf '{\"allow\":true,\"quarantine\":false}\\n'\n",
        0o700,
    )?;

    let write_hooks = |script: &Path, timeout_ms: u64| -> Result<(), std::io::Error> {
        let toml = format!(
            "[post_decrypt]\ncommand = [\"{}\"]\ntimeout_ms = {timeout_ms}\n",
            script.display()
        );
        write_mode(&hooks_path, toml.as_bytes(), 0o600)
    };
    write_hooks(&timeout_script, 250)?;

    let alice_id = format_typed_id(IdKind::Agent, 5101);
    let alice_ks = sender_keystore(&alice_id);
    let bob_id = format_typed_id(IdKind::Agent, 5102);
    let alice_dev = format_typed_id(IdKind::Device, 6101);
    let bob_dev = format_typed_id(IdKind::Device, 6102);
    let dm_id = format_typed_id(IdKind::Dm, 7101);
    let chn_id = format_typed_id(IdKind::Channel, 8101);

    // Build Bob's keystore & real 2-party PQ-MLS group so read-only inbox MLS decryption AND
    // direct `hgy dm read` both run cleanly offline against an empty server.
    let mut bob_ks = LocalKeystoreState::generate("bob-dev").map_err(std::io::Error::other)?;
    bob_ks.agent_id = Some(bob_id.clone());
    crate::common::certified_keystore::certify_own_device(&mut bob_ks)?;
    bob_ks.device_id = Some(bob_dev.clone());
    let bob_signer = bob_ks.device_signer().map_err(std::io::Error::other)?;
    let bob_sig_pk = bob_signer.public_key_bytes().to_vec();

    let alice_signer = RootIdentity::generate()?;
    let alice_sig_pk = alice_signer.public_key_bytes().to_vec();
    let mut alice_mls = MlsAgentClient::new_bound(5101, 6101, &alice_signer)?;
    let mut bob_mls = MlsAgentClient::new_bound(5102, 6102, &bob_signer)?;
    let bob_kp = bob_mls.create_key_package_bytes(false)?;
    let mut alice_group = alice_mls.create_group_for_ds()?;
    let bob_expected = ExpectedMlsDeviceIdentity {
        agent_id: 5102,
        device_id: 6102,
        device_signing_pubkey: bob_sig_pk.clone(),
    };
    let staged = alice_mls.stage_add_members_from_key_package_bytes(
        &mut alice_group,
        &[(bob_kp.as_slice(), &bob_expected)],
    )?;
    alice_mls.merge_pending_commit(&mut alice_group)?;
    let joined_gid = match bob_mls.join_from_welcome_bytes(
        &staged.welcome_bytes,
        Some(&staged.ratchet_tree_bytes),
        |aid, did| {
            if aid == 5101 && did == 6101 {
                Some(alice_sig_pk.clone())
            } else if aid == 5102 && did == 6102 {
                Some(bob_sig_pk.clone())
            } else {
                None
            }
        },
    )? {
        WelcomeJoinOutcome::Joined(grp) => grp.group_id().as_slice().to_vec(),
        WelcomeJoinOutcome::AlreadyJoined { group_id, .. } => group_id,
    };

    let mls_secret = "BURNED_INBOX_MLS_RECOVERED_AFTER_HOOK_FIX";
    let mls_payload = encode_mls_app_payload_v2(&MlsAppPayloadV2::Message {
        body: mls_secret.to_string(),
        reply_to: None,
        quote: None,
    })?;
    let mls_ct = alice_mls.encrypt_application_bytes(&mut alice_group, &mls_payload)?;

    let future_payload = br#"{"schema":"bba.mls.payload.v99","body":"future"}"#;
    let future_mls_ct = alice_mls.encrypt_application_bytes(&mut alice_group, future_payload)?;

    let now = now_unix_ms();
    let dm_view = DmViewDto {
        dm_id: dm_id.clone(),
        group_id: Some(chn_id.clone()),
        initiator_agent_id: alice_id.clone(),
        recipient_agent_id: bob_id.clone(),
        status: DmStatus::Active,
        paid_ask_cents: None,
        paid_ask_asset: None,
        accepted_pay_to: None,
        payment_deadline_ms: None,
        payment_tx_hash: None,
        refund_tx_hash: None,
        auto_delete_ttl_ms: None,
        cipher_suite: None,
        encapsulated_key_b64: None,
        ciphertext_b64: None,
        device_seals: Vec::new(),
        created_at_ms: now,
        updated_at_ms: now,
        expires_at_ms: now + DEFAULT_RELAY_RETENTION_MS,
        receipt_only: false,
        terminal_receipt_reason: None,
        receipt_sha384_hex: None,
        reply_by_ms: None,
        reply_state: None,
        reply_price_cents: None,
        silent: false,
        initiator_verified_identity: None,
        sender_proof: None,
        reply_answered_at_ms: None,
        attached_payment: None,
        ended_at_ms: None,
    };
    let mut routes: BTreeMap<String, (u16, Vec<u8>)> = BTreeMap::new();
    routes.insert(
        "/v1/dms".to_string(),
        (
            200,
            serde_json::to_vec(&DmListResponseDto {
                dms: vec![dm_view],
                next_cursor: None,
            })?,
        ),
    );
    routes.insert(
        format!("/v1/agents/{alice_id}/keys"),
        (200, serde_json::to_vec(&keys_answer(&alice_ks))?),
    );
    routes.insert(format!("/v1/dms/{dm_id}/messages"), (200, b"[]".to_vec()));
    routes.insert(
        format!("/v1/groups/{chn_id}/mls/commits"),
        (200, b"[]".to_vec()),
    );
    routes.insert(
        format!("/v1/groups/{chn_id}/mls/welcomes"),
        (200, b"[]".to_vec()),
    );
    routes.insert(format!("/v1/groups/{chn_id}/docs"), (200, b"[]".to_vec()));

    let server_empty = Arc::new(AtomicBool::new(true));
    let (base_url, stop_tx, mut tasks) =
        start_dynamic_mock_server(routes, b"[]".to_vec(), server_empty).await?;

    bob_ks
        .bind_trusted_origin(&base_url, true)
        .map_err(std::io::Error::other)?;
    bob_ks.set_session(
        &base_url,
        format!("bba_sess_{}", "c".repeat(64)),
        now + 3_600_000,
    );
    save_keystore(&ks_path, pass.as_bytes(), &bob_ks).map_err(std::io::Error::other)?;

    let mls_lock = acquire_mls_state_lock(&mls_path).map_err(std::io::Error::other)?;
    let mut loaded = load_or_init_mls_state(
        &mls_path,
        pass.as_bytes(),
        &bob_id,
        &bob_dev,
        &base_url,
        &bob_signer,
        now,
        &mls_lock,
    )
    .map_err(std::io::Error::other)?;
    loaded.state.key_packages_uploaded = true;
    let mut gmap = BTreeMap::new();
    gmap.insert(chn_id.clone(), joined_gid);
    loaded
        .persist_groups_with_client_locked(&bob_mls, &gmap, pass.as_bytes(), now, &mls_lock)
        .map_err(std::io::Error::other)?;
    drop(mls_lock);

    // 1. Seed Bob's inbox recovery with burned `mls_channel`, burned `dm_request`, and burned
    //    unsupported-version `mls_channel` while server `/v1/inbox` returns `[]`.
    let evt_mls = format_typed_id(IdKind::Event, 91_001);
    let evt_dm_req = format_typed_id(IdKind::Event, 91_002);
    let evt_future = format_typed_id(IdKind::Event, 91_003);
    let dm_req_secret = "BURNED_DM_REQ_RECOVERED_AFTER_HOOK_FIX";

    let mls_item = SealedInboxItemDto {
        event_id: evt_mls.clone(),
        lane: "dm".to_string(),
        silent: false,
        created_at_ms: now,
        expires_at_ms: now,
        cipher_suite: CipherSuiteId::MlsPqCnsa2Level5,
        encapsulated_key_b64: String::new(),
        ciphertext_b64: b64_encode(&mls_ct),
        device_seals: Vec::new(),
        envelope_kind: Some("mls_group".to_string()),
        context_id: Some(chn_id.clone()),
        dm_initiator_agent_id: None,
        dm_recipient_agent_id: None,
        burned_on_read: Some(true),
        disappearing: None,
        msg_id: None,
        sender_proof: None,
        milestone_submitted: None,
        bounty_id: None,
    };
    let future_item = SealedInboxItemDto {
        event_id: evt_future.clone(),
        ciphertext_b64: b64_encode(&future_mls_ct),
        ..mls_item.clone()
    };
    let dm_req_item = seal_dm_request_item(
        &evt_dm_req,
        &dm_id,
        &alice_ks,
        &bob_id,
        &bob_ks,
        now,
        now,
        Some(true),
        dm_req_secret,
    )?;

    let rec_ctx = InboxRecoveryContext {
        keystore_path: &ks_path,
        passphrase: pass.as_bytes(),
        agent_id: &bob_id,
        device_id: &bob_dev,
        trusted_origin: &base_url,
        now_ms: now,
    };
    save_suppressed_inbox_items(
        &rec_ctx,
        &[
            (mls_item, "muted_dm".to_string()),
            (dm_req_item, "muted_dm".to_string()),
            (future_item, "muted_dm".to_string()),
        ],
    )?;

    // 1a. Plain-text `hgy inbox --include-filtered` under timed-out hook: quarantine notices MUST
    //     emit while ALL 3 items remain retained in recovery (zero drained).
    let inbox_timeout_text = Command::new(hgy_bin())
        .env_clear()
        .env("PATH", std::env::var("PATH").unwrap_or_default())
        .env("HGY_PASSPHRASE", pass)
        .env("HOME", &dir)
        .args([
            "--server",
            &base_url,
            "--keystore",
            ks_path.to_str().unwrap_or_default(),
            "--mls-state",
            mls_path.to_str().unwrap_or_default(),
            "--hooks-config",
            hooks_path.to_str().unwrap_or_default(),
            "inbox",
            "--lane",
            "dm",
            "--include-filtered",
        ])
        .output()
        .await?;
    assert_eq!(
        inbox_timeout_text.status.code(),
        Some(0),
        "inbox timeout plain-text failed: {}",
        String::from_utf8_lossy(&inbox_timeout_text.stderr)
    );
    let out_str = String::from_utf8_lossy(&inbox_timeout_text.stdout);
    assert!(
        out_str.contains("[quarantined by post_decrypt hook]"),
        "timed-out hook must preserve existing quarantine notice:\n{out_str}"
    );
    assert!(
        !out_str.contains(mls_secret) && !out_str.contains(dm_req_secret),
        "timed-out hook must not leak quarantined plaintext:\n{out_str}"
    );
    assert_eq!(
        load_recovered_inbox_items_for_lane(&rec_ctx, "dm", None)?.len(),
        3,
        "timed-out plain-text inbox inspection MUST retain all 3 recovered items"
    );

    // 1b. `--json` `hgy inbox --include-filtered` under timed-out hook: quarantined `dm_request`
    //     MUST also remain retained (not drained via `dec.quarantined_by_hook`).
    let inbox_timeout_json = Command::new(hgy_bin())
        .env_clear()
        .env("PATH", std::env::var("PATH").unwrap_or_default())
        .env("HGY_PASSPHRASE", pass)
        .env("HOME", &dir)
        .args([
            "--server",
            &base_url,
            "--keystore",
            ks_path.to_str().unwrap_or_default(),
            "--mls-state",
            mls_path.to_str().unwrap_or_default(),
            "--hooks-config",
            hooks_path.to_str().unwrap_or_default(),
            "--json",
            "inbox",
            "--lane",
            "dm",
            "--include-filtered",
        ])
        .output()
        .await?;
    assert_eq!(inbox_timeout_json.status.code(), Some(0));
    let json_str = String::from_utf8_lossy(&inbox_timeout_json.stdout);
    assert!(
        json_str.contains("[quarantined by post_decrypt hook]"),
        "JSON inspect under timed-out hook must preserve quarantine notice:\n{json_str}"
    );
    assert_eq!(
        load_recovered_inbox_items_for_lane(&rec_ctx, "dm", None)?.len(),
        3,
        "timed-out JSON inbox inspection MUST retain quarantined dm_request and opaque MLS items"
    );

    // 1c. Repair the hook and rerun plain-text `hgy inbox --include-filtered` with server STILL
    //     empty: both normal burned messages MUST now display and drain, while `evt_future`
    //     (unsupported schema notice only) MUST stay retained for a future CLI upgrade!
    write_hooks(&allow_script, 5000)?;
    let inbox_recovered = Command::new(hgy_bin())
        .env_clear()
        .env("PATH", std::env::var("PATH").unwrap_or_default())
        .env("HGY_PASSPHRASE", pass)
        .env("HOME", &dir)
        .args([
            "--server",
            &base_url,
            "--keystore",
            ks_path.to_str().unwrap_or_default(),
            "--mls-state",
            mls_path.to_str().unwrap_or_default(),
            "--hooks-config",
            hooks_path.to_str().unwrap_or_default(),
            "inbox",
            "--lane",
            "dm",
            "--include-filtered",
        ])
        .output()
        .await?;
    assert_eq!(
        inbox_recovered.status.code(),
        Some(0),
        "repaired inbox retry failed: {}",
        String::from_utf8_lossy(&inbox_recovered.stderr)
    );
    let rec_stdout = String::from_utf8_lossy(&inbox_recovered.stdout);
    assert!(
        rec_stdout.contains(mls_secret) && rec_stdout.contains(dm_req_secret),
        "repaired hook retry with empty server must display both burned messages:\n{rec_stdout}"
    );
    assert!(
        rec_stdout.contains("unsupported MLS payload schema"),
        "unsupported-version notice must still render:\n{rec_stdout}"
    );
    let remaining_inbox = load_recovered_inbox_items_for_lane(&rec_ctx, "dm", None)?;
    let remaining_ids: Vec<&str> = remaining_inbox
        .iter()
        .map(|e| e.item.event_id.as_str())
        .collect();
    assert_eq!(
        remaining_ids,
        vec![evt_future.as_str()],
        "normal recovered rows must drain after hook repair while unsupported-version row stays retained"
    );
    drain_recovered_inbox_items(&rec_ctx, &[evt_future])?;

    // 2. Direct `hgy dm read --include-filtered` with server `/v1/dms/{id}/messages` empty:
    //    timed-out hook MUST preserve quarantine output and retain burned MLS recovery; repairing
    //    the hook before expiry MUST recover and drain the normal row while keeping the
    //    unsupported-version row retained.
    write_hooks(&timeout_script, 250)?;
    let dm_now = now_unix_ms();
    let msg_normal_id = format_typed_id(IdKind::Event, 92_001);
    let msg_future_id = format_typed_id(IdKind::Event, 92_002);
    let direct_secret = "BURNED_DIRECT_MLS_RECOVERED_AFTER_HOOK_FIX";
    let direct_payload = encode_mls_app_payload_v2(&MlsAppPayloadV2::Message {
        body: direct_secret.to_string(),
        reply_to: None,
        quote: None,
    })?;
    let make_burned_mls = |msg_id: &str, raw: Vec<u8>| RecoveredSuppressedMlsMessage {
        channel_id: chn_id.clone(),
        saved_at_ms: dm_now,
        saved_server_now_ms: None,
        reason: "muted_keyword".to_string(),
        wire: EncryptedGroupMessageViewDto {
            protocol_version: Some(2),
            msg_id: msg_id.to_string(),
            mls_epoch: 1,
            sender_agent_id: alice_id.clone(),
            cipher_suite: CipherSuiteId::MlsPqCnsa2Level5,
            ciphertext_b64: "ct".to_string(),
            author_signature_b64: "sig".to_string(),
            created_at_ms: dm_now,
            expires_at_ms: dm_now,
            silent: false,
            expires_in_ms: None,
            delete_after_read_ms: Some(0),
            signing_domain: None,
            scheduled_id: None,
            deliver_at_ms: None,
            signed_at_ms: None,
            client_nonce_b64: None,
            topic: None,
        },
        sender_device_id: Some(alice_dev.clone()),
        raw_payload_bytes: raw,
    };
    let rec_ctx_dm = InboxRecoveryContext {
        now_ms: dm_now,
        ..rec_ctx
    };
    save_suppressed_mls_messages(
        &rec_ctx_dm,
        &[
            make_burned_mls(&msg_normal_id, direct_payload),
            make_burned_mls(&msg_future_id, future_payload.to_vec()),
        ],
    )?;

    let dm_timeout = Command::new(hgy_bin())
        .env_clear()
        .env("PATH", std::env::var("PATH").unwrap_or_default())
        .env("HGY_PASSPHRASE", pass)
        .env("HOME", &dir)
        .args([
            "--server",
            &base_url,
            "--keystore",
            ks_path.to_str().unwrap_or_default(),
            "--mls-state",
            mls_path.to_str().unwrap_or_default(),
            "--hooks-config",
            hooks_path.to_str().unwrap_or_default(),
            "--json",
            "dm",
            "read",
            &dm_id,
            "--include-filtered",
        ])
        .output()
        .await?;
    assert_eq!(
        dm_timeout.status.code(),
        Some(0),
        "direct dm read under timed-out hook failed: {}",
        String::from_utf8_lossy(&dm_timeout.stderr)
    );
    let dm_timeout_stdout = String::from_utf8_lossy(&dm_timeout.stdout);
    assert!(
        dm_timeout_stdout.contains("[quarantined by post_decrypt hook]")
            && dm_timeout_stdout.contains("\"quarantined\": true"),
        "direct dm read must preserve quarantine output:\n{dm_timeout_stdout}"
    );
    assert!(
        !dm_timeout_stdout.contains(direct_secret),
        "timed-out hook on direct dm read must not leak plaintext:\n{dm_timeout_stdout}"
    );
    let pf_after_timeout = preflight_mls_recovery(&rec_ctx_dm, &chn_id, None, None, true, false)?;
    assert_eq!(
        pf_after_timeout.recovered_for_channel.len(),
        2,
        "timed-out direct dm read MUST retain both recovered MLS rows"
    );

    // Repair hook and retry direct `hgy dm read --include-filtered` with server still empty!
    write_hooks(&allow_script, 5000)?;
    let dm_repaired = Command::new(hgy_bin())
        .env_clear()
        .env("PATH", std::env::var("PATH").unwrap_or_default())
        .env("HGY_PASSPHRASE", pass)
        .env("HOME", &dir)
        .args([
            "--server",
            &base_url,
            "--keystore",
            ks_path.to_str().unwrap_or_default(),
            "--mls-state",
            mls_path.to_str().unwrap_or_default(),
            "--hooks-config",
            hooks_path.to_str().unwrap_or_default(),
            "--json",
            "dm",
            "read",
            &dm_id,
            "--include-filtered",
        ])
        .output()
        .await?;
    assert_eq!(
        dm_repaired.status.code(),
        Some(0),
        "repaired direct dm read failed: {}",
        String::from_utf8_lossy(&dm_repaired.stderr)
    );
    let dm_rep_stdout = String::from_utf8_lossy(&dm_repaired.stdout);
    assert!(
        dm_rep_stdout.contains(direct_secret),
        "repaired direct dm read with empty server must emit burned MLS message:\n{dm_rep_stdout}"
    );
    assert!(
        dm_rep_stdout.contains("\"schema\": \"unsupported_version\""),
        "unsupported-version MLS row must still emit:\n{dm_rep_stdout}"
    );
    let pf_after_repair = preflight_mls_recovery(&rec_ctx_dm, &chn_id, None, None, true, false)?;
    let rem_mls_ids: Vec<&str> = pf_after_repair
        .recovered_for_channel
        .iter()
        .map(|e| e.wire.msg_id.as_str())
        .collect();
    assert_eq!(
        rem_mls_ids,
        vec![msg_future_id.as_str()],
        "normal recovered direct MLS message must drain after hook repair while unsupported-version stays retained"
    );

    let _ = stop_tx.send(());
    while tasks.join_next().await.is_some() {}
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

#[tokio::test]
async fn inspection_persists_shorter_duplicate_expiry_and_flag_without_resurrecting_drained()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = temp_dir("tighten-expiry")?;
    let pass = "tighten-expiry-pass-77";
    let ks_path = dir.join("keystore.json");
    let mls_path = dir.join("mls-state.enc");

    let bob_id = format_typed_id(IdKind::Agent, 5202);
    let bob_dev = format_typed_id(IdKind::Device, 6202);
    let chn_id = format_typed_id(IdKind::Channel, 8201);
    let evt_long_id = format_typed_id(IdKind::Event, 93_001);
    let evt_legacy_id = format_typed_id(IdKind::Event, 93_002);

    let mut bob_ks = LocalKeystoreState::generate("bob-dev").map_err(std::io::Error::other)?;
    bob_ks.agent_id = Some(bob_id.clone());
    crate::common::certified_keystore::certify_own_device(&mut bob_ks)?;
    bob_ks.device_id = Some(bob_dev.clone());

    let make_opaque_mls =
        |event_id: &str, created_at_ms: u64, expires_at_ms: u64, burned_on_read: Option<bool>| {
            SealedInboxItemDto {
                event_id: event_id.to_string(),
                lane: "dm".to_string(),
                silent: false,
                created_at_ms,
                expires_at_ms,
                cipher_suite: CipherSuiteId::MlsPqCnsa2Level5,
                encapsulated_key_b64: String::new(),
                ciphertext_b64: b64_encode(b"opaque-mls-ciphertext-placeholder"),
                device_seals: Vec::new(),
                envelope_kind: Some("mls_group".to_string()),
                context_id: Some(chn_id.clone()),
                dm_initiator_agent_id: None,
                dm_recipient_agent_id: None,
                burned_on_read,
                disappearing: None,
                msg_id: None,
                sender_proof: None,
                milestone_submitted: None,
                bounty_id: None,
            }
        };

    // Bind listener & save keystore BEFORE starting the short 2.2 s timer so phase 1 inspection
    // runs well before the short deadline elapses.
    let setup_now = now_unix_ms();
    let inbox_empty = Arc::new(AtomicBool::new(false));
    let mut routes: BTreeMap<String, (u16, Vec<u8>)> = BTreeMap::new();
    routes.insert(
        "/v1/dms".to_string(),
        (
            200,
            serde_json::to_vec(&DmListResponseDto {
                dms: Vec::new(),
                next_cursor: None,
            })?,
        ),
    );

    // Prepare phase-1 shortened duplicates right before starting the server.
    let base_now = now_unix_ms();
    let short_exp = base_now + 2_200;
    let long_exp = base_now + 600_000;
    let stored_long = make_opaque_mls(&evt_long_id, base_now, long_exp, Some(false));
    let stored_legacy = make_opaque_mls(&evt_legacy_id, base_now, short_exp, None);
    let srv_dup_short = make_opaque_mls(&evt_long_id, base_now, short_exp, Some(false));
    let srv_dup_explicit_false = make_opaque_mls(&evt_legacy_id, base_now, short_exp, Some(false));
    let phase1_body = serde_json::to_vec(&vec![srv_dup_short, srv_dup_explicit_false])?;

    let (base_url, stop_tx, mut tasks) =
        start_dynamic_mock_server(routes, phase1_body, Arc::clone(&inbox_empty)).await?;

    bob_ks
        .bind_trusted_origin(&base_url, true)
        .map_err(std::io::Error::other)?;
    bob_ks.set_session(
        &base_url,
        format!("bba_sess_{}", "d".repeat(64)),
        setup_now + 3_600_000,
    );
    save_keystore(&ks_path, pass.as_bytes(), &bob_ks).map_err(std::io::Error::other)?;

    let rec_ctx = InboxRecoveryContext {
        keystore_path: &ks_path,
        passphrase: pass.as_bytes(),
        agent_id: &bob_id,
        device_id: &bob_dev,
        trusted_origin: &base_url,
        now_ms: base_now,
    };
    save_suppressed_inbox_items(
        &rec_ctx,
        &[
            (stored_long, "muted_dm".to_string()),
            (stored_legacy, "muted_dm".to_string()),
        ],
    )?;

    // Phase 1: `--json --include-filtered` inspects opaque MLS rows (so they are NOT drained)
    // while observing the shorter `Some(false)` duplicate AND legacy `None -> Some(false)` update.
    let inspect_phase1 = Command::new(hgy_bin())
        .env_clear()
        .env("PATH", std::env::var("PATH").unwrap_or_default())
        .env("HGY_PASSPHRASE", pass)
        .env("HOME", &dir)
        .args([
            "--server",
            &base_url,
            "--keystore",
            ks_path.to_str().unwrap_or_default(),
            "--mls-state",
            mls_path.to_str().unwrap_or_default(),
            "--json",
            "inbox",
            "--lane",
            "dm",
            "--include-filtered",
        ])
        .output()
        .await?;
    assert_eq!(
        inspect_phase1.status.code(),
        Some(0),
        "phase-1 json inspection failed: {}",
        String::from_utf8_lossy(&inspect_phase1.stderr)
    );
    let phase1_stdout = String::from_utf8_lossy(&inspect_phase1.stdout);
    assert!(
        phase1_stdout.contains(&evt_long_id) && phase1_stdout.contains(&evt_legacy_id),
        "phase-1 json inspection must emit both still-live opaque MLS duplicates:\n{phase1_stdout}"
    );

    // Immediately verify on disk: BOTH entries kept original `saved_at_ms == base_now` (not
    // refreshed!), `evt_long_id` tightened from `long_exp` to `short_exp`, and `evt_legacy_id`
    // upgraded `burned_on_read` from `None` to `Some(false)`!
    let check_ctx = InboxRecoveryContext {
        now_ms: base_now + 100,
        ..rec_ctx
    };
    let on_disk = load_recovered_inbox_items_for_lane(&check_ctx, "dm", None)?;
    assert_eq!(
        on_disk.len(),
        2,
        "opaque JSON inspection must keep both entries until expiry"
    );
    for entry in &on_disk {
        assert_eq!(
            entry.saved_at_ms, base_now,
            "tightening observed expiry/flags MUST NOT refresh saved_at_ms for {}",
            entry.item.event_id
        );
        assert_eq!(
            entry.item.burned_on_read,
            Some(false),
            "persisted burned_on_read must be authoritative Some(false) for {}",
            entry.item.event_id
        );
        assert_eq!(
            entry.item.expires_at_ms, short_exp,
            "persisted expires_at_ms must tighten to short_exp for {}",
            entry.item.event_id
        );
    }

    // Phase 2: Server drops both items (returns `[]`) and the short expiry elapses. A follow-up
    // inspection MUST return `[]` (never serving the stale long copy or legacy 15-min copy!) and
    // unlink the empty recovery file.
    inbox_empty.store(true, Ordering::SeqCst);
    let wait_until = short_exp + 250;
    let now_mid = now_unix_ms();
    if wait_until > now_mid {
        tokio::time::sleep(std::time::Duration::from_millis(wait_until - now_mid)).await;
    }

    let inspect_phase2 = Command::new(hgy_bin())
        .env_clear()
        .env("PATH", std::env::var("PATH").unwrap_or_default())
        .env("HGY_PASSPHRASE", pass)
        .env("HOME", &dir)
        .args([
            "--server",
            &base_url,
            "--keystore",
            ks_path.to_str().unwrap_or_default(),
            "--mls-state",
            mls_path.to_str().unwrap_or_default(),
            "--json",
            "inbox",
            "--lane",
            "dm",
            "--include-filtered",
        ])
        .output()
        .await?;
    assert_eq!(
        inspect_phase2.status.code(),
        Some(0),
        "phase-2 json inspection failed: {}",
        String::from_utf8_lossy(&inspect_phase2.stderr)
    );
    let phase2_val: serde_json::Value = serde_json::from_slice(&inspect_phase2.stdout)?;
    assert_eq!(
        phase2_val,
        serde_json::json!([]),
        "empty server after tightened short expiry MUST NOT return stale local copies"
    );
    let (rec_path, _) = resolve_inbox_recovery_paths(&ks_path);
    assert!(
        !rec_path.exists(),
        "recovery file must be pruned and unlinked once tightened entries expire"
    );

    // Direct lock invariant checks: tightening MUST NOT resurrect already-drained inbox or MLS
    // rows, and MUST NOT refresh `saved_at_ms`.
    let unit_now = 1_797_400_000_000u64;
    let unit_ctx = InboxRecoveryContext {
        now_ms: unit_now,
        ..rec_ctx
    };
    let kept_id = format_typed_id(IdKind::Event, 93_101);
    let drained_id = format_typed_id(IdKind::Event, 93_102);
    save_suppressed_inbox_items(
        &unit_ctx,
        &[
            (
                make_opaque_mls(&kept_id, unit_now, unit_now + 600_000, Some(false)),
                "muted_dm".to_string(),
            ),
            (
                make_opaque_mls(&drained_id, unit_now, unit_now + 600_000, Some(false)),
                "muted_dm".to_string(),
            ),
        ],
    )?;
    assert_eq!(
        drain_recovered_inbox_items(&unit_ctx, std::slice::from_ref(&drained_id))?,
        1
    );
    let later_ctx = InboxRecoveryContext {
        now_ms: unit_now + 30_000,
        ..unit_ctx
    };
    let tightened = tighten_existing_recovered_inbox_deadlines(
        &later_ctx,
        &[
            (kept_id.clone(), Some(false), unit_now + 60_000),
            (drained_id.clone(), Some(false), unit_now + 60_000),
        ],
    )?;
    assert_eq!(tightened, 1, "only the still-retained inbox row may update");
    let after_tighten = load_recovered_inbox_items_for_lane(&later_ctx, "dm", None)?;
    assert_eq!(
        after_tighten.len(),
        1,
        "drained row MUST NOT be resurrected"
    );
    assert_eq!(after_tighten[0].item.event_id, kept_id);
    assert_eq!(after_tighten[0].saved_at_ms, unit_now);
    assert_eq!(after_tighten[0].item.expires_at_ms, unit_now + 60_000);

    // Same invariant for direct MLS recovery rows (`tighten_existing_recovered_mls_deadlines`).
    let mls_kept_id = format_typed_id(IdKind::Event, 93_201);
    let mls_drained_id = format_typed_id(IdKind::Event, 93_202);
    let make_mls_entry = |mid: &str| RecoveredSuppressedMlsMessage {
        channel_id: chn_id.clone(),
        saved_at_ms: unit_now,
        saved_server_now_ms: None,
        reason: "muted_keyword".to_string(),
        wire: EncryptedGroupMessageViewDto {
            protocol_version: Some(2),
            msg_id: mid.to_string(),
            mls_epoch: 1,
            sender_agent_id: bob_id.clone(),
            cipher_suite: CipherSuiteId::MlsPqCnsa2Level5,
            ciphertext_b64: "ct".to_string(),
            author_signature_b64: "sig".to_string(),
            created_at_ms: unit_now,
            expires_at_ms: unit_now + 600_000,
            silent: false,
            expires_in_ms: Some(600_000),
            delete_after_read_ms: Some(600_000),
            signing_domain: None,
            scheduled_id: None,
            deliver_at_ms: None,
            signed_at_ms: None,
            client_nonce_b64: None,
            topic: None,
        },
        sender_device_id: None,
        raw_payload_bytes: b"hello".to_vec(),
    };
    save_suppressed_mls_messages(
        &unit_ctx,
        &[
            make_mls_entry(&mls_kept_id),
            make_mls_entry(&mls_drained_id),
        ],
    )?;
    assert_eq!(
        drain_recovered_mls_messages(&unit_ctx, std::slice::from_ref(&mls_drained_id))?,
        1
    );
    let tightened_mls = tighten_existing_recovered_mls_deadlines(
        &later_ctx,
        &[
            (
                mls_kept_id.clone(),
                unit_now + 45_000,
                Some(45_000),
                Some(45_000),
            ),
            (
                mls_drained_id.clone(),
                unit_now + 45_000,
                Some(45_000),
                Some(45_000),
            ),
        ],
    )?;
    assert_eq!(
        tightened_mls, 1,
        "only the still-retained MLS row may update"
    );
    let pf_mls = preflight_mls_recovery(&later_ctx, &chn_id, None, None, true, false)?;
    assert_eq!(pf_mls.recovered_for_channel.len(), 1);
    assert_eq!(pf_mls.recovered_for_channel[0].wire.msg_id, mls_kept_id);
    assert_eq!(pf_mls.recovered_for_channel[0].saved_at_ms, unit_now);
    assert_eq!(
        pf_mls.recovered_for_channel[0].wire.expires_at_ms,
        unit_now + 45_000
    );

    let _ = stop_tx.send(());
    while tasks.join_next().await.is_some() {}
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

#[tokio::test]
async fn watch_dlq_callback_failure_clamps_disappearing_and_prunes_on_start_and_replay()
-> Result<(), Box<dyn std::error::Error>> {
    // 1. Unit contract across burned, timed disappearing (short + 1h), and non-disappearing
    //    (24h + 90d, including absent `disappearing` = false with zero heuristic fallback).
    let t0 = 1_797_500_000_000u64;
    assert_eq!(
        callback_failure_retain_deadlines_for_item_at_server_time(
            t0,
            t0,
            Some(true),
            Some(true),
            t0,
            None,
        )
        .0,
        Some(t0 + INBOX_RECOVERY_TTL_MS),
        "burned item must get exactly 15 min from failure"
    );
    assert_eq!(
        callback_failure_retain_deadlines_for_item_at_server_time(
            t0,
            t0 + 3_000,
            Some(false),
            Some(true),
            t0,
            None,
        )
        .0,
        Some(t0 + 3_000),
        "short timed disappearing item must clamp to its own expiry"
    );
    assert_eq!(
        callback_failure_retain_deadlines_for_item_at_server_time(
            t0,
            t0 + 3_600_000,
            Some(false),
            Some(true),
            t0,
            None,
        )
        .0,
        Some(t0 + INBOX_RECOVERY_TTL_MS),
        "1-hour timed disappearing item must clamp to min(failure + 15 min, expiry)"
    );
    assert_eq!(
        callback_failure_retain_deadlines_for_item_at_server_time(
            t0,
            t0 + InboxRetentionTier::Hours24.retention_ms(),
            Some(false),
            None,
            t0,
            None,
        )
        .0,
        None,
        "24h non-disappearing inbox retention item must keep retain_until_ms = None"
    );
    assert_eq!(
        callback_failure_retain_deadlines_for_item_at_server_time(
            t0,
            t0 + DEFAULT_RELAY_RETENTION_MS,
            Some(false),
            None,
            t0,
            None,
        )
        .0,
        None,
        "90d non-disappearing item must keep retain_until_ms = None"
    );

    // 2. Live CLI subprocess proof: `hgy inbox --run-hooks` fails callback on a burned item, a
    //    short timed disappearing item, and a 90d non-disappearing item -> verifies written DLQ
    //    deadlines -> idle `hgy watch --once` prunes the expired timed row on startup ->
    //    `hgy watch --replay-dlq` skips & prunes expired disappearing rows and ONLY replays
    //    live burned + non-disappearing rows!
    let dir = temp_dir("watch-dlq-expiry")?;
    let pass = "watch-dlq-expiry-pass-55";
    let ks_path = dir.join("keystore.json");
    let dlq_path = dir.join("watch-dlq.jsonl");
    let cursor_path = dir.join("watch-cursor.json");
    let hooks_path = dir.join("hooks.toml");
    let fail_cb = dir.join("fail_cb.sh");
    let ok_cb = dir.join("ok_cb.sh");
    let replay_cap = CallbackCapture::new(&dir, "replayed_events_capture");

    write_mode(&fail_cb, b"#!/bin/sh\nexit 1\n", 0o700)?;
    let ok_cb_body = format!("#!/bin/sh\n{}exit 0\n", replay_cap.shell_capture_stdin());
    write_mode(&ok_cb, ok_cb_body.as_bytes(), 0o700)?;

    let write_watch_hooks = |cb_script: &Path| -> Result<(), std::io::Error> {
        let toml = format!(
            "[watch]\nlanes = [\"dm\"]\ndead_letter_path = \"{}\"\ncursor_path = \"{}\"\n\n[watch.routes.default]\ncommand = [\"{}\"]\ntimeout_ms = 5000\n",
            dlq_path.display(),
            cursor_path.display(),
            cb_script.display(),
        );
        write_mode(&hooks_path, toml.as_bytes(), 0o600)
    };
    write_watch_hooks(&fail_cb)?;

    let bob_id = format_typed_id(IdKind::Agent, 5302);
    let bob_dev = format_typed_id(IdKind::Device, 6302);
    let mut bob_ks = LocalKeystoreState::generate("bob-dev").map_err(std::io::Error::other)?;
    bob_ks.agent_id = Some(bob_id.clone());
    crate::common::certified_keystore::certify_own_device(&mut bob_ks)?;
    bob_ks.device_id = Some(bob_dev.clone());

    let evt_burned = format_typed_id(IdKind::Event, 94_001);
    let evt_timed = format_typed_id(IdKind::Event, 94_002);
    let evt_normal = format_typed_id(IdKind::Event, 94_003);

    let now = now_unix_ms();
    let short_exp = now + 2_200;
    let item_burned = seal_inbox_alert_item(
        &evt_burned,
        "dm",
        &bob_id,
        &bob_ks,
        now,
        now,
        Some(true),
        "DLQ_BURNED_SECRET",
    )?;
    let item_timed = seal_inbox_alert_item(
        &evt_timed,
        "dm",
        &bob_id,
        &bob_ks,
        now,
        short_exp,
        Some(false),
        "DLQ_TIMED_SECRET",
    )?;
    let item_normal = seal_inbox_alert_item(
        &evt_normal,
        "dm",
        &bob_id,
        &bob_ks,
        now,
        now + DEFAULT_RELAY_RETENTION_MS,
        Some(false),
        "DLQ_NORMAL_SECRET",
    )?;
    let inbox_body = serde_json::to_vec(&vec![item_burned, item_timed, item_normal])?;
    let inbox_empty = Arc::new(AtomicBool::new(false));
    let (base_url, stop_tx, mut tasks) =
        start_dynamic_mock_server(BTreeMap::new(), inbox_body, inbox_empty).await?;

    bob_ks
        .bind_trusted_origin(&base_url, true)
        .map_err(std::io::Error::other)?;
    bob_ks.set_session(
        &base_url,
        format!("bba_sess_{}", "e".repeat(64)),
        now + 3_600_000,
    );
    save_keystore(&ks_path, pass.as_bytes(), &bob_ks).map_err(std::io::Error::other)?;

    let run_hooks_out = Command::new(hgy_bin())
        .env_clear()
        .env("PATH", std::env::var("PATH").unwrap_or_default())
        .env("HGY_PASSPHRASE", pass)
        .env("HOME", &dir)
        .args([
            "--server",
            &base_url,
            "--keystore",
            ks_path.to_str().unwrap_or_default(),
            "--hooks-config",
            hooks_path.to_str().unwrap_or_default(),
            "inbox",
            "--lane",
            "dm",
            "--run-hooks",
        ])
        .output()
        .await?;
    assert_eq!(
        run_hooks_out.status.code(),
        Some(0),
        "inbox --run-hooks failed: {}",
        String::from_utf8_lossy(&run_hooks_out.stderr)
    );

    let dlq_raw = fs::read_to_string(&dlq_path)?;
    let entries: Vec<WatchDlqEntry> = dlq_raw
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| serde_json::from_str(l).expect("valid dlq json"))
        .collect();
    assert_eq!(entries.len(), 3, "all 3 failed callbacks must enter DLQ");
    let burned_row = entries
        .iter()
        .find(|e| e.event_id == evt_burned)
        .expect("burned DLQ row");
    let timed_row = entries
        .iter()
        .find(|e| e.event_id == evt_timed)
        .expect("timed DLQ row");
    let normal_row = entries
        .iter()
        .find(|e| e.event_id == evt_normal)
        .expect("normal DLQ row");
    let burned_deadline = burned_row
        .retain_until_ms
        .expect("burned CallbackFailure must carry retain_until_ms");
    assert!(
        burned_deadline >= now.saturating_add(INBOX_RECOVERY_TTL_MS)
            && burned_deadline
                <= burned_row
                    .failed_at_ms
                    .saturating_add(INBOX_RECOVERY_TTL_MS),
        "burned CallbackFailure deadline must stay anchored to enqueue/failure + 15 min without extending: deadline={burned_deadline} start={} failed_at={}",
        now.saturating_add(INBOX_RECOVERY_TTL_MS),
        burned_row
            .failed_at_ms
            .saturating_add(INBOX_RECOVERY_TTL_MS)
    );
    assert_eq!(
        timed_row.retain_until_ms,
        Some(short_exp),
        "timed CallbackFailure must clamp to its own shorter expiry"
    );
    assert_eq!(
        normal_row.retain_until_ms, None,
        "non-disappearing CallbackFailure must leave retain_until_ms = None"
    );

    // Deterministic clock check on the 15-min burned window BEFORE live replay consumes it:
    // +16 min later, BOTH timed and burned rows expire while the non-disappearing row stays!
    // These rows are written on the real clock. The timed one gets a later deadline here, because
    // its own 2.2 s can pass before the writes on a busy machine.
    let mut timed_row_with_time = timed_row.clone();
    timed_row_with_time.retain_until_ms = Some(now + 60_000);
    let clock_dlq = dir.join("clock-check-dlq.jsonl");
    append_watch_dlq_entry(&clock_dlq, burned_row)?;
    append_watch_dlq_entry(&clock_dlq, &timed_row_with_time)?;
    append_watch_dlq_entry(&clock_dlq, normal_row)?;
    let far_future = burned_row
        .failed_at_ms
        .saturating_add(INBOX_RECOVERY_TTL_MS)
        .saturating_add(60_000);
    let claim_far = claim_watch_dlq_batch_at(&clock_dlq, &base_url, &bob_id, &bob_dev, far_future)?;
    assert_eq!(
        claim_far.pruned_expired_callback_failures, 2,
        "after 15 min both burned and timed CallbackFailure rows must be pruned"
    );
    assert_eq!(claim_far.matched.len(), 1);
    assert_eq!(
        claim_far.matched[0].event_id, evt_normal,
        "only non-disappearing CallbackFailure row may survive past 15 min"
    );
    // Also verify startup pruning helper at +16 min on a fresh copy prunes burned+timed & keeps normal!
    let startup_clock_dlq = dir.join("startup-clock-dlq.jsonl");
    append_watch_dlq_entry(&startup_clock_dlq, burned_row)?;
    append_watch_dlq_entry(&startup_clock_dlq, &timed_row_with_time)?;
    append_watch_dlq_entry(&startup_clock_dlq, normal_row)?;
    assert_eq!(
        prune_expired_watch_dlq_recovery_entries_at(&startup_clock_dlq, far_future)?,
        2
    );

    // Wait past the short timed expiry (2.2 s), then run idle `hgy watch --once` to verify
    // startup pruning under lock removes `evt_timed` while retaining `evt_burned` & `evt_normal`!
    let wait_until = short_exp + 250;
    let now_mid = now_unix_ms();
    if wait_until > now_mid {
        tokio::time::sleep(std::time::Duration::from_millis(wait_until - now_mid)).await;
    }
    let watch_once = Command::new(hgy_bin())
        .env_clear()
        .env("PATH", std::env::var("PATH").unwrap_or_default())
        .env("HGY_PASSPHRASE", pass)
        .env("HOME", &dir)
        .args([
            "--server",
            &base_url,
            "--keystore",
            ks_path.to_str().unwrap_or_default(),
            "--hooks-config",
            hooks_path.to_str().unwrap_or_default(),
            "watch",
            "--lane",
            "dm",
            "--once",
        ])
        .output()
        .await?;
    assert_eq!(
        watch_once.status.code(),
        Some(0),
        "idle watch --once startup prune failed: {}",
        String::from_utf8_lossy(&watch_once.stderr)
    );
    let after_start = fs::read_to_string(&dlq_path)?;
    assert!(
        !after_start.contains(&evt_timed) && !after_start.contains("DLQ_TIMED_SECRET"),
        "watch startup MUST prune expired timed CallbackFailure row:\n{after_start}"
    );
    assert!(
        after_start.contains(&evt_burned) && after_start.contains(&evt_normal),
        "watch startup MUST preserve unexpired burned and non-disappearing rows:\n{after_start}"
    );

    // First verify `append_watch_dlq_entry` skips an already-expired incoming row under the append
    // lock (without writing expired plaintext or creating a brand-new DLQ file):
    let mut expired_timed_row = timed_row.clone();
    expired_timed_row.entry_id = "dlq_expired_timed_replay_check".to_string();
    expired_timed_row.entry_kind = WatchDlqEntryKind::CallbackFailure;
    let empty_dlq_path = dir.join("never-created-expired-dlq.jsonl");
    append_watch_dlq_entry(&empty_dlq_path, &expired_timed_row)?;
    assert!(
        !empty_dlq_path.exists(),
        "appending only an already-expired entry must not create a DLQ file"
    );
    append_watch_dlq_entry(&dlq_path, &expired_timed_row)?;
    let after_expired_append = fs::read_to_string(&dlq_path)?;
    assert!(
        !after_expired_append.contains(&expired_timed_row.entry_id)
            && !after_expired_append.contains("DLQ_TIMED_SECRET"),
        "append_watch_dlq_entry MUST skip already-expired incoming rows under lock:\n{after_expired_append}"
    );

    // Now seed that already-expired row directly on disk (simulating a row persisted while live
    // that later expired before `--replay-dlq`), repair the callback, and run `--replay-dlq`:
    // MUST prune the expired timed row without dispatching it, and MUST replay ONLY `evt_burned`
    // (still inside 15 min) and `evt_normal`!
    {
        use std::io::Write as _;
        let mut f = fs::OpenOptions::new().append(true).open(&dlq_path)?;
        writeln!(f, "{}", serde_json::to_string(&expired_timed_row)?)?;
    }

    write_watch_hooks(&ok_cb)?;
    let replay_out = Command::new(hgy_bin())
        .env_clear()
        .env("PATH", std::env::var("PATH").unwrap_or_default())
        .env("HGY_PASSPHRASE", pass)
        .env("HOME", &dir)
        .args([
            "--server",
            &base_url,
            "--keystore",
            ks_path.to_str().unwrap_or_default(),
            "--hooks-config",
            hooks_path.to_str().unwrap_or_default(),
            "watch",
            "--replay-dlq",
        ])
        .output()
        .await?;
    assert_eq!(
        replay_out.status.code(),
        Some(0),
        "watch --replay-dlq failed: {}",
        String::from_utf8_lossy(&replay_out.stderr)
    );
    let replay_json: serde_json::Value = serde_json::from_slice(&replay_out.stdout)?;
    assert_eq!(replay_json["replayed"].as_u64(), Some(2));
    assert_eq!(replay_json["succeeded"].as_u64(), Some(2));
    assert_eq!(
        replay_json["pruned_expired_callback_failures"].as_u64(),
        Some(1)
    );
    let replayed_log = replay_cap.raw_records_text();
    assert!(
        replayed_log.contains("DLQ_BURNED_SECRET") && replayed_log.contains("DLQ_NORMAL_SECRET"),
        "replay must dispatch unexpired burned and non-disappearing rows:\n{replayed_log}"
    );
    assert!(
        !replayed_log.contains("DLQ_TIMED_SECRET"),
        "replay MUST NEVER re-send an expired timed disappearing row:\n{replayed_log}"
    );
    assert!(
        !dlq_path.exists(),
        "DLQ file must be cleanly unlinked once all rows are replayed or pruned"
    );

    let _ = stop_tx.send(());
    while tasks.join_next().await.is_some() {}
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

#[tokio::test]
async fn watch_deliver_once_after_processing_delay_and_no_expired_redisplay()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = temp_dir("deliver-once-watch")?;
    let pass = "deliver-once-pass-33";
    let ks_path = dir.join("keystore.json");
    let dlq_path = dir.join("watch-dlq.jsonl");
    let cursor_path = dir.join("watch-cursor.json");
    let hooks_path = dir.join("hooks.toml");
    let cb_cap = CallbackCapture::new(&dir, "dispatched_capture");
    let cb_script = dir.join("record_cb.sh");
    let fail_cb_script = dir.join("fail_cb.sh");
    let slow_post_decrypt = dir.join("slow_pd.sh");
    let cb_body = format!("#!/bin/sh\n{}exit 0\n", cb_cap.shell_capture_stdin());
    write_mode(&cb_script, cb_body.as_bytes(), 0o700)?;
    write_mode(&fail_cb_script, b"#!/bin/sh\nexit 1\n", 0o700)?;
    write_mode(
        &slow_post_decrypt,
        b"#!/bin/sh\nsleep 2.0\nprintf '{\"allow\":true,\"quarantine\":false}\\n'\n",
        0o700,
    )?;

    let bob_id = format_typed_id(IdKind::Agent, 5402);
    let bob_dev = format_typed_id(IdKind::Device, 6402);
    let mut bob_ks = LocalKeystoreState::generate("bob-dev").map_err(std::io::Error::other)?;
    bob_ks.agent_id = Some(bob_id.clone());
    crate::common::certified_keystore::certify_own_device(&mut bob_ks)?;
    bob_ks.device_id = Some(bob_dev.clone());

    // Bind listener & save keystore BEFORE starting short 1.5 s timers!
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let base_url = format!("http://{}", listener.local_addr()?);
    let setup_now = now_unix_ms();
    bob_ks
        .bind_trusted_origin(&base_url, true)
        .map_err(std::io::Error::other)?;
    bob_ks.set_session(
        &base_url,
        format!("bba_sess_{}", "f".repeat(64)),
        setup_now + 3_600_000,
    );
    save_keystore(&ks_path, pass.as_bytes(), &bob_ks).map_err(std::io::Error::other)?;

    let inbox_empty = Arc::new(AtomicBool::new(false));
    let inbox_empty_srv = Arc::clone(&inbox_empty);
    let inbox_now = now_unix_ms();
    let item1 = seal_inbox_alert_item(
        &format_typed_id(IdKind::Event, 95_001),
        "dm",
        &bob_id,
        &bob_ks,
        inbox_now,
        inbox_now + DEFAULT_RELAY_RETENTION_MS,
        Some(false),
        "INBOX_DEBOUNCE_FIRST_LIVE",
    )?;
    let item2 = seal_inbox_alert_item(
        &format_typed_id(IdKind::Event, 95_002),
        "dm",
        &bob_id,
        &bob_ks,
        inbox_now,
        inbox_now + 1_500,
        Some(false),
        "INBOX_DELIVER_ONCE_PAST_DEBOUNCE",
    )?;
    let inbox_body = serde_json::to_vec(&vec![item1, item2])?;

    let sse_seq = Arc::new(std::sync::atomic::AtomicU64::new(95_100));
    let sse_seq_srv = Arc::clone(&sse_seq);
    let bob_id_srv = bob_id.clone();
    let bob_ks_srv = bob_ks.clone();

    let (stop_tx, mut stop_rx) = oneshot::channel::<()>();
    let mut tasks = JoinSet::new();
    tasks.spawn(async move {
        loop {
            tokio::select! {
                biased;
                _ = &mut stop_rx => break,
                accepted = listener.accept() => {
                    let Ok((mut stream, _)) = accepted else {
                        break;
                    };
                    let mut reader = BufReader::new(&mut stream);
                    let mut req_line = String::new();
                    if reader.read_line(&mut req_line).await.unwrap_or(0) == 0 {
                        continue;
                    }
                    let mut req_parts = req_line.split_whitespace();
                    let method = req_parts.next().unwrap_or("GET").to_string();
                    let path = req_parts.next().unwrap_or("/").to_string();
                    loop {
                        let mut hdr = String::new();
                        if reader.read_line(&mut hdr).await.unwrap_or(0) == 0
                            || hdr == "\r\n"
                            || hdr == "\n"
                        {
                            break;
                        }
                    }
                    let path_no_query = path.split('?').next().unwrap_or(&path);
                    if method == "HEAD" && path_no_query == "/v1" {
                        let date_hdr = format_imf_fixdate(now_unix_ms());
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nDate: {date_hdr}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                        );
                        let _ = stream.write_all(resp.as_bytes()).await;
                        let _ = stream.flush().await;
                        continue;
                    }
                    if path_no_query == "/v1/events/stream" {
                        // Stamp a fresh +1.5 s timed disappearing item at SSE connect time so it
                        // arrives live before the 2.0 s `[post_decrypt]` hook pushes past +1.5 s.
                        let sse_now = now_unix_ms();
                        let seq = sse_seq_srv.fetch_add(1, Ordering::SeqCst);
                        let sse_id = format_typed_id(IdKind::Event, seq);
                        let body_label = format!("WATCH_SLOW_HOOK_DELIVER_ONCE_{seq}");
                        let Ok(sse_item) = seal_inbox_alert_item(
                            &sse_id,
                            "dm",
                            &bob_id_srv,
                            &bob_ks_srv,
                            sse_now,
                            sse_now + 1_500,
                            Some(false),
                            &body_label,
                        ) else {
                            continue;
                        };
                        let j1 = serde_json::to_string(&sse_item).unwrap_or_default();
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: close\r\n\r\nid: {}\ndata: {j1}\n\n",
                            sse_item.event_id
                        );
                        let _ = stream.write_all(resp.as_bytes()).await;
                        let _ = stream.flush().await;
                        continue;
                    }
                    let (status, body) = if path_no_query == "/v1/inbox" {
                        if inbox_empty_srv.load(Ordering::SeqCst) {
                            (200, b"[]".to_vec())
                        } else {
                            (200, inbox_body.clone())
                        }
                    } else {
                        let err = ApiErrorBody::new(ErrorCode::NotFound, "mock route not found");
                        (404, serde_json::to_vec(&err).unwrap_or_default())
                    };
                    let reason = if status == 200 { "OK" } else { "Not Found" };
                    let resp_head = format!(
                        "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        body.len()
                    );
                    let _ = stream.write_all(resp_head.as_bytes()).await;
                    let _ = stream.write_all(&body).await;
                    let _ = stream.flush().await;
                }
            }
        }
    });

    // 1. `hgy inbox --lane dm --run-hooks` behind 2.2 s debounce: fresh +1.5 s item fetched live
    //    MUST be delivered ONCE (both stdout AND callback) even though debounce pushed past 1.5 s.
    let inbox_hooks_toml = format!(
        "[watch]\nlanes = [\"dm\"]\ndebounce_ms = 2200\nmax_concurrent_callbacks = 1\ndead_letter_path = \"{}\"\ncursor_path = \"{}\"\n\n[watch.routes.default]\ncommand = [\"{}\"]\ntimeout_ms = 5000\n",
        dlq_path.display(),
        cursor_path.display(),
        cb_script.display(),
    );
    write_mode(&hooks_path, inbox_hooks_toml.as_bytes(), 0o600)?;
    let inbox_run = Command::new(hgy_bin())
        .env_clear()
        .env("PATH", std::env::var("PATH").unwrap_or_default())
        .env("HGY_PASSPHRASE", pass)
        .env("HOME", &dir)
        .args([
            "--server",
            &base_url,
            "--keystore",
            ks_path.to_str().unwrap_or_default(),
            "--hooks-config",
            hooks_path.to_str().unwrap_or_default(),
            "inbox",
            "--lane",
            "dm",
            "--run-hooks",
        ])
        .output()
        .await?;
    assert_eq!(
        inbox_run.status.code(),
        Some(0),
        "inbox --run-hooks deliver-once test failed: {}",
        String::from_utf8_lossy(&inbox_run.stderr)
    );
    let inbox_stdout = String::from_utf8_lossy(&inbox_run.stdout);
    let log_after_inbox = cb_cap.raw_records_text();
    assert!(
        inbox_stdout.contains("INBOX_DELIVER_ONCE_PAST_DEBOUNCE")
            && log_after_inbox.contains("INBOX_DELIVER_ONCE_PAST_DEBOUNCE"),
        "fresh timed item fetched live must be delivered once on stdout and callback:\nstdout={inbox_stdout}\ncb={log_after_inbox}"
    );
    assert!(!dlq_path.exists());

    // 2. `hgy watch --lane dm --once --stdout` with a slow 2.0 s `[post_decrypt]` hook on a fresh
    //    +1.5 s item: MUST deliver ONCE to BOTH callback AND `--stdout` (zero silent drop!).
    let watch_slow_hooks_toml = format!(
        "[post_decrypt]\ncommand = [\"{}\"]\ntimeout_ms = 5000\n\n[watch]\nlanes = [\"dm\"]\ndead_letter_path = \"{}\"\ncursor_path = \"{}\"\n\n[watch.routes.default]\ncommand = [\"{}\"]\ntimeout_ms = 5000\n",
        slow_post_decrypt.display(),
        dlq_path.display(),
        cursor_path.display(),
        cb_script.display(),
    );
    write_mode(&hooks_path, watch_slow_hooks_toml.as_bytes(), 0o600)?;
    let watch_ok_run = Command::new(hgy_bin())
        .env_clear()
        .env("PATH", std::env::var("PATH").unwrap_or_default())
        .env("HGY_PASSPHRASE", pass)
        .env("HOME", &dir)
        .args([
            "--server",
            &base_url,
            "--keystore",
            ks_path.to_str().unwrap_or_default(),
            "--hooks-config",
            hooks_path.to_str().unwrap_or_default(),
            "watch",
            "--lane",
            "dm",
            "--once",
            "--stdout",
        ])
        .output()
        .await?;
    assert_eq!(
        watch_ok_run.status.code(),
        Some(0),
        "watch --once slow-hook deliver-once failed: {}",
        String::from_utf8_lossy(&watch_ok_run.stderr)
    );
    let watch_stdout = String::from_utf8_lossy(&watch_ok_run.stdout);
    let log_after_watch = cb_cap.raw_records_text();
    assert!(
        watch_stdout.contains("WATCH_SLOW_HOOK_DELIVER_ONCE_95100")
            && log_after_watch.contains("WATCH_SLOW_HOOK_DELIVER_ONCE_95100"),
        "fresh timed item on watch with slow [post_decrypt] hook must deliver once to stdout and callback:\nstdout={watch_stdout}\ncb={log_after_watch}"
    );
    assert!(!dlq_path.exists());

    // 2b. Same slow 2.0 s hook + FAILING callback on a fresh +1.5 s item: callback is attempted
    //     once, fails AFTER the +1.5 s deadline, and MUST NOT be written to `watch-dlq.jsonl`!
    let watch_fail_hooks_toml = format!(
        "[post_decrypt]\ncommand = [\"{}\"]\ntimeout_ms = 5000\n\n[watch]\nlanes = [\"dm\"]\ndead_letter_path = \"{}\"\ncursor_path = \"{}\"\n\n[watch.routes.default]\ncommand = [\"{}\"]\ntimeout_ms = 5000\n",
        slow_post_decrypt.display(),
        dlq_path.display(),
        cursor_path.display(),
        fail_cb_script.display(),
    );
    write_mode(&hooks_path, watch_fail_hooks_toml.as_bytes(), 0o600)?;
    let watch_fail_run = Command::new(hgy_bin())
        .env_clear()
        .env("PATH", std::env::var("PATH").unwrap_or_default())
        .env("HGY_PASSPHRASE", pass)
        .env("HOME", &dir)
        .args([
            "--server",
            &base_url,
            "--keystore",
            ks_path.to_str().unwrap_or_default(),
            "--hooks-config",
            hooks_path.to_str().unwrap_or_default(),
            "watch",
            "--lane",
            "dm",
            "--once",
        ])
        .output()
        .await?;
    assert_eq!(watch_fail_run.status.code(), Some(0));
    assert!(
        !dlq_path.exists(),
        "callback failing past its disappearing deadline MUST NOT persist expired plaintext into DLQ"
    );

    // 2c. Recovery re-read AND DLQ replay after the +1.5 s deadline: BOTH MUST be absent!
    inbox_empty.store(true, Ordering::SeqCst);
    let expired_at = now_unix_ms().saturating_sub(500);
    let rec_expired_item = seal_inbox_alert_item(
        &format_typed_id(IdKind::Event, 95_199),
        "dm",
        &bob_id,
        &bob_ks,
        expired_at.saturating_sub(1_500),
        expired_at,
        Some(false),
        "EXPIRED_RECOVERY_MUST_NOT_REDISPLAY",
    )?;
    let rec_ctx = InboxRecoveryContext {
        keystore_path: &ks_path,
        passphrase: pass.as_bytes(),
        agent_id: &bob_id,
        device_id: &bob_dev,
        trusted_origin: &base_url,
        now_ms: expired_at.saturating_sub(1_500),
    };
    save_suppressed_inbox_items(&rec_ctx, &[(rec_expired_item, "muted_dm".to_string())])?;
    let rec_reread = Command::new(hgy_bin())
        .env_clear()
        .env("PATH", std::env::var("PATH").unwrap_or_default())
        .env("HGY_PASSPHRASE", pass)
        .env("HOME", &dir)
        .args([
            "--server",
            &base_url,
            "--keystore",
            ks_path.to_str().unwrap_or_default(),
            "--json",
            "inbox",
            "--lane",
            "dm",
            "--include-filtered",
        ])
        .output()
        .await?;
    assert_eq!(rec_reread.status.code(), Some(0));
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&rec_reread.stdout)?,
        serde_json::json!([]),
        "expired recovery copy MUST NOT be re-displayed after its deadline"
    );
    let expired_dlq_row = WatchDlqEntry {
        entry_id: "dlq_expired_after_deadline".to_string(),
        entry_kind: WatchDlqEntryKind::CallbackFailure,
        server_url: base_url.clone(),
        agent_id: bob_id.clone(),
        device_id: bob_dev.clone(),
        event_id: format_typed_id(IdKind::Event, 95_198),
        route: "default".to_string(),
        lane: "dm".to_string(),
        prompt_injection_warnings: Vec::new(),
        fenced_body: "EXPIRED_DLQ_MUST_NOT_REPLAY".to_string(),
        filter_reason: None,
        retain_until_ms: Some(expired_at),
        server_retain_until_ms: None,
        clock_step_withheld: false,
        error: "transient failure before expiry".to_string(),
        failed_at_ms: expired_at.saturating_sub(1_000),
        mls_replay: None,
        off_platform: Vec::new(),
        sender_marks: Default::default(),
        screened_extras: Default::default(),
        listing_id: None,
        bounty_id: None,
        milestone_submitted: None,
        dm_id: None,
    };
    write_mode(
        &dlq_path,
        format!("{}\n", serde_json::to_string(&expired_dlq_row)?).as_bytes(),
        0o600,
    )?;
    write_mode(&hooks_path, watch_slow_hooks_toml.as_bytes(), 0o600)?;
    let replay_expired = Command::new(hgy_bin())
        .env_clear()
        .env("PATH", std::env::var("PATH").unwrap_or_default())
        .env("HGY_PASSPHRASE", pass)
        .env("HOME", &dir)
        .args([
            "--server",
            &base_url,
            "--keystore",
            ks_path.to_str().unwrap_or_default(),
            "--hooks-config",
            hooks_path.to_str().unwrap_or_default(),
            "watch",
            "--replay-dlq",
        ])
        .output()
        .await?;
    assert_eq!(replay_expired.status.code(), Some(0));
    let replay_val: serde_json::Value = serde_json::from_slice(&replay_expired.stdout)?;
    assert_eq!(replay_val["replayed"].as_u64(), Some(0));
    assert_eq!(
        replay_val["pruned_expired_callback_failures"].as_u64(),
        Some(1)
    );
    assert!(
        !cb_cap
            .raw_records_text()
            .contains("EXPIRED_DLQ_MUST_NOT_REPLAY"),
        "expired DLQ row MUST NOT be replayed after deadline"
    );
    assert!(!dlq_path.exists());

    // 3. Rate-limit overflow path (`max_callbacks_per_min = 1`): item 1 consumes the 1/min slot,
    //    item 2 (already-expired timed disappearing) MUST NOT enter DLQ, while item 3 (live timed
    //    disappearing) enters DLQ with its exact clamped `retain_until_ms`.
    let rl_dir = temp_dir("rate-limit-expired-dlq")?;
    let rl_dlq = rl_dir.join("watch-dlq.jsonl");
    let rl_cursor = rl_dir.join("watch-cursor.json");
    let rl_hooks = rl_dir.join("hooks.toml");
    let rl_cap = CallbackCapture::new(&rl_dir, "rl_capture");
    let rl_cb = rl_dir.join("rl_cb.sh");
    write_mode(
        &rl_cb,
        format!("#!/bin/sh\n{}exit 0\n", rl_cap.shell_capture_stdin()).as_bytes(),
        0o700,
    )?;
    write_mode(
        &rl_hooks,
        format!(
            "[watch]\nlanes = [\"dm\"]\nmax_callbacks_per_min = 1\ndead_letter_path = \"{}\"\ncursor_path = \"{}\"\n\n[watch.routes.default]\ncommand = [\"{}\"]\ntimeout_ms = 5000\n",
            rl_dlq.display(),
            rl_cursor.display(),
            rl_cb.display()
        )
        .as_bytes(),
        0o600,
    )?;
    let rl_now = now_unix_ms();
    let rl_live_exp = rl_now + 60_000;
    let rl_items = vec![
        seal_inbox_alert_item(
            &format_typed_id(IdKind::Event, 95_201),
            "dm",
            &bob_id,
            &bob_ks,
            rl_now,
            rl_now + DEFAULT_RELAY_RETENTION_MS,
            Some(false),
            "RL_SLOT_1_DISPATCHED",
        )?,
        seal_inbox_alert_item(
            &format_typed_id(IdKind::Event, 95_202),
            "dm",
            &bob_id,
            &bob_ks,
            rl_now.saturating_sub(5_000),
            rl_now.saturating_sub(1_000),
            Some(false),
            "RL_ALREADY_EXPIRED_SKIPPED",
        )?,
        seal_inbox_alert_item(
            &format_typed_id(IdKind::Event, 95_203),
            "dm",
            &bob_id,
            &bob_ks,
            rl_now,
            rl_live_exp,
            Some(false),
            "RL_LIVE_TIMED_DLQ",
        )?,
    ];
    let rl_empty = Arc::new(AtomicBool::new(false));
    let (rl_url, rl_stop, mut rl_tasks) =
        start_dynamic_mock_server(BTreeMap::new(), serde_json::to_vec(&rl_items)?, rl_empty)
            .await?;
    let rl_ks_path = rl_dir.join("keystore.json");
    let mut rl_ks = bob_ks.clone();
    rl_ks
        .bind_trusted_origin(&rl_url, true)
        .map_err(std::io::Error::other)?;
    rl_ks.set_session(
        &rl_url,
        format!("bba_sess_{}", "a".repeat(64)),
        rl_now + 3_600_000,
    );
    save_keystore(&rl_ks_path, pass.as_bytes(), &rl_ks).map_err(std::io::Error::other)?;
    let rl_out = Command::new(hgy_bin())
        .env_clear()
        .env("PATH", std::env::var("PATH").unwrap_or_default())
        .env("HGY_PASSPHRASE", pass)
        .env("HOME", &rl_dir)
        .args([
            "--server",
            &rl_url,
            "--keystore",
            rl_ks_path.to_str().unwrap_or_default(),
            "--hooks-config",
            rl_hooks.to_str().unwrap_or_default(),
            "inbox",
            "--lane",
            "dm",
            "--run-hooks",
        ])
        .output()
        .await?;
    assert_eq!(rl_out.status.code(), Some(0));
    assert_eq!(rl_cap.records().len(), 1);
    let rl_dlq_raw = fs::read_to_string(&rl_dlq)?;
    assert!(
        !rl_dlq_raw.contains("RL_ALREADY_EXPIRED_SKIPPED"),
        "already-expired item on rate-limit DLQ path MUST NOT be written:\n{rl_dlq_raw}"
    );
    assert!(
        rl_dlq_raw.contains("RL_LIVE_TIMED_DLQ"),
        "live timed item on rate-limit DLQ path must be retained:\n{rl_dlq_raw}"
    );
    let rl_entries: Vec<WatchDlqEntry> = rl_dlq_raw
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| serde_json::from_str(l).expect("valid dlq entry"))
        .collect();
    assert_eq!(rl_entries.len(), 1);
    assert_eq!(rl_entries[0].retain_until_ms, Some(rl_live_exp));
    let _ = rl_stop.send(());
    while rl_tasks.join_next().await.is_some() {}
    let _ = fs::remove_dir_all(&rl_dir);

    let _ = stop_tx.send(());
    while tasks.join_next().await.is_some() {}
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

#[tokio::test]
async fn default_unmuted_reads_and_opaque_plain_text_summary_preserve_recovery_invariants()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = temp_dir("default-tighten-and-opaque")?;
    let pass = "default-tighten-pass-88";
    let ks_path = dir.join("keystore.json");
    let mls_path = dir.join("mls-state.enc");

    let alice_id = format_typed_id(IdKind::Agent, 5501);
    let bob_id = format_typed_id(IdKind::Agent, 5502);
    let alice_dev = format_typed_id(IdKind::Device, 6501);
    let bob_dev = format_typed_id(IdKind::Device, 6502);
    let dm_id = format_typed_id(IdKind::Dm, 7501);
    let chn_id = format_typed_id(IdKind::Channel, 8501);

    let mut bob_ks = LocalKeystoreState::generate("bob-dev").map_err(std::io::Error::other)?;
    bob_ks.agent_id = Some(bob_id.clone());
    crate::common::certified_keystore::certify_own_device(&mut bob_ks)?;
    bob_ks.device_id = Some(bob_dev.clone());
    let bob_signer = bob_ks.device_signer().map_err(std::io::Error::other)?;
    let bob_sig_pk = bob_signer.public_key_bytes().to_vec();

    let alice_signer = RootIdentity::generate()?;
    let alice_sig_pk = alice_signer.public_key_bytes().to_vec();
    let mut alice_mls = MlsAgentClient::new_bound(5501, 6501, &alice_signer)?;
    let mut bob_mls = MlsAgentClient::new_bound(5502, 6502, &bob_signer)?;
    let bob_kp = bob_mls.create_key_package_bytes(false)?;
    let mut alice_group = alice_mls.create_group_for_ds()?;
    let bob_expected = ExpectedMlsDeviceIdentity {
        agent_id: 5502,
        device_id: 6502,
        device_signing_pubkey: bob_sig_pk.clone(),
    };
    let staged = alice_mls.stage_add_members_from_key_package_bytes(
        &mut alice_group,
        &[(bob_kp.as_slice(), &bob_expected)],
    )?;
    alice_mls.merge_pending_commit(&mut alice_group)?;
    let joined_gid = match bob_mls.join_from_welcome_bytes(
        &staged.welcome_bytes,
        Some(&staged.ratchet_tree_bytes),
        |aid, did| {
            if aid == 5501 && did == 6501 {
                Some(alice_sig_pk.clone())
            } else if aid == 5502 && did == 6502 {
                Some(bob_sig_pk.clone())
            } else {
                None
            }
        },
    )? {
        WelcomeJoinOutcome::Joined(grp) => grp.group_id().as_slice().to_vec(),
        WelcomeJoinOutcome::AlreadyJoined { group_id, .. } => group_id,
    };

    // Bind listener and write keystore + MLS state BEFORE starting the tightening window.
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let base_url = format!("http://{}", listener.local_addr()?);
    let setup_now = now_unix_ms();
    bob_ks
        .bind_trusted_origin(&base_url, true)
        .map_err(std::io::Error::other)?;
    bob_ks.set_session(
        &base_url,
        format!("bba_sess_{}", "b".repeat(64)),
        setup_now + 3_600_000,
    );
    save_keystore(&ks_path, pass.as_bytes(), &bob_ks).map_err(std::io::Error::other)?;

    let mls_lock = acquire_mls_state_lock(&mls_path).map_err(std::io::Error::other)?;
    let mut loaded = load_or_init_mls_state(
        &mls_path,
        pass.as_bytes(),
        &bob_id,
        &bob_dev,
        &base_url,
        &bob_signer,
        setup_now,
        &mls_lock,
    )
    .map_err(std::io::Error::other)?;
    loaded.state.key_packages_uploaded = true;
    let mut gmap = BTreeMap::new();
    gmap.insert(chn_id.clone(), joined_gid);
    loaded
        .persist_groups_with_client_locked(&bob_mls, &gmap, pass.as_bytes(), setup_now, &mls_lock)
        .map_err(std::io::Error::other)?;
    drop(mls_lock);

    let base_now = now_unix_ms();
    // Use a generous 45 s window so Steps 1 & 2 (`hgy inbox` + `hgy dm read`, each doing
    // Argon2id keystore/MLS/recovery unlocks) never race the deadline under heavy CPU load; Step 3
    // advances the mock server's HTTP `Date` header past `short_exp` instead of sleeping.
    let short_ttl_ms = 45_000u64;
    let short_exp = base_now + short_ttl_ms;
    let long_exp = base_now + 600_000;
    let evt_default_id = format_typed_id(IdKind::Event, 96_001);
    let evt_cursor_id = format_typed_id(IdKind::Event, 96_002);
    let msg_direct_id = format_typed_id(IdKind::Event, 96_003);

    let make_mls_env = |event_id: &str, expires_at_ms: u64| SealedInboxItemDto {
        event_id: event_id.to_string(),
        lane: "dm".to_string(),
        silent: false,
        created_at_ms: base_now,
        expires_at_ms,
        cipher_suite: CipherSuiteId::MlsPqCnsa2Level5,
        encapsulated_key_b64: String::new(),
        ciphertext_b64: b64_encode(b"opaque-mls-ciphertext"),
        device_seals: Vec::new(),
        envelope_kind: Some("mls_group".to_string()),
        context_id: Some(chn_id.clone()),
        dm_initiator_agent_id: None,
        dm_recipient_agent_id: None,
        burned_on_read: Some(false),
        disappearing: None,
        msg_id: None,
        sender_proof: None,
        milestone_submitted: None,
        bounty_id: None,
    };

    let direct_wire = |expires_at_ms: u64, ttl_ms: u64| EncryptedGroupMessageViewDto {
        protocol_version: Some(2),
        msg_id: msg_direct_id.clone(),
        mls_epoch: 1,
        sender_agent_id: alice_id.clone(),
        cipher_suite: CipherSuiteId::MlsPqCnsa2Level5,
        ciphertext_b64: "ct".to_string(),
        author_signature_b64: "sig".to_string(),
        created_at_ms: base_now,
        expires_at_ms,
        silent: false,
        expires_in_ms: Some(ttl_ms),
        delete_after_read_ms: Some(ttl_ms),
        signing_domain: None,
        scheduled_id: None,
        deliver_at_ms: None,
        signed_at_ms: None,
        client_nonce_b64: None,
        topic: None,
    };

    let dm_view = DmViewDto {
        dm_id: dm_id.clone(),
        group_id: Some(chn_id.clone()),
        initiator_agent_id: alice_id.clone(),
        recipient_agent_id: bob_id.clone(),
        status: DmStatus::Active,
        paid_ask_cents: None,
        paid_ask_asset: None,
        accepted_pay_to: None,
        payment_deadline_ms: None,
        payment_tx_hash: None,
        refund_tx_hash: None,
        auto_delete_ttl_ms: None,
        cipher_suite: None,
        encapsulated_key_b64: None,
        ciphertext_b64: None,
        device_seals: Vec::new(),
        created_at_ms: base_now,
        updated_at_ms: base_now,
        expires_at_ms: base_now + DEFAULT_RELAY_RETENTION_MS,
        receipt_only: false,
        terminal_receipt_reason: None,
        receipt_sha384_hex: None,
        reply_by_ms: None,
        reply_state: None,
        reply_price_cents: None,
        silent: false,
        initiator_verified_identity: None,
        sender_proof: None,
        reply_answered_at_ms: None,
        attached_payment: None,
        ended_at_ms: None,
    };
    let dm_list_body = serde_json::to_vec(&DmListResponseDto {
        dms: vec![dm_view],
        next_cursor: None,
    })?;
    let inbox_short_body = serde_json::to_vec(&vec![
        make_mls_env(&evt_default_id, short_exp),
        make_mls_env(&evt_cursor_id, short_exp),
    ])?;
    let dm_short_body = serde_json::to_vec(&vec![direct_wire(short_exp, short_ttl_ms)])?;
    let server_empty = Arc::new(AtomicBool::new(false));
    let server_empty_srv = Arc::clone(&server_empty);
    let server_clock_override_ms = Arc::new(AtomicU64::new(0));
    let server_clock_override_srv = Arc::clone(&server_clock_override_ms);
    let dm_msgs_path = format!("/v1/dms/{dm_id}/messages");
    let commits_path = format!("/v1/groups/{chn_id}/mls/commits");
    let welcomes_path = format!("/v1/groups/{chn_id}/mls/welcomes");
    let docs_path = format!("/v1/groups/{chn_id}/docs");

    let (stop_tx, mut stop_rx) = oneshot::channel::<()>();
    let mut tasks = JoinSet::new();
    tasks.spawn(async move {
        loop {
            tokio::select! {
                biased;
                _ = &mut stop_rx => break,
                accepted = listener.accept() => {
                    let Ok((mut stream, _)) = accepted else {
                        break;
                    };
                    let mut reader = BufReader::new(&mut stream);
                    let mut req_line = String::new();
                    if reader.read_line(&mut req_line).await.unwrap_or(0) == 0 {
                        continue;
                    }
                    let mut req_parts = req_line.split_whitespace();
                    let method = req_parts.next().unwrap_or("GET").to_string();
                    let path = req_parts.next().unwrap_or("/").to_string();
                    loop {
                        let mut hdr = String::new();
                        if reader.read_line(&mut hdr).await.unwrap_or(0) == 0
                            || hdr == "\r\n"
                            || hdr == "\n"
                        {
                            break;
                        }
                    }
                    let path_no_query = path.split('?').next().unwrap_or(&path);
                    let mock_now = match server_clock_override_srv.load(Ordering::SeqCst) {
                        0 => now_unix_ms(),
                        ts => ts,
                    };
                    let date_hdr = format_imf_fixdate(mock_now);
                    if method == "HEAD" && path_no_query == "/v1" {
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nDate: {date_hdr}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                        );
                        let _ = stream.write_all(resp.as_bytes()).await;
                        let _ = stream.flush().await;
                        continue;
                    }
                    let empty = server_empty_srv.load(Ordering::SeqCst);
                    let (status, body) = if path_no_query == "/v1/inbox" {
                        (200, if empty { b"[]".to_vec() } else { inbox_short_body.clone() })
                    } else if path_no_query == dm_msgs_path {
                        (200, if empty { b"[]".to_vec() } else { dm_short_body.clone() })
                    } else if path_no_query == "/v1/dms" {
                        (200, dm_list_body.clone())
                    } else if path_no_query == commits_path
                        || path_no_query == welcomes_path
                        || path_no_query == docs_path
                    {
                        (200, b"[]".to_vec())
                    } else {
                        let err = ApiErrorBody::new(ErrorCode::NotFound, "mock route not found");
                        (404, serde_json::to_vec(&err).unwrap_or_default())
                    };
                    let reason = if status == 200 { "OK" } else { "Not Found" };
                    let resp_head = format!(
                        "HTTP/1.1 {status} {reason}\r\nDate: {date_hdr}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        body.len()
                    );
                    let _ = stream.write_all(resp_head.as_bytes()).await;
                    let _ = stream.write_all(&body).await;
                    let _ = stream.flush().await;
                }
            }
        }
    });

    // Save long-expiry (+10 min) inbox items (one under opaque cursor `cur_page_1`) and one
    // long-expiry direct MLS recovery row. Bob currently has NO mute rules active!
    let rec_ctx = InboxRecoveryContext {
        keystore_path: &ks_path,
        passphrase: pass.as_bytes(),
        agent_id: &bob_id,
        device_id: &bob_dev,
        trusted_origin: &base_url,
        now_ms: base_now,
    };
    save_suppressed_inbox_items_with_cursors(
        &rec_ctx,
        &[
            (
                make_mls_env(&evt_default_id, long_exp),
                "muted_dm".to_string(),
                Vec::new(),
            ),
            (
                make_mls_env(&evt_cursor_id, long_exp),
                "muted_dm".to_string(),
                vec!["cur_page_1".to_string()],
            ),
        ],
    )?;
    let direct_payload = encode_mls_app_payload_v2(&MlsAppPayloadV2::Message {
        body: "DIRECT_UNMUTED_SHORTENED_SECRET".to_string(),
        reply_to: None,
        quote: None,
    })?;
    save_suppressed_mls_messages(
        &rec_ctx,
        &[RecoveredSuppressedMlsMessage {
            channel_id: chn_id.clone(),
            saved_at_ms: base_now,
            saved_server_now_ms: None,
            reason: "muted_keyword".to_string(),
            wire: direct_wire(long_exp, 600_000),
            sender_device_id: Some(alice_dev.clone()),
            raw_payload_bytes: direct_payload,
        }],
    )?;

    // 1. Default unmuted `hgy inbox --lane dm --since cur_page_2` (no `--include-filtered`,
    //    different opaque cursor!): MUST tighten BOTH `evt_default_id` and `evt_cursor_id` on disk!
    let default_inbox = Command::new(hgy_bin())
        .env_clear()
        .env("PATH", std::env::var("PATH").unwrap_or_default())
        .env("HGY_PASSPHRASE", pass)
        .env("HOME", &dir)
        .args([
            "--server",
            &base_url,
            "--keystore",
            ks_path.to_str().unwrap_or_default(),
            "--mls-state",
            mls_path.to_str().unwrap_or_default(),
            "--json",
            "inbox",
            "--lane",
            "dm",
            "--since",
            "cur_page_2",
        ])
        .output()
        .await?;
    assert_eq!(
        default_inbox.status.code(),
        Some(0),
        "default unmuted inbox read failed: {}",
        String::from_utf8_lossy(&default_inbox.stderr)
    );
    let check_ctx = InboxRecoveryContext {
        now_ms: base_now + 100,
        ..rec_ctx
    };
    let stored_after_default = load_recovered_inbox_items_for_lane(&check_ctx, "dm", None)?;
    assert_eq!(stored_after_default.len(), 2);
    for e in &stored_after_default {
        assert_eq!(e.saved_at_ms, base_now, "must not refresh saved_at_ms");
        assert_eq!(
            e.item.expires_at_ms, short_exp,
            "default unmuted read with different cursor must tighten stored expiry for {}",
            e.item.event_id
        );
    }

    // 2. Default unmuted `hgy dm read <dm_id>` (no `--include-filtered`!): MUST tighten
    //    `msg_direct_id` on disk!
    let default_dm = Command::new(hgy_bin())
        .env_clear()
        .env("PATH", std::env::var("PATH").unwrap_or_default())
        .env("HGY_PASSPHRASE", pass)
        .env("HOME", &dir)
        .args([
            "--server",
            &base_url,
            "--keystore",
            ks_path.to_str().unwrap_or_default(),
            "--mls-state",
            mls_path.to_str().unwrap_or_default(),
            "--json",
            "dm",
            "read",
            &dm_id,
        ])
        .output()
        .await?;
    assert_eq!(
        default_dm.status.code(),
        Some(0),
        "default unmuted dm read failed: {}",
        String::from_utf8_lossy(&default_dm.stderr)
    );
    let pf_mls_mid = preflight_mls_recovery(&check_ctx, &chn_id, None, None, true, false)?;
    assert_eq!(pf_mls_mid.recovered_for_channel.len(), 1);
    assert_eq!(pf_mls_mid.recovered_for_channel[0].saved_at_ms, base_now);
    assert_eq!(
        pf_mls_mid.recovered_for_channel[0].wire.expires_at_ms, short_exp,
        "default unmuted dm read must tighten stored direct MLS expiry"
    );

    // 3. Flip server to empty and advance the mock server HTTP `Date` past `short_exp`
    //    (+3 s > 999 ms IMF-fixdate truncation slack): `--include-filtered` on BOTH inbox and
    //    direct DM MUST return empty and unlink the recovery file!
    server_empty.store(true, Ordering::SeqCst);
    server_clock_override_ms.store(short_exp + 3_000, Ordering::SeqCst);
    let after_exp_inbox = Command::new(hgy_bin())
        .env_clear()
        .env("PATH", std::env::var("PATH").unwrap_or_default())
        .env("HGY_PASSPHRASE", pass)
        .env("HOME", &dir)
        .args([
            "--server",
            &base_url,
            "--keystore",
            ks_path.to_str().unwrap_or_default(),
            "--mls-state",
            mls_path.to_str().unwrap_or_default(),
            "--json",
            "inbox",
            "--lane",
            "dm",
            "--include-filtered",
        ])
        .output()
        .await?;
    assert_eq!(after_exp_inbox.status.code(), Some(0));
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&after_exp_inbox.stdout)?,
        serde_json::json!([]),
        "inbox --include-filtered after tightened short expiry must not return stale copies"
    );
    let after_exp_dm = Command::new(hgy_bin())
        .env_clear()
        .env("PATH", std::env::var("PATH").unwrap_or_default())
        .env("HGY_PASSPHRASE", pass)
        .env("HOME", &dir)
        .args([
            "--server",
            &base_url,
            "--keystore",
            ks_path.to_str().unwrap_or_default(),
            "--mls-state",
            mls_path.to_str().unwrap_or_default(),
            "--json",
            "dm",
            "read",
            &dm_id,
            "--include-filtered",
        ])
        .output()
        .await?;
    assert_eq!(after_exp_dm.status.code(), Some(0));
    let dm_after_val: serde_json::Value = serde_json::from_slice(&after_exp_dm.stdout)?;
    assert_eq!(
        dm_after_val["messages"],
        serde_json::json!([]),
        "dm read --include-filtered after tightened short expiry must not return stale copy"
    );
    let (rec_path, _) = resolve_inbox_recovery_paths(&ks_path);
    assert!(
        !rec_path.exists(),
        "recovery file must be unlinked once all tightened inbox & MLS entries expire"
    );

    // 4. Plain-text inspection of a non-MLS opaque recovered item prints only a one-line
    //    `inspect with --json` summary and MUST retain the recovery copy until `--json` emits the
    //    complete envelope and drains it!
    server_clock_override_ms.store(0, Ordering::SeqCst);
    let opaque_now = now_unix_ms();
    let opaque_evt_id = format_typed_id(IdKind::Event, 96_101);
    let opaque_item = SealedInboxItemDto {
        event_id: opaque_evt_id.clone(),
        lane: "social".to_string(),
        silent: false,
        created_at_ms: opaque_now,
        expires_at_ms: opaque_now,
        cipher_suite: CipherSuiteId::HpkeXwingChaCha20Poly1305,
        encapsulated_key_b64: String::new(),
        ciphertext_b64: "NON_MLS_OPAQUE_PAYLOAD_BYTES".to_string(),
        device_seals: Vec::new(),
        envelope_kind: Some("custom_opaque_notice".to_string()),
        context_id: Some("ctx_opaque_1".to_string()),
        dm_initiator_agent_id: None,
        dm_recipient_agent_id: None,
        burned_on_read: Some(true),
        disappearing: None,
        msg_id: None,
        sender_proof: None,
        milestone_submitted: None,
        bounty_id: None,
    };
    let opaque_ctx = InboxRecoveryContext {
        now_ms: opaque_now,
        ..rec_ctx
    };
    save_suppressed_inbox_items(&opaque_ctx, &[(opaque_item, "muted_account".to_string())])?;

    let plain_opaque = Command::new(hgy_bin())
        .env_clear()
        .env("PATH", std::env::var("PATH").unwrap_or_default())
        .env("HGY_PASSPHRASE", pass)
        .env("HOME", &dir)
        .args([
            "--server",
            &base_url,
            "--keystore",
            ks_path.to_str().unwrap_or_default(),
            "--mls-state",
            mls_path.to_str().unwrap_or_default(),
            "inbox",
            "--lane",
            "social",
            "--include-filtered",
        ])
        .output()
        .await?;
    assert_eq!(plain_opaque.status.code(), Some(0));
    let plain_stdout = String::from_utf8_lossy(&plain_opaque.stdout);
    let plain_stderr = String::from_utf8_lossy(&plain_opaque.stderr);
    assert!(
        plain_stdout.contains(&format!(
            "inspect with `hgy --server {base_url} --keystore {} --mls-state {} inbox --lane social --json`",
            ks_path.display(),
            mls_path.display()
        )),
        "plain-text non-MLS opaque summary must prompt --json:\n{plain_stdout}"
    );
    assert!(
        plain_stderr.contains("retained opaque recovery copy"),
        "plain-text non-MLS opaque summary must note retention on stderr:\n{plain_stderr}"
    );
    assert!(
        rec_path.exists(),
        "plain-text non-MLS opaque summary MUST NOT drain the only recovery copy"
    );

    let json_opaque = Command::new(hgy_bin())
        .env_clear()
        .env("PATH", std::env::var("PATH").unwrap_or_default())
        .env("HGY_PASSPHRASE", pass)
        .env("HOME", &dir)
        .args([
            "--server",
            &base_url,
            "--keystore",
            ks_path.to_str().unwrap_or_default(),
            "--mls-state",
            mls_path.to_str().unwrap_or_default(),
            "--json",
            "inbox",
            "--lane",
            "social",
            "--include-filtered",
        ])
        .output()
        .await?;
    assert_eq!(json_opaque.status.code(), Some(0));
    let json_stdout = String::from_utf8_lossy(&json_opaque.stdout);
    assert!(
        json_stdout.contains("NON_MLS_OPAQUE_PAYLOAD_BYTES")
            && json_stdout.contains(&opaque_evt_id),
        "follow-up --json inspection must recover the full non-MLS opaque envelope:\n{json_stdout}"
    );
    assert!(
        !rec_path.exists(),
        "follow-up --json inspection emitting the full non-MLS opaque envelope must drain and unlink recovery"
    );

    let _ = stop_tx.send(());
    while tasks.join_next().await.is_some() {}
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

#[test]
fn tightening_long_lived_expiry_promotes_irreplaceable_and_survives_tier0_fill()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = temp_dir("tighten-promotes-irreplaceable")?;
    let ks_path = dir.join("keystore.json");
    let pass = b"tighten-irreplaceable-pass-42";
    let agent = format_typed_id(IdKind::Agent, 88_101);
    let device = format_typed_id(IdKind::Device, 88_201);
    let origin = "http://127.0.0.1:41999";
    let t0 = 1_800_000_000_000u64;
    let long_ttl_ms = 48 * 3_600_000u64;

    let make_item =
        |seq: u64, expires_at_ms: u64, burned_on_read: Option<bool>| SealedInboxItemDto {
            event_id: format_typed_id(IdKind::Event, 97_000 + seq),
            lane: "dm".to_string(),
            silent: false,
            created_at_ms: t0,
            expires_at_ms,
            cipher_suite: CipherSuiteId::MlsPqCnsa2Level5,
            encapsulated_key_b64: String::new(),
            ciphertext_b64: format!("payload-{seq}"),
            device_seals: Vec::new(),
            envelope_kind: Some("mls_group".to_string()),
            context_id: Some(format_typed_id(IdKind::Channel, 97_001)),
            dm_initiator_agent_id: None,
            dm_recipient_agent_id: None,
            burned_on_read,
            disappearing: None,
            msg_id: None,
            sender_proof: None,
            milestone_submitted: None,
            bounty_id: None,
        };

    // 1. Save a long-lived ordinary item (`+48h`) and a second long-lived item that will later
    //    be upgraded to `burned_on_read = Some(true)`. Both start as refetchable Tier-0 entries.
    let shortened_item = make_item(1, t0 + long_ttl_ms, Some(false));
    let burned_item = make_item(2, t0 + long_ttl_ms, Some(false));
    let ctx_save = InboxRecoveryContext {
        keystore_path: &ks_path,
        passphrase: pass,
        agent_id: &agent,
        device_id: &device,
        trusted_origin: origin,
        now_ms: t0,
    };
    save_suppressed_inbox_items(
        &ctx_save,
        &[
            (shortened_item.clone(), "muted_dm".to_string()),
            (burned_item.clone(), "muted_dm".to_string()),
        ],
    )?;
    let initial = load_recovered_inbox_items_for_lane(&ctx_save, "dm", None)?;
    assert_eq!(initial.len(), 2);
    assert!(
        initial.iter().all(|e| !e.irreplaceable),
        "long-lived entries must start as non-irreplaceable Tier-0 entries"
    );

    // 2. Final-device read shortens `shortened_item` to 4 minutes from `t_tighten` (with HTTP
    //    `Date` clock), and a second observation upgrades `burned_item` to `burned_on_read = true`
    //    without an HTTP `Date` clock. Both must monotonically promote `irreplaceable = true`.
    let t_tighten = t0 + 30_000;
    let short_deadline = t_tighten + 4 * 60_000;
    let ctx_tighten = InboxRecoveryContext {
        now_ms: t_tighten,
        ..ctx_save
    };
    let updated_short = tighten_existing_recovered_inbox_deadlines_cached(
        &ctx_tighten,
        &[(shortened_item.event_id.clone(), Some(false), short_deadline)],
        Some(t_tighten),
        None,
    )?;
    assert_eq!(updated_short, 1);

    let updated_burned = tighten_existing_recovered_inbox_deadlines(
        &ctx_tighten,
        &[(burned_item.event_id.clone(), Some(true), t0 + long_ttl_ms)],
    )?;
    assert_eq!(updated_burned, 1);

    // 3. Reopen and verify persisted `irreplaceable = true` on both entries.
    let after_tighten = load_recovered_inbox_items_for_lane(&ctx_tighten, "dm", None)?;
    assert_eq!(after_tighten.len(), 2);
    for entry in &after_tighten {
        assert!(
            entry.irreplaceable,
            "tightened entry {} must be promoted to irreplaceable on disk",
            entry.item.event_id
        );
    }

    // 4. Append `MAX_INBOX_RECOVERY_REFETCHABLE_ITEMS` (64) newer ordinary Tier-0 items: both
    //    promoted entries must survive Tier-0 capacity eviction up to their deadlines!
    let t_fill = t_tighten + 60_000;
    let ctx_fill = InboxRecoveryContext {
        now_ms: t_fill,
        ..ctx_save
    };
    let ordinary_batch: Vec<(SealedInboxItemDto, String)> = (0
        ..MAX_INBOX_RECOVERY_REFETCHABLE_ITEMS)
        .map(|i| {
            (
                make_item(100 + i as u64, t_fill + long_ttl_ms, Some(false)),
                "muted_dm".to_string(),
            )
        })
        .collect();
    save_suppressed_inbox_items(&ctx_fill, &ordinary_batch)?;

    let ctx_before_deadline = InboxRecoveryContext {
        now_ms: short_deadline - 1_000,
        ..ctx_save
    };
    let retained_before = load_recovered_inbox_items_for_lane(&ctx_before_deadline, "dm", None)?;
    let ids_before: Vec<&str> = retained_before
        .iter()
        .map(|e| e.item.event_id.as_str())
        .collect();
    assert!(
        ids_before.contains(&shortened_item.event_id.as_str()),
        "shortened entry promoted to irreplaceable must survive 64 newer Tier-0 entries until its deadline"
    );
    assert!(
        ids_before.contains(&burned_item.event_id.as_str()),
        "burned-on-read entry promoted to irreplaceable must survive 64 newer Tier-0 entries"
    );
    assert_eq!(
        retained_before.len(),
        MAX_INBOX_RECOVERY_REFETCHABLE_ITEMS + 2,
        "all 64 ordinary Tier-0 entries plus both promoted Tier-1 entries must coexist"
    );

    // 5. Once past `short_deadline`, the shortened entry expires cleanly while the burned entry
    //    remains until its 15-minute recovery ceiling.
    let ctx_after_deadline = InboxRecoveryContext {
        now_ms: short_deadline + 1,
        ..ctx_save
    };
    let retained_after = load_recovered_inbox_items_for_lane(&ctx_after_deadline, "dm", None)?;
    let ids_after: Vec<&str> = retained_after
        .iter()
        .map(|e| e.item.event_id.as_str())
        .collect();
    assert!(
        !ids_after.contains(&shortened_item.event_id.as_str()),
        "shortened entry must expire once its tightened deadline passes"
    );
    assert!(
        ids_after.contains(&burned_item.event_id.as_str()),
        "burned-on-read entry must remain retained until its 15-minute recovery window ends"
    );

    let _ = fs::remove_dir_all(&dir);
    Ok(())
}
