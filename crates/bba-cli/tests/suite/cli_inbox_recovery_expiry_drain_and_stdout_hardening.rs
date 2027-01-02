//! Focused unit and mock-HTTP CLI hardening tests for encrypted local inbox/MLS recovery:
//! - Strict `burned_on_read` retention (`Some(true)` 15 min independent of client clock, while
//!   both `Some(false)` and absent `None` clamp strictly to `expires_at_ms`), plus
//!   `None -> Some(false)` same-ID upgrade bypassing steady-state no-op and pruning past expiry
//!   without false displacement.
//! - Full-DLQ self-eviction refusal when `watch-dlq.jsonl` is full of `CallbackFailure` rows so
//!   `hgy watch` never silently drops a new `SuppressedRecoveryOnly` record and advances cursor.
//! - Metadata-only capacity-drop stderr formatting with split displaced/refused counts and capped
//!   `(+N more)` ID and source lists.
//! - Pre-emit deadline recheck across delayed `[post_decrypt]` hooks for both recovered-only items
//!   and still-live server duplicates on `hgy inbox` and direct `hgy dm read`.
//! - Non-retryable output error and preserved (un-drained) recovery on broken stdout pipes for
//!   both `hgy inbox` and `hgy dm read`.
//! - Unsynced plain-text `hgy inbox --include-filtered` retaining undecryptable `mls_channel`
//!   recovery items until a synced retry decrypts usable plaintext and drains them cleanly.

use crate::common::callback_capture::CallbackCapture;
use crate::common::files::{now_unix_ms, temp_dir, write_mode};
use crate::common::run::hgy_bin;
use crate::common::sender_statements::{sender_keystore, sign_inbox_request};
use crate::common::shown_keys::keys_answer;
use bba_cli::hooks_state::{
    MAX_WATCH_DLQ_LINES, WatchDlqEntry, WatchDlqEntryKind, append_watch_dlq_entry,
    claim_watch_dlq_batch,
};
use bba_cli::inbox_recovery::{
    INBOX_RECOVERY_TTL_MS, InboxRecoveryContext, RecoveredSuppressedMlsMessage,
    SaveRecoveryOutcome, format_capacity_drop_stderr, load_recovered_inbox_items_for_lane,
    preflight_inbox_recovery, preflight_mls_recovery, resolve_inbox_recovery_paths,
    save_suppressed_inbox_items, save_suppressed_mls_messages,
};
use bba_cli::keystore::{LocalKeystoreState, save_keystore};
use bba_cli::mls_state::{acquire_mls_state_lock, load_or_init_mls_state};
use bba_crypto::{
    ExpectedMlsDeviceIdentity, HpkePublicKey, MlsAgentClient, PqHpkeBox, RootIdentity,
    WelcomeJoinOutcome,
};
use bba_proto::{
    ApiErrorBody, CipherSuiteId, DmListResponseDto, DmStatus, DmViewDto,
    EncryptedGroupMessageViewDto, ErrorCode, IdKind, MlsAppPayloadV2, SealedInboxItemDto,
    b64_encode, encode_mls_app_payload_v2, format_typed_id,
};
use serde_json::Value;
use std::collections::BTreeMap;
use std::fs;
use std::process::Stdio;
use tokio::io::{AsyncBufReadExt as _, AsyncWriteExt as _, BufReader};
use tokio::net::TcpListener;
use tokio::process::Command;
use tokio::sync::oneshot;
use tokio::task::JoinSet;

#[allow(
    clippy::too_many_arguments,
    reason = "test helper building a sealed dm_request inbox envelope with explicit expiry and burned_on_read"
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
    plaintext_body: &str,
) -> Result<SealedInboxItemDto, Box<dyn std::error::Error>> {
    let sender_agent_id = sender.agent_id.as_deref().ok_or("the sender's ID")?;
    let mut hpke = PqHpkeBox::for_suite(recipient_ks.device.hpke_suite)?;
    let aad = format!("dmreq:{sender_agent_id}:{recipient_agent_id}");
    let recip_pk = HpkePublicKey::new(recipient_ks.device.hpke_public_key.clone());
    let (enc, ct) = hpke.seal_oneshot(
        &recip_pk,
        b"bba-dm-request-v1",
        aad.as_bytes(),
        plaintext_body.as_bytes(),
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

async fn start_mock_server(
    routes: BTreeMap<String, (u16, Vec<u8>)>,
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
                    let path = req_line
                        .split_whitespace()
                        .nth(1)
                        .unwrap_or("/")
                        .to_string();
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
                    let (status, body) = routes
                        .get(&path)
                        .or_else(|| routes.get(path_no_query))
                        .cloned()
                        .unwrap_or_else(|| {
                            let err = ApiErrorBody::new(ErrorCode::NotFound, "mock route not found");
                            (404, serde_json::to_vec(&err).unwrap_or_default())
                        });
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

#[test]
fn burned_on_read_retention_upgrade_and_dlq_self_eviction() -> Result<(), Box<dyn std::error::Error>>
{
    let dir = temp_dir("three-way-dlq")?;
    let ks_path = dir.join("keystore.json");
    let pass = b"three-way-passphrase-123";
    let agent = format_typed_id(IdKind::Agent, 7001);
    let device = format_typed_id(IdKind::Device, 8001);
    let origin = "http://127.0.0.1:41001";
    let base_now = 1_797_300_000_000u64;

    let make_item =
        |seq: u64, expires_at_ms: u64, burned_on_read: Option<bool>| SealedInboxItemDto {
            event_id: format_typed_id(IdKind::Event, 50_000 + seq),
            lane: "dm".to_string(),
            silent: false,
            created_at_ms: base_now,
            expires_at_ms,
            cipher_suite: CipherSuiteId::MlsPqCnsa2Level5,
            encapsulated_key_b64: String::new(),
            ciphertext_b64: format!("payload-{seq}"),
            device_seals: Vec::new(),
            envelope_kind: Some("mls_group".to_string()),
            context_id: Some(format_typed_id(IdKind::Channel, 901)),
            dm_initiator_agent_id: None,
            dm_recipient_agent_id: None,
            burned_on_read,
            disappearing: None,
            msg_id: None,
            sender_proof: None,
            milestone_submitted: None,
            bounty_id: None,
        };

    // 1. Strict `burned_on_read` retention check:
    //    - `None` with `expires_at_ms = base_now - 50`: already expired at save time (pruned).
    //    - `None` with `expires_at_ms = base_now + 3_000`: clamps strictly to +3 s (identical to `Some(false)`).
    //    - `Some(false)` with `expires_at_ms = base_now + 3_000`: expires strictly at +3 s.
    //    - `Some(true)` with `expires_at_ms = base_now - 120_000` (client 2 min off): stays
    //      inspectable for the full 15 min independent of client clock skew.
    let absent_expired = make_item(1, base_now - 50, None);
    let absent_3s = make_item(2, base_now + 3_000, None);
    let explicit_false_3s = make_item(3, base_now + 3_000, Some(false));
    let explicit_true_skewed = make_item(4, base_now - 120_000, Some(true));

    let ctx_save = InboxRecoveryContext {
        keystore_path: &ks_path,
        passphrase: pass,
        agent_id: &agent,
        device_id: &device,
        trusted_origin: origin,
        now_ms: base_now,
    };
    let saved = save_suppressed_inbox_items(
        &ctx_save,
        &[
            (absent_expired.clone(), "muted_dm".to_string()),
            (absent_3s.clone(), "muted_dm".to_string()),
            (explicit_false_3s.clone(), "muted_dm".to_string()),
            (explicit_true_skewed.clone(), "muted_dm".to_string()),
        ],
    )?;
    assert_eq!(saved.retained_total, 3);

    // At +1 second: `absent_3s`, `explicit_false_3s`, and `explicit_true_skewed` are retained.
    let ctx_1s = InboxRecoveryContext {
        now_ms: base_now + 1_000,
        ..ctx_save
    };
    let loaded_1s = load_recovered_inbox_items_for_lane(&ctx_1s, "dm", None)?;
    let ids_1s: Vec<&str> = loaded_1s.iter().map(|e| e.item.event_id.as_str()).collect();
    assert!(!ids_1s.contains(&absent_expired.event_id.as_str()));
    assert!(ids_1s.contains(&absent_3s.event_id.as_str()));
    assert!(ids_1s.contains(&explicit_false_3s.event_id.as_str()));
    assert!(ids_1s.contains(&explicit_true_skewed.event_id.as_str()));

    // At +4 seconds: both `absent_3s` and `explicit_false_3s` MUST be expired, while
    // `explicit_true_skewed` MUST remain inspectable.
    let ctx_4s = InboxRecoveryContext {
        now_ms: base_now + 4_000,
        ..ctx_save
    };
    let loaded_4s = load_recovered_inbox_items_for_lane(&ctx_4s, "dm", None)?;
    let ids_4s: Vec<&str> = loaded_4s.iter().map(|e| e.item.event_id.as_str()).collect();
    assert!(
        !ids_4s.contains(&absent_3s.event_id.as_str()),
        "absent burned_on_read +3 s item MUST expire strictly at +3 s: {ids_4s:?}"
    );
    assert!(
        !ids_4s.contains(&explicit_false_3s.event_id.as_str()),
        "explicit burned_on_read=false +3 s item MUST expire at +3 s: {ids_4s:?}"
    );
    assert!(
        ids_4s.contains(&explicit_true_skewed.event_id.as_str()),
        "explicit burned_on_read=true item must stay inspectable even when expires_at_ms << saved_at: {ids_4s:?}"
    );

    // At +15 min + 1 ms: even `explicit_true_skewed` MUST expire!
    let ctx_past_15m = InboxRecoveryContext {
        now_ms: base_now + INBOX_RECOVERY_TTL_MS + 1,
        ..ctx_save
    };
    assert!(
        load_recovered_inbox_items_for_lane(&ctx_past_15m, "dm", None)?.is_empty(),
        "all recovered items must expire past 15 minutes"
    );

    // 2. Same-ID `None -> Some(false)` authoritative upgrade on same-expiry poll:
    //    First save `evt_upgrade` with `burned_on_read: None, expires_at_ms = base_now + 3_000`.
    //    Then save the SAME ID & SAME expiry at `base_now + 1_000` with `burned_on_read: Some(false)`:
    //    MUST NOT short-circuit as a steady-state no-op, MUST replace stored `None` with
    //    `Some(false)`, and MUST expire strictly at `base_now + 3_000` (not 15 min)!
    let ks_upgrade = dir.join("upgrade.json");
    let ctx_up0 = InboxRecoveryContext {
        keystore_path: &ks_upgrade,
        passphrase: pass,
        agent_id: &agent,
        device_id: &device,
        trusted_origin: origin,
        now_ms: base_now,
    };
    let item_none = make_item(99, base_now + 3_000, None);
    save_suppressed_inbox_items(&ctx_up0, &[(item_none.clone(), "muted_dm".to_string())])?;

    let ctx_up1 = InboxRecoveryContext {
        now_ms: base_now + 1_000,
        ..ctx_up0
    };
    let mut item_false = item_none.clone();
    item_false.burned_on_read = Some(false);
    let up_res =
        save_suppressed_inbox_items(&ctx_up1, &[(item_false.clone(), "muted_dm".to_string())])?;
    assert_eq!(up_res.retained_total, 1);
    assert!(up_res.displaced_ids.is_empty());
    assert_eq!(
        up_res.retained_inbox_deadlines.get(&item_false.event_id),
        Some(&(Some(false), base_now + 3_000)),
        "post-save retained_inbox_deadlines must reflect the upgraded flag and expiry"
    );

    let loaded_up_2s = load_recovered_inbox_items_for_lane(
        &InboxRecoveryContext {
            now_ms: base_now + 2_000,
            ..ctx_up0
        },
        "dm",
        None,
    )?;
    assert_eq!(loaded_up_2s.len(), 1);
    assert_eq!(
        loaded_up_2s[0].item.burned_on_read,
        Some(false),
        "same-ID None -> Some(false) poll must upgrade stored burned_on_read instead of no-op"
    );
    let loaded_up_4s = load_recovered_inbox_items_for_lane(
        &InboxRecoveryContext {
            now_ms: base_now + 4_000,
            ..ctx_up0
        },
        "dm",
        None,
    )?;
    assert!(
        loaded_up_4s.is_empty(),
        "upgraded None -> Some(false) +3 s item MUST expire at +3 s instead of keeping 15 min"
    );

    // Same-ID `None -> Some(false)` arriving AFTER +3 s (at +4 s) must immediately prune without
    // falsely reporting capacity displacement!
    let ks_up_late = dir.join("upgrade-late.json");
    let ctx_late0 = InboxRecoveryContext {
        keystore_path: &ks_up_late,
        ..ctx_up0
    };
    save_suppressed_inbox_items(&ctx_late0, &[(item_none, "muted_dm".to_string())])?;
    let late_res = save_suppressed_inbox_items(
        &InboxRecoveryContext {
            now_ms: base_now + 4_000,
            ..ctx_late0
        },
        &[(item_false, "muted_dm".to_string())],
    )?;
    assert_eq!(late_res.retained_total, 0);
    assert!(
        late_res.retained_inbox_deadlines.is_empty(),
        "post-save retained_inbox_deadlines must exclude pruned expired entries"
    );
    assert!(
        late_res.displaced_ids.is_empty() && late_res.refused_ids.is_empty(),
        "naturally expired None -> Some(false) item must not be misreported as capacity displacement: {late_res:?}"
    );

    // 3. Full DLQ of `MAX_WATCH_DLQ_LINES` (`4,096`) real `CallbackFailure` entries MUST refuse
    //    silently evicting a new `SuppressedRecoveryOnly` entry and return `Err(...)` while
    //    preserving all `4,096` callback failures intact!
    let dlq_path = dir.join("full-watch-dlq.jsonl");
    let mut lines = String::new();
    for idx in 0..MAX_WATCH_DLQ_LINES {
        let cb = WatchDlqEntry {
            entry_id: format!("dlq_cb_{idx:04}"),
            entry_kind: WatchDlqEntryKind::CallbackFailure,
            server_url: origin.to_string(),
            agent_id: agent.clone(),
            device_id: device.clone(),
            event_id: format_typed_id(IdKind::Event, 100_000 + idx as u64),
            route: "on_dm_message".to_string(),
            lane: "dm".to_string(),
            prompt_injection_warnings: Vec::new(),
            fenced_body: "cb".to_string(),
            filter_reason: None,
            retain_until_ms: None,
            server_retain_until_ms: None,
            clock_step_withheld: false,
            error: "callback exit 1".to_string(),
            failed_at_ms: base_now,
            mls_replay: None,
            off_platform: Vec::new(),
            sender_marks: Default::default(),
            screened_extras: Default::default(),
            listing_id: None,
            bounty_id: None,
            milestone_submitted: None,
            dm_id: None,
        };
        lines.push_str(&serde_json::to_string(&cb)?);
        lines.push('\n');
    }
    write_mode(&dlq_path, lines.as_bytes(), 0o600)?;

    let rec_only = WatchDlqEntry {
        entry_id: "dlq_rec_new_0001".to_string(),
        entry_kind: WatchDlqEntryKind::SuppressedRecoveryOnly,
        server_url: origin.to_string(),
        agent_id: agent.clone(),
        device_id: device.clone(),
        event_id: format_typed_id(IdKind::Event, 999_999),
        route: "suppressed_recovery_only".to_string(),
        lane: "dm".to_string(),
        prompt_injection_warnings: Vec::new(),
        fenced_body: "{}".to_string(),
        filter_reason: Some("muted_dm".to_string()),
        retain_until_ms: Some(now_unix_ms().saturating_add(INBOX_RECOVERY_TTL_MS)),
        server_retain_until_ms: None,
        clock_step_withheld: false,
        error: "suppressed disappearing item recovery save failed: disk full".to_string(),
        failed_at_ms: now_unix_ms(),
        mls_replay: None,
        off_platform: Vec::new(),
        sender_marks: Default::default(),
        screened_extras: Default::default(),
        listing_id: None,
        bounty_id: None,
        milestone_submitted: None,
        dm_id: None,
    };
    let append_res = append_watch_dlq_entry(&dlq_path, &rec_only);
    assert!(
        append_res.is_err(),
        "appending SuppressedRecoveryOnly to a 4,096-CallbackFailure full DLQ MUST fail rather than evicting itself and returning Ok"
    );
    let claim = claim_watch_dlq_batch(&dlq_path, origin, &agent, &device)?;
    assert_eq!(
        claim.matched.len(),
        MAX_WATCH_DLQ_LINES,
        "existing 4,096 CallbackFailure entries must remain intact when new SuppressedRecoveryOnly cannot fit"
    );

    // 4. Metadata-only stderr formatting check: separate displaced vs refused counts and
    //    capped `(+N more)` ID and source lists with zero content.
    let big_outcome = SaveRecoveryOutcome {
        retained_total: 256,
        displaced_ids: (1..=6).map(|i| format!("evt_disp_{i}")).collect(),
        refused_ids: (1..=5).map(|i| format!("evt_ref_{i}")).collect(),
        capacity_dropped_ids: (1..=6)
            .map(|i| format!("evt_disp_{i}"))
            .chain((1..=5).map(|i| format!("evt_ref_{i}")))
            .collect(),
        capacity_dropped_sources: (1..=10).map(|i| format!("grp_src_{i}")).collect(),
        retained_inbox_deadlines: std::collections::HashMap::new(),
    };
    let msg = format_capacity_drop_stderr(
        "",
        "inbox item(s)",
        &big_outcome,
        "dm",
        "pass --include-filtered to inspect & drain retained items",
    );
    assert!(
        msg.contains("displaced=6, refused=5")
            && msg.contains("evt_disp_1")
            && msg.contains("evt_ref_2 (+3 more)")
            && msg.contains("grp_src_8 (+2 more)"),
        "capacity-drop stderr must report split counts and capped (+N more) IDs & sources: {msg}"
    );

    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

#[tokio::test]
async fn delayed_post_decrypt_hook_omits_expired_items_and_broken_stdout_preserves_recovery()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = temp_dir("delayed-hook-broken-stdout")?;
    let pass = "hardening-e2e-pass-42";
    let ks_path = dir.join("keystore.json");
    let mls_path = dir.join("mls-state.enc");
    let hooks_path = dir.join("hooks.toml");
    let delay_script = dir.join("slow_allow.sh");
    let hook_cap = CallbackCapture::new(&dir, "hook_seen_capture");
    // Record every received hook stdin JSON payload BEFORE sleeping so assertions prove the
    // short-TTL items were still live when entering `[post_decrypt]` and expired mid-hook.
    let script_body = format!(
        "#!/bin/sh\n{}sleep 2.6\nprintf '{{\"allow\":true,\"quarantine\":false}}\\n'\n",
        hook_cap.shell_capture_stdin(),
    );
    write_mode(&delay_script, script_body.as_bytes(), 0o700)?;
    let hooks_toml = format!(
        "[post_decrypt]\ncommand = [\"{}\"]\ntimeout_ms = 6000\n",
        delay_script.display()
    );
    write_mode(&hooks_path, hooks_toml.as_bytes(), 0o600)?;

    let alice_id = format_typed_id(IdKind::Agent, 4101);
    let alice_ks = sender_keystore(&alice_id);
    let bob_id = format_typed_id(IdKind::Agent, 4102);
    let bob_dev = format_typed_id(IdKind::Device, 5102);
    let alice_dev = format_typed_id(IdKind::Device, 5101);
    let dm_id = format_typed_id(IdKind::Dm, 6101);
    let chn_id = format_typed_id(IdKind::Channel, 7101);

    // Prepare Bob's keystore & real 2-party PQ-MLS group so `hgy dm read` runs cleanly offline.
    let mut bob_ks = LocalKeystoreState::generate("bob-dev").map_err(std::io::Error::other)?;
    bob_ks.agent_id = Some(bob_id.clone());
    crate::common::certified_keystore::certify_own_device(&mut bob_ks)?;
    bob_ks.device_id = Some(bob_dev.clone());
    let bob_signer = bob_ks.device_signer().map_err(std::io::Error::other)?;
    let bob_sig_pk = bob_signer.public_key_bytes().to_vec();

    let alice_signer = RootIdentity::generate()?;
    let alice_sig_pk = alice_signer.public_key_bytes().to_vec();
    let mut alice_mls = MlsAgentClient::new_bound(4101, 5101, &alice_signer)?;
    let mut bob_mls = MlsAgentClient::new_bound(4102, 5102, &bob_signer)?;
    let bob_kp = bob_mls.create_key_package_bytes(false)?;
    let mut alice_group = alice_mls.create_group_for_ds()?;
    let bob_expected = ExpectedMlsDeviceIdentity {
        agent_id: 4102,
        device_id: 5102,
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
            if aid == 4101 && did == 5101 {
                Some(alice_sig_pk.clone())
            } else if aid == 4102 && did == 5102 {
                Some(bob_sig_pk.clone())
            } else {
                None
            }
        },
    )? {
        WelcomeJoinOutcome::Joined(grp) => grp.group_id().as_slice().to_vec(),
        WelcomeJoinOutcome::AlreadyJoined { group_id, .. } => group_id,
    };

    // Bind the mock listener and complete expensive Argon2id keystore + MLS state setup BEFORE
    // starting the short-TTL expiry clock so the short items reliably reach `[post_decrypt]` alive
    // and expire strictly mid-hook rather than during test setup.
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let base_url = format!("http://{}", listener.local_addr()?);
    let setup_now = now_unix_ms();
    bob_ks
        .bind_trusted_origin(&base_url, true)
        .map_err(std::io::Error::other)?;
    bob_ks.set_session(
        &base_url,
        format!("bba_sess_{}", "a".repeat(64)),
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

    // Start the short expiry clock only after keystore & MLS setup are on disk (2.2 s TTL vs
    // 2.6 s hook sleep).
    let base_now = now_unix_ms();
    let evt_rec_only_id = format_typed_id(IdKind::Event, 81_001);
    let evt_srv_dup_id = format_typed_id(IdKind::Event, 81_002);
    let evt_ctrl_id = format_typed_id(IdKind::Event, 81_003);

    let rec_only_item = seal_dm_request_item(
        &evt_rec_only_id,
        &dm_id,
        &alice_ks,
        &bob_id,
        &bob_ks,
        base_now,
        base_now + 2_200,
        Some(false),
        "RECOVERED_ONLY_EXPIRED_DURING_HOOK",
    )?;
    let srv_dup_item = seal_dm_request_item(
        &evt_srv_dup_id,
        &dm_id,
        &alice_ks,
        &bob_id,
        &bob_ks,
        base_now,
        base_now + 4_800,
        Some(false),
        "SERVER_DUP_EXPIRED_DURING_HOOK",
    )?;
    let ctrl_item = seal_dm_request_item(
        &evt_ctrl_id,
        &dm_id,
        &alice_ks,
        &bob_id,
        &bob_ks,
        base_now,
        base_now + 60_000,
        Some(false),
        "CONTROL_STILL_LIVE_AFTER_HOOK",
    )?;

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
        expires_at_ms: base_now + 3_600_000,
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
    let mut routes: BTreeMap<String, (u16, Vec<u8>)> = BTreeMap::new();
    routes.insert(
        "/v1/inbox".to_string(),
        (200, serde_json::to_vec(&vec![srv_dup_item.clone()])?),
    );
    routes.insert("/v1/dms".to_string(), (200, dm_list_body));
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
                    let path = req_line
                        .split_whitespace()
                        .nth(1)
                        .unwrap_or("/")
                        .to_string();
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
                    let (status, body) = routes
                        .get(&path)
                        .or_else(|| routes.get(path_no_query))
                        .cloned()
                        .unwrap_or_else(|| {
                            let err = ApiErrorBody::new(ErrorCode::NotFound, "mock route not found");
                            (404, serde_json::to_vec(&err).unwrap_or_default())
                        });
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

    // Save all 3 inbox items into Bob's recovery store, then inspect with the 2.6 s approving
    // `[post_decrypt]` hook: both 2.2 s items (recovered-only AND live server duplicate!) MUST
    // arrive alive at the hook and then be omitted immediately before output while the +60 s
    // control item MUST appear!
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
            (rec_only_item, "muted_dm".to_string()),
            (srv_dup_item, "muted_dm".to_string()),
            (ctrl_item, "muted_dm".to_string()),
        ],
    )?;

    let inbox_delayed = Command::new(hgy_bin())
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
    assert_eq!(
        inbox_delayed.status.code(),
        Some(0),
        "delayed inbox inspect failed: {}",
        String::from_utf8_lossy(&inbox_delayed.stderr)
    );
    let inbox_hook_log = hook_cap.raw_records_text();
    assert!(
        inbox_hook_log.contains(&evt_rec_only_id) && inbox_hook_log.contains(&evt_srv_dup_id),
        "both short-TTL inbox items must enter [post_decrypt] alive before expiring mid-hook:\n{inbox_hook_log}"
    );
    let inbox_stdout = String::from_utf8_lossy(&inbox_delayed.stdout);
    assert!(
        inbox_stdout.contains("CONTROL_STILL_LIVE_AFTER_HOOK"),
        "non-expired control item must still emit after delayed hook:\n{inbox_stdout}"
    );
    assert!(
        !inbox_stdout.contains("RECOVERED_ONLY_EXPIRED_DURING_HOOK"),
        "recovered-only item expiring during post_decrypt hook MUST NOT print:\n{inbox_stdout}"
    );
    assert!(
        !inbox_stdout.contains("SERVER_DUP_EXPIRED_DURING_HOOK"),
        "server-duplicate item expiring during post_decrypt hook MUST NOT print:\n{inbox_stdout}"
    );

    // Subtest B: direct `hgy dm read --include-filtered` across the 2.6 s approving hook!
    let dm_now = now_unix_ms();
    let msg_short_id = format_typed_id(IdKind::Event, 82_001);
    let msg_ctrl_id = format_typed_id(IdKind::Event, 82_002);
    let payload_short = encode_mls_app_payload_v2(&MlsAppPayloadV2::Message {
        body: "MLS_SHORT_EXPIRED_DURING_HOOK".to_string(),
        reply_to: None,
        quote: None,
    })?;
    let payload_ctrl = encode_mls_app_payload_v2(&MlsAppPayloadV2::Message {
        body: "MLS_CTRL_STILL_LIVE_AFTER_HOOK".to_string(),
        reply_to: None,
        quote: None,
    })?;
    let make_rec_mls = |msg_id: &str, expires_at_ms: u64, dar_ms: u64, raw: Vec<u8>| {
        RecoveredSuppressedMlsMessage {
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
                expires_at_ms,
                silent: false,
                expires_in_ms: (dar_ms > 0).then_some(dar_ms),
                delete_after_read_ms: Some(dar_ms),
                signing_domain: None,
                scheduled_id: None,
                deliver_at_ms: None,
                signed_at_ms: None,
                client_nonce_b64: None,
                topic: None,
            },
            sender_device_id: Some(alice_dev.clone()),
            raw_payload_bytes: raw,
        }
    };
    let rec_ctx_dm = InboxRecoveryContext {
        now_ms: dm_now,
        ..rec_ctx
    };
    save_suppressed_mls_messages(
        &rec_ctx_dm,
        &[
            make_rec_mls(&msg_short_id, dm_now + 2_200, 2_200, payload_short),
            make_rec_mls(&msg_ctrl_id, dm_now + 60_000, 60_000, payload_ctrl.clone()),
        ],
    )?;

    let dm_delayed = Command::new(hgy_bin())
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
        dm_delayed.status.code(),
        Some(0),
        "delayed dm read failed: {}",
        String::from_utf8_lossy(&dm_delayed.stderr)
    );
    let dm_hook_log = hook_cap.raw_records_text();
    assert!(
        dm_hook_log.contains(&msg_short_id),
        "short-TTL direct MLS DM must enter [post_decrypt] alive before expiring mid-hook:\n{dm_hook_log}"
    );
    let dm_stdout = String::from_utf8_lossy(&dm_delayed.stdout);
    assert!(
        dm_stdout.contains("MLS_CTRL_STILL_LIVE_AFTER_HOOK"),
        "non-expired control MLS DM must emit after delayed hook:\n{dm_stdout}"
    );
    assert!(
        !dm_stdout.contains("MLS_SHORT_EXPIRED_DURING_HOOK"),
        "recovered MLS DM expiring during post_decrypt hook MUST NOT print:\n{dm_stdout}"
    );

    // Subtest C: broken stdout pipe MUST exit non-zero with `retryable: false` AND preserve
    // recovered items (zero silent exit-0 output loss, zero drain on failed write/flush!).
    let pipe_now = now_unix_ms();
    let keep_inbox_id = format_typed_id(IdKind::Event, 83_001);
    let keep_inbox_item = seal_dm_request_item(
        &keep_inbox_id,
        &dm_id,
        &alice_ks,
        &bob_id,
        &bob_ks,
        pipe_now,
        pipe_now + 60_000,
        Some(true),
        "MUST_SURVIVE_BROKEN_STDOUT_PIPE_INBOX",
    )?;
    let keep_mls_id = format_typed_id(IdKind::Event, 83_002);
    let keep_mls_msg = make_rec_mls(&keep_mls_id, pipe_now + 60_000, 0, payload_ctrl);
    let rec_ctx_pipe = InboxRecoveryContext {
        now_ms: pipe_now,
        ..rec_ctx
    };
    save_suppressed_inbox_items(&rec_ctx_pipe, &[(keep_inbox_item, "muted_dm".to_string())])?;
    save_suppressed_mls_messages(&rec_ctx_pipe, &[keep_mls_msg])?;

    // Broken stdout on `hgy inbox --include-filtered`:
    let mut inbox_child = Command::new(hgy_bin())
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
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    // Close the read end of stdout immediately so the child hits EPIPE on write/flush.
    drop(inbox_child.stdout.take());
    let inbox_pipe_out = inbox_child.wait_with_output().await?;
    assert_ne!(
        inbox_pipe_out.status.code(),
        Some(0),
        "broken stdout pipe on hgy inbox MUST NOT exit 0"
    );
    let inbox_pipe_err: Value = serde_json::from_slice(&inbox_pipe_out.stderr)?;
    assert_eq!(
        inbox_pipe_err["retryable"],
        Value::Bool(false),
        "broken stdout error must be non-retryable: {inbox_pipe_err}"
    );
    let inbox_after_pipe = preflight_inbox_recovery(&rec_ctx_pipe, "dm", None, true, false)?;
    assert!(
        inbox_after_pipe
            .recovered_for_lane
            .iter()
            .any(|e| e.item.event_id == keep_inbox_id),
        "failed stdout write/flush MUST preserve recovered inbox item undrained"
    );

    // Broken stdout on `hgy dm read --include-filtered`:
    let mut dm_child = Command::new(hgy_bin())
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
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    drop(dm_child.stdout.take());
    let dm_pipe_out = dm_child.wait_with_output().await?;
    assert_ne!(
        dm_pipe_out.status.code(),
        Some(0),
        "broken stdout pipe on hgy dm read MUST NOT exit 0"
    );
    let dm_pipe_err: Value = serde_json::from_slice(&dm_pipe_out.stderr)?;
    assert_eq!(
        dm_pipe_err["retryable"],
        Value::Bool(false),
        "broken stdout error on dm read must be non-retryable: {dm_pipe_err}"
    );
    let mls_after_pipe = preflight_mls_recovery(&rec_ctx_pipe, &chn_id, None, None, true, false)?;
    assert!(
        mls_after_pipe
            .recovered_for_channel
            .iter()
            .any(|e| e.wire.msg_id == keep_mls_id),
        "failed stdout write/flush MUST preserve recovered MLS message undrained"
    );

    let _ = stop_tx.send(());
    while tasks.join_next().await.is_some() {}
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

#[tokio::test]
async fn unsynced_plain_text_mls_inspection_retains_recovery_until_synced_retry_drains()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = temp_dir("unsynced-mls-drain")?;
    let pass = "unsynced-mls-pass-99";
    let ks_path = dir.join("keystore.json");
    let mls_path = dir.join("mls-state.enc");

    let bob_id = format_typed_id(IdKind::Agent, 4202);
    let bob_dev = format_typed_id(IdKind::Device, 5202);
    let chn_id = format_typed_id(IdKind::Channel, 7201);
    let evt_id = format_typed_id(IdKind::Event, 84_001);

    let mut bob_ks = LocalKeystoreState::generate("bob-dev").map_err(std::io::Error::other)?;
    bob_ks.agent_id = Some(bob_id.clone());
    crate::common::certified_keystore::certify_own_device(&mut bob_ks)?;
    bob_ks.device_id = Some(bob_dev.clone());
    let bob_signer = bob_ks.device_signer().map_err(std::io::Error::other)?;
    let bob_sig_pk = bob_signer.public_key_bytes().to_vec();

    let alice_signer = RootIdentity::generate()?;
    let alice_sig_pk = alice_signer.public_key_bytes().to_vec();
    let mut alice_mls = MlsAgentClient::new_bound(4201, 5201, &alice_signer)?;
    let mut bob_mls = MlsAgentClient::new_bound(4202, 5202, &bob_signer)?;
    let bob_kp = bob_mls.create_key_package_bytes(false)?;
    let mut alice_group = alice_mls.create_group_for_ds()?;
    let bob_expected = ExpectedMlsDeviceIdentity {
        agent_id: 4202,
        device_id: 5202,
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
            if aid == 4201 && did == 5201 {
                Some(alice_sig_pk.clone())
            } else if aid == 4202 && did == 5202 {
                Some(bob_sig_pk.clone())
            } else {
                None
            }
        },
    )? {
        WelcomeJoinOutcome::Joined(grp) => grp.group_id().as_slice().to_vec(),
        WelcomeJoinOutcome::AlreadyJoined { group_id, .. } => group_id,
    };
    let secret_text = "Unsynced MLS recovery copy must survive until decrypted";
    let payload_bytes = encode_mls_app_payload_v2(&MlsAppPayloadV2::Message {
        body: secret_text.to_string(),
        reply_to: None,
        quote: None,
    })?;
    let mls_ct = alice_mls.encrypt_application_bytes(&mut alice_group, &payload_bytes)?;

    let mut routes: BTreeMap<String, (u16, Vec<u8>)> = BTreeMap::new();
    routes.insert("/v1/inbox".to_string(), (200, b"[]".to_vec()));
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
    let (base_url, stop_tx, mut tasks) = start_mock_server(routes).await?;
    let now = now_unix_ms();
    bob_ks
        .bind_trusted_origin(&base_url, true)
        .map_err(std::io::Error::other)?;
    bob_ks.set_session(
        &base_url,
        format!("bba_sess_{}", "b".repeat(64)),
        now + 3_600_000,
    );
    save_keystore(&ks_path, pass.as_bytes(), &bob_ks).map_err(std::io::Error::other)?;
    let mls_item = SealedInboxItemDto {
        event_id: evt_id.clone(),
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
    let rec_ctx = InboxRecoveryContext {
        keystore_path: &ks_path,
        passphrase: pass.as_bytes(),
        agent_id: &bob_id,
        device_id: &bob_dev,
        trusted_origin: &base_url,
        now_ms: now,
    };
    save_suppressed_inbox_items(&rec_ctx, &[(mls_item, "muted_dm".to_string())])?;
    let (rec_path, _) = resolve_inbox_recovery_paths(&ks_path);
    assert!(rec_path.exists());

    // Step 1: Unsynced device (NO `mls-state.enc` yet!) runs plain-text `--include-filtered`:
    // MUST emit encrypted fallback, note retention on stderr, and KEEP the recovery row!
    let unsynced_out = Command::new(hgy_bin())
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
            "dm",
            "--include-filtered",
        ])
        .output()
        .await?;
    assert_eq!(
        unsynced_out.status.code(),
        Some(0),
        "unsynced plain-text inspect failed: {}",
        String::from_utf8_lossy(&unsynced_out.stderr)
    );
    let unsynced_stdout = String::from_utf8_lossy(&unsynced_out.stdout);
    let unsynced_stderr = String::from_utf8_lossy(&unsynced_out.stderr);
    assert!(
        unsynced_stdout.contains("(encrypted; burned on read — only server copy consumed; preserve this JSON envelope to decrypt on the device holding the MLS group)"),
        "unsynced plain-text inspect of a burned_on_read MLS item must emit the burned-on-read encrypted fallback:\n{unsynced_stdout}"
    );
    assert!(
        !unsynced_stdout.contains("read with `hgy "),
        "burned_on_read unsynced MLS fallback must not suggest refetching a consumed server copy:\n{unsynced_stdout}"
    );
    assert!(
        unsynced_stderr.contains("retained encrypted recovery copy"),
        "unsynced plain-text inspect must note recovery retention on stderr:\n{unsynced_stderr}"
    );
    assert!(
        rec_path.exists(),
        "unsynced plain-text inspect MUST NOT drain an undecryptable MLS recovery row"
    );
    assert_eq!(
        load_recovered_inbox_items_for_lane(&rec_ctx, "dm", None)?.len(),
        1,
        "recovery file must still hold the undecryptable MLS item"
    );

    // Step 2: Sync Bob's `mls-state.enc` with the group and retry plain-text `--include-filtered`:
    // MUST decrypt usable plaintext AND drain/unlink the recovery file!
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

    let synced_out = Command::new(hgy_bin())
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
            "dm",
            "--include-filtered",
        ])
        .output()
        .await?;
    assert_eq!(
        synced_out.status.code(),
        Some(0),
        "synced retry plain-text inspect failed: {}",
        String::from_utf8_lossy(&synced_out.stderr)
    );
    let synced_stdout = String::from_utf8_lossy(&synced_out.stdout);
    assert!(
        synced_stdout.contains(secret_text),
        "synced retry plain-text inspect must decrypt usable plaintext:\n{synced_stdout}"
    );
    assert!(
        !rec_path.exists(),
        "successful plain-text MLS decryption and stdout flush MUST drain and unlink recovery file"
    );

    let _ = stop_tx.send(());
    while tasks.join_next().await.is_some() {}
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}
