//! `hgy watch --replay-dlq` decrypts a dead-letter row's sealed MLS message again only when the
//! row is one watch wrote for an MLS message: its route came from the item's own envelope kind
//! (`on_dm_message` / `on_group_message`) and its sealed item carries the row's own event ID. An
//! HPKE row's fenced body is a peer's text: one crafted to look like a sealed MLS item carrying
//! someone else's ciphertext is replayed as it is.

#![allow(clippy::expect_used, clippy::panic, reason = "test assertions")]

use crate::common::unread_mock_server::{
    UnreadMockConfig, UnreadMockServer, make_dm_view, repin_and_save_keystore, seed_enrolled_agent,
    unread_temp_dir,
};
use bba_cli::{
    InboxDecryptContext, client::BbaHttpClient, is_mls_past_generation_error,
    is_mls_secret_reuse_or_own_error, mls_replay_pointer_text, mls_replay_pointer_text_for,
    mls_watch_pointer_text, mls_watch_pointer_text_for, sealed_mls_item_for_replay,
};
use bba_crypto::CryptoError;
use bba_proto::{CipherSuiteId, DmStatus, IdKind, SealedInboxItemDto, format_typed_id};
use serde_json::json;
use std::collections::HashSet;
use std::fs;

fn fenced(body: &str) -> String {
    format!(
        "<bba-untrusted-data nonce=\"0123456789abcdef0123456789abcdef\" source=\"dm:evt_0000000000001\">\n{body}\n</bba-untrusted-data nonce=\"0123456789abcdef0123456789abcdef\">"
    )
}

fn sealed_mls(event_id: &str) -> String {
    json!({
        "event_id": event_id,
        "lane": "dm",
        "silent": false,
        "created_at_ms": 1,
        "expires_at_ms": 2,
        "cipher_suite": "MlsPqCnsa2Level5",
        "encapsulated_key_b64": "",
        "ciphertext_b64": "AAEC",
        "envelope_kind": "mls_group",
        "context_id": "grp_0000000000711",
    })
    .to_string()
}

#[test]
fn replay_decrypts_only_rows_watch_wrote_for_mls_messages() {
    let own = fenced(&sealed_mls("evt_0000000000001"));
    // A genuine MLS row: its route and the sealed item's event ID match.
    for route in ["on_dm_message", "on_group_message"] {
        let item = sealed_mls_item_for_replay(route, "evt_0000000000001", &own)
            .unwrap_or_else(|| panic!("{route}: a genuine MLS row is decrypted again"));
        assert_eq!(item.event_id, "evt_0000000000001");
    }
    // A peer's DM request or market message whose text is a crafted sealed MLS item.
    for route in ["on_dm_request", "on_market_message", "default", ""] {
        assert!(
            sealed_mls_item_for_replay(route, "evt_0000000000001", &own).is_none(),
            "{route}: an HPKE row is replayed as it is"
        );
    }
    // Someone else's ciphertext under this row's event ID.
    let other = fenced(&sealed_mls("evt_0000000000002"));
    assert!(sealed_mls_item_for_replay("on_dm_message", "evt_0000000000001", &other).is_none());
    // Not a sealed MLS item at all.
    let text = fenced("Meet at the north gate.");
    assert!(sealed_mls_item_for_replay("on_dm_message", "evt_0000000000001", &text).is_none());
}

#[test]
fn mls_watch_and_replay_pointer_text_respect_group_route_on_dm_lane() {
    let grp_id = "grp_0000000000711";
    let evt_id = "evt_0000000000001";
    let dm_lane_item = SealedInboxItemDto {
        event_id: evt_id.to_string(),
        lane: "dm".to_string(),
        silent: false,
        created_at_ms: 1,
        expires_at_ms: 2,
        cipher_suite: CipherSuiteId::MlsPqCnsa2Level5,
        encapsulated_key_b64: String::new(),
        ciphertext_b64: "AAEC".to_string(),
        envelope_kind: Some("mls_group".to_string()),
        context_id: Some(grp_id.to_string()),
        msg_id: Some("evt_0000000000009".to_string()),
        burned_on_read: None,
        disappearing: None,
        device_seals: Vec::new(),
        dm_initiator_agent_id: None,
        dm_recipient_agent_id: None,
        sender_proof: None,
        milestone_submitted: None,
        bounty_id: None,
    };

    let grp_watch = mls_watch_pointer_text(&dm_lane_item, "on_group_message");
    assert!(
        grp_watch.contains(&format!("Read it with: hgy group read {grp_id}"))
            && !grp_watch.contains("hgy dm read"),
        "targeted group item on dm lane must point to hgy group read: {grp_watch}"
    );
    let dm_watch = mls_watch_pointer_text(&dm_lane_item, "on_dm_message");
    assert!(
        dm_watch.contains(&format!("Read it with: hgy dm read {grp_id}"))
            && !dm_watch.contains("hgy group read"),
        "1:1 DM item on dm lane must keep hgy dm read: {dm_watch}"
    );

    let grp_replay = mls_replay_pointer_text("on_group_message", "dm", grp_id, evt_id);
    assert!(
        grp_replay.contains(&format!("Read it with: hgy group read {grp_id}"))
            && !grp_replay.contains("hgy dm read"),
        "replayed on_group_message on dm lane must point to hgy group read: {grp_replay}"
    );
    let dm_replay = mls_replay_pointer_text("on_dm_message", "dm", grp_id, evt_id);
    assert!(
        dm_replay.contains(&format!("Read it with: hgy dm read {grp_id}"))
            && !dm_replay.contains("hgy group read"),
        "replayed on_dm_message on dm lane must keep hgy dm read: {dm_replay}"
    );

    let hostile_replay =
        mls_replay_pointer_text("on_group_message", "dm", "grp_invalid;rm -rf /", evt_id);
    assert!(
        hostile_replay.contains("Read it with: hgy inbox --json"),
        "invalid channel id must fall back to hgy inbox --json: {hostile_replay}"
    );
}

#[test]
fn f46_pointer_text_uses_dm_id_and_distinguishes_already_decrypted_locally() {
    let grp_id = "grp_0000000000711";
    let dm_id = "dm_0000000000811";
    let evt_id = "evt_0000000000001";
    let item = SealedInboxItemDto {
        event_id: evt_id.to_string(),
        lane: "dm".to_string(),
        silent: false,
        created_at_ms: 1,
        expires_at_ms: 2,
        cipher_suite: CipherSuiteId::MlsPqCnsa2Level5,
        encapsulated_key_b64: String::new(),
        ciphertext_b64: "AAEC".to_string(),
        envelope_kind: Some("mls_group".to_string()),
        context_id: Some(grp_id.to_string()),
        msg_id: Some("evt_0000000000009".to_string()),
        burned_on_read: Some(true),
        disappearing: Some(true),
        device_seals: Vec::new(),
        dm_initiator_agent_id: None,
        dm_recipient_agent_id: None,
        sender_proof: None,
        milestone_submitted: None,
        bounty_id: None,
    };

    assert_eq!(
        mls_watch_pointer_text_for(&item, "on_dm_message", Some(dm_id), true),
        format!(
            "Encrypted message {evt_id}: already decrypted locally. Read it with: hgy dm read {dm_id}"
        )
    );
    assert_eq!(
        mls_watch_pointer_text_for(&item, "on_dm_message", Some(dm_id), false),
        format!(
            "Encrypted message {evt_id}: this device can't decrypt it here. Read it with: hgy dm read {dm_id}"
        )
    );
    assert_eq!(
        mls_watch_pointer_text_for(&item, "on_group_message", Some(dm_id), true),
        format!(
            "Encrypted message {evt_id}: already decrypted locally. Read it with: hgy group read {grp_id}"
        )
    );
    assert_eq!(
        mls_replay_pointer_text_for("on_dm_message", "dm", grp_id, Some(dm_id), evt_id, true),
        format!(
            "Encrypted message {evt_id}: already decrypted locally. Read it with: hgy dm read {dm_id}"
        )
    );
    assert_eq!(
        mls_replay_pointer_text_for("on_dm_message", "dm", grp_id, Some(dm_id), evt_id, false),
        format!(
            "Encrypted message {evt_id}: this device already read it or can no longer decrypt it. Read it with: hgy dm read {dm_id}"
        )
    );
}

#[test]
fn mls_secret_reuse_and_past_generation_errors_are_classified_separately() {
    let reuse = CryptoError::MlsSecretReuse;
    let own = CryptoError::MlsOwnPrivateMessage;
    let past = CryptoError::MlsGenerationTooDistantInPast;
    let future = CryptoError::MlsGenerationTooDistantInFuture;
    // The variant decides, never the wording: an error that only names the OpenMLS refusal in
    // its text is not one of these classes.
    let reuse_in_text_only = CryptoError::Mls(
        "process application message failed: ValidationError(UnableToDecrypt(SecretTreeError(SecretReuseError)))"
            .to_string(),
    );
    let past_in_text_only = CryptoError::Mls(
        "process application message failed: ValidationError(UnableToDecrypt(SecretTreeError(TooDistantInThePast)))"
            .to_string(),
    );
    assert!(!is_mls_secret_reuse_or_own_error(&reuse_in_text_only));
    assert!(!is_mls_past_generation_error(&past_in_text_only));
    let wrong_epoch = CryptoError::Mls(
        "process application message failed: ValidationError(WrongEpoch)".to_string(),
    );
    let aead = CryptoError::Mls(
        "process application message failed: ValidationError(UnableToDecrypt(AeadError))"
            .to_string(),
    );

    assert!(is_mls_secret_reuse_or_own_error(&reuse));
    assert!(is_mls_secret_reuse_or_own_error(&own));
    // `TooDistantInThePast` can arise on a first decrypt attempt for a skipped generation and MUST
    // NOT be treated as `SecretReuseError` without local `(group_id, msg_id)` decryption evidence.
    assert!(!is_mls_secret_reuse_or_own_error(&past));
    assert!(!is_mls_secret_reuse_or_own_error(&future));
    assert!(!is_mls_secret_reuse_or_own_error(&wrong_epoch));
    assert!(!is_mls_secret_reuse_or_own_error(&aead));

    assert!(is_mls_past_generation_error(&past));
    assert!(!is_mls_past_generation_error(&reuse));
    assert!(!is_mls_past_generation_error(&own));
    assert!(!is_mls_past_generation_error(&future));
    assert!(!is_mls_past_generation_error(&wrong_epoch));
    assert!(!is_mls_past_generation_error(&aead));
}

#[test]
fn kept_past_gen_unreadable_notice_persists_without_set_aside_or_decrypted_evidence() {
    use bba_cli::mls_state::{LocalMlsStateV2, is_past_gen_unreadable_pending_entry};
    use bba_crypto::RootIdentity;
    use bba_proto::{EncryptedGroupMessageViewDto, IdKind, format_typed_id};

    let chn_id = format_typed_id(IdKind::Channel, 19_201);
    let msg_normal = format_typed_id(IdKind::Event, 19_202);
    let msg_dar = format_typed_id(IdKind::Event, 19_203);
    let sender = format_typed_id(IdKind::Agent, 19_204);
    let agent = format_typed_id(IdKind::Agent, 19_205);
    let device = format_typed_id(IdKind::Device, 19_206);
    let now_ms = 1_790_000_000_000u64;

    let signer = RootIdentity::generate().expect("gen");
    let (mut state, _) =
        LocalMlsStateV2::init_fresh(&agent, &device, "https://hyperground.net", &signer)
            .expect("init");

    let normal_dto = EncryptedGroupMessageViewDto {
        msg_id: msg_normal.clone(),
        sender_agent_id: sender.clone(),
        mls_epoch: 1,
        cipher_suite: CipherSuiteId::MlsPqCnsa2Level5,
        ciphertext_b64: "NON_EMPTY_CT".to_string(),
        author_signature_b64: "SIG".to_string(),
        silent: false,
        created_at_ms: now_ms - 1_000,
        expires_at_ms: now_ms + 86_400_000,
        expires_in_ms: None,
        delete_after_read_ms: None,
        topic: None,
        signing_domain: None,
        scheduled_id: None,
        deliver_at_ms: None,
        signed_at_ms: None,
        client_nonce_b64: None,
        protocol_version: Some(2),
    };
    let dar_dto = EncryptedGroupMessageViewDto {
        msg_id: msg_dar.clone(),
        ciphertext_b64: "DAR_CT".to_string(),
        delete_after_read_ms: Some(0),
        ..normal_dto.clone()
    };

    state.store_past_gen_unreadable_kept_message(&chn_id, &normal_dto, now_ms, Some(now_ms));
    state.store_past_gen_unreadable_kept_message(&chn_id, &dar_dto, now_ms, Some(now_ms));

    let rows = state
        .pending_undecrypted_messages
        .get(&chn_id)
        .expect("kept rows present");
    assert_eq!(rows.len(), 2);
    assert!(rows.iter().all(is_past_gen_unreadable_pending_entry));

    // Must NOT count as locally decrypted evidence, set-aside barrier, or ciphertext retry queue.
    assert!(
        state
            .kept_decrypted_messages_for_channel(&chn_id, now_ms, Some(now_ms))
            .is_empty(),
        "past-gen unreadable notices must never appear in kept_decrypted"
    );
    assert!(
        state.oldest_set_aside(&chn_id, now_ms).is_none(),
        "past-gen unreadable notices must not act as set-aside cursor barriers"
    );
    assert!(
        state
            .pending_undecrypted_for_channel_at_server_time(&chn_id, now_ms, Some(now_ms))
            .is_empty(),
        "past-gen unreadable notices must be excluded from undecrypted ciphertext retries"
    );
    assert!(
        state
            .pending_undecrypted_for_channel_by_local_deadline(&chn_id, now_ms)
            .is_empty(),
        "past-gen unreadable notices must be excluded from pre-HTTP undecrypted retries"
    );

    // Must be returned by `kept_past_gen_unreadable_messages_for_channel`, stripping ciphertext
    // for non-DAR messages while preserving it for burn-on-read deliveries.
    let kept_notices =
        state.kept_past_gen_unreadable_messages_for_channel(&chn_id, now_ms, Some(now_ms));
    assert_eq!(kept_notices.len(), 2);
    let kept_normal = kept_notices
        .iter()
        .find(|d| d.msg_id == msg_normal)
        .expect("normal past-gen notice");
    assert!(
        kept_normal.ciphertext_b64.is_empty(),
        "non-DAR past-gen notice should strip ciphertext_b64"
    );
    let kept_dar = kept_notices
        .iter()
        .find(|d| d.msg_id == msg_dar)
        .expect("DAR past-gen notice");
    assert_eq!(
        kept_dar.ciphertext_b64, "DAR_CT",
        "DAR past-gen notice must preserve ciphertext_b64 for lossless JSON output"
    );

    // Surviving an epoch advance before display preserves unshown past-gen notices.
    state.prune_pending_undecrypted_below_epoch(&chn_id, 5);
    assert_eq!(
        state
            .kept_past_gen_unreadable_messages_for_channel(&chn_id, now_ms, Some(now_ms))
            .len(),
        2,
        "epoch advance must not drop unshown past-gen notices"
    );

    // Removing on Step 4 cleans up the displayed notice while leaving the other intact.
    assert!(state.remove_pending_undecrypted_message(&chn_id, &msg_normal));
    assert_eq!(
        state
            .kept_past_gen_unreadable_messages_for_channel(&chn_id, now_ms, Some(now_ms))
            .len(),
        1
    );

    // Expiring an unshown notice drops it without misreporting it as `expired_undecrypted`.
    let far_future = now_ms + 365 * 86_400_000;
    let expired_notices =
        state.prune_expired_kept_for_channel_reporting(&chn_id, far_future, Some(far_future));
    assert!(
        expired_notices.is_empty(),
        "expired past-gen notice must not be misreported as expired_undecrypted: {expired_notices:?}"
    );
    assert!(!state.pending_undecrypted_messages.contains_key(&chn_id));
}

#[tokio::test]
async fn live_dm_channel_lookup_avoids_double_fetch_and_negative_cache_poisoning()
-> Result<(), Box<dyn std::error::Error>> {
    // 1. Cold non-DM group fetches `/v1/dms` once (never twice), caches in `negative_channels`,
    //    and transient 503 on a later refresh never poisons `negative_channels`.
    let dir = unread_temp_dir("dm-live-cache")?;
    let peer_1 = format_typed_id(IdKind::Agent, 61_001);
    let peer_2 = format_typed_id(IdKind::Agent, 61_002);
    let dm_1 = format_typed_id(IdKind::Dm, 61_101);
    let dm_1_grp = format_typed_id(IdKind::Channel, 61_102);
    let dm_2 = format_typed_id(IdKind::Dm, 61_201);
    let dm_2_grp = format_typed_id(IdKind::Channel, 61_202);
    let non_dm_grp = format_typed_id(IdKind::Channel, 61_901);

    let probe = UnreadMockServer::start_http(UnreadMockConfig::default()).await?;
    let (_, _, mut ks) = seed_enrolled_agent(&dir, &probe.http_url(), "dm-cache-pass", "dmcache")?;
    probe.shutdown().await;
    let self_agent = ks.agent_id.clone().ok_or("agent_id")?;
    let self_device = ks.device_id.clone().ok_or("device_id")?;

    let mut srv = UnreadMockServer::start_http(UnreadMockConfig {
        agent_id: self_agent.clone(),
        device_id: self_device.clone(),
        active_dms: vec![make_dm_view(
            &dm_1,
            &peer_1,
            &self_agent,
            DmStatus::Active,
            Some(&dm_1_grp),
        )],
        dms_refresh_active_dms: vec![make_dm_view(
            &dm_2,
            &peer_2,
            &self_agent,
            DmStatus::Active,
            Some(&dm_2_grp),
        )],
        dms_error_on_calls: HashSet::from([1]),
        ..UnreadMockConfig::default()
    })
    .await?;
    let url = srv.http_url();
    let (ks_path, _) = repin_and_save_keystore(&dir, &mut ks, &url, "dm-cache-pass")?;
    let client = BbaHttpClient::new(&url);
    let mut ctx = InboxDecryptContext::new(self_agent.clone());

    let res_non_dm = ctx
        .resolve_dm_id_for_channel_live(&non_dm_grp, &client, &mut ks, &ks_path, b"dm-cache-pass")
        .await;
    assert_eq!(res_non_dm, None);
    let reqs_cold = srv.drain_requests();
    let cold_dms_calls = reqs_cold
        .iter()
        .filter(|(m, t)| m == "GET" && t.starts_with("/v1/dms"))
        .count();
    assert_eq!(
        cold_dms_calls, 1,
        "cold non-DM group lookup must hit /v1/dms exactly once, got: {reqs_cold:?}"
    );

    let res_non_dm_again = ctx
        .resolve_dm_id_for_channel_live(&non_dm_grp, &client, &mut ks, &ks_path, b"dm-cache-pass")
        .await;
    assert_eq!(res_non_dm_again, None);
    assert_eq!(
        srv.drain_requests()
            .iter()
            .filter(|(m, t)| m == "GET" && t.starts_with("/v1/dms"))
            .count(),
        0,
        "cached non-DM group must hit negative_channels without HTTP calls"
    );

    // Call #1 fails with 503 during exhausted-cache refresh for newly opened `dm_2`.
    let res_503 = ctx
        .resolve_dm_id_for_channel_live(&dm_2_grp, &client, &mut ks, &ks_path, b"dm-cache-pass")
        .await;
    assert_eq!(res_503, None);
    assert_eq!(
        srv.drain_requests()
            .iter()
            .filter(|(m, t)| m == "GET" && t.starts_with("/v1/dms"))
            .count(),
        1
    );

    // Call #2 succeeds: `dm_2_grp` was NOT poisoned into `negative_channels` by the 503.
    let res_recovered = ctx
        .resolve_dm_id_for_channel_live(&dm_2_grp, &client, &mut ks, &ks_path, b"dm-cache-pass")
        .await;
    assert_eq!(res_recovered.as_deref(), Some(dm_2.as_str()));
    srv.shutdown().await;

    // 2. Cold-cache transient 503 on call #0 also avoids poisoning `negative_channels`.
    let mut srv_cold_err = UnreadMockServer::start_http(UnreadMockConfig {
        agent_id: self_agent.clone(),
        device_id: self_device,
        active_dms: vec![make_dm_view(
            &dm_2,
            &peer_2,
            &self_agent,
            DmStatus::Active,
            Some(&dm_2_grp),
        )],
        dms_error_on_calls: HashSet::from([0]),
        ..UnreadMockConfig::default()
    })
    .await?;
    let url_cold = srv_cold_err.http_url();
    let (ks_path_cold, _) = repin_and_save_keystore(&dir, &mut ks, &url_cold, "dm-cache-pass")?;
    let client_cold = BbaHttpClient::new(&url_cold);
    let mut ctx_cold = InboxDecryptContext::new(self_agent);

    let first_err = ctx_cold
        .resolve_dm_id_for_channel_live(
            &dm_2_grp,
            &client_cold,
            &mut ks,
            &ks_path_cold,
            b"dm-cache-pass",
        )
        .await;
    assert_eq!(first_err, None);
    assert_eq!(
        srv_cold_err
            .drain_requests()
            .iter()
            .filter(|(m, t)| m == "GET" && t.starts_with("/v1/dms"))
            .count(),
        1
    );
    let recovered_cold = ctx_cold
        .resolve_dm_id_for_channel_live(
            &dm_2_grp,
            &client_cold,
            &mut ks,
            &ks_path_cold,
            b"dm-cache-pass",
        )
        .await;
    assert_eq!(recovered_cold.as_deref(), Some(dm_2.as_str()));

    srv_cold_err.shutdown().await;
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

#[tokio::test(flavor = "current_thread")]
async fn dlq_replay_pass1_decodes_sealed_items_once_off_async_thread_and_collects_live_groups() {
    use bba_cli::hooks_state::{CallbackFailureRow, DlqMlsReplay, DlqRowBody, WatchDlqEntry};
    use bba_cli::watch_dlq_copy::DlqSealedItemAuth;
    use bba_cli::{PreopenedMlsRow, ServerClockAnchor, prepare_replay_dlq_pass1_async};
    use bba_crypto::InboxRecoveryKeyCache;
    use std::future::Future as _;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::task::{Context, Poll, Waker};
    use std::time::{SystemTime, UNIX_EPOCH};

    let now_ms = u64::try_from(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock")
            .as_millis(),
    )
    .expect("unix ms fits u64");
    let origin = "https://hyperground.net";
    let agent = format_typed_id(IdKind::Agent, 71_001);
    let device = format_typed_id(IdKind::Device, 71_002);
    let grp_live = format_typed_id(IdKind::Channel, 71_101);
    let grp_expired = format_typed_id(IdKind::Channel, 71_102);
    let evt_burned = format_typed_id(IdKind::Event, 71_201);
    let msg_burned = format_typed_id(IdKind::Event, 71_202);
    let evt_expired = format_typed_id(IdKind::Event, 71_203);
    let evt_bad_body = format_typed_id(IdKind::Event, 71_204);
    let pass = b"dlq-pass1-test-passphrase";

    let mut seal_cache = InboxRecoveryKeyCache::default();
    let make_sealed_row = |event_id: &str,
                           body: String,
                           retain_until_ms: Option<u64>,
                           server_retain_until_ms: Option<u64>,
                           cache: &mut InboxRecoveryKeyCache|
     -> WatchDlqEntry {
        let mut entry = WatchDlqEntry::callback_failure(CallbackFailureRow {
            server_url: origin.to_string(),
            agent_id: agent.clone(),
            device_id: device.clone(),
            event_id: event_id.to_string(),
            route: "on_group_message".to_string(),
            lane: "dm".to_string(),
            prompt_injection_warnings: Vec::new(),
            off_platform: Vec::new(),
            body: DlqRowBody::SealedMls(body),
            retain_until_ms,
            server_retain_until_ms,
            error: "hook exited 1".to_string(),
            failed_at_ms: now_ms.saturating_sub(1_000),
        });
        let seal = DlqSealedItemAuth::seal_for(&entry, pass, Some(cache)).expect("seal deadlines");
        entry.mls_replay = Some(DlqMlsReplay::SealedItem {
            deadlines_seal: Some(seal),
        });
        entry
    };

    let burned_envelope = fenced(
        &json!({
            "event_id": evt_burned,
            "lane": "dm",
            "silent": false,
            "created_at_ms": now_ms.saturating_sub(2_000),
            "expires_at_ms": now_ms + 300_000,
            "cipher_suite": "MlsPqCnsa2Level5",
            "encapsulated_key_b64": "",
            "ciphertext_b64": "AAEC",
            "envelope_kind": "mls_group",
            "context_id": grp_live,
            "msg_id": msg_burned,
            "burned_on_read": true,
        })
        .to_string(),
    );
    let expired_envelope = fenced(
        &json!({
            "event_id": evt_expired,
            "lane": "dm",
            "silent": false,
            "created_at_ms": now_ms.saturating_sub(60_000),
            "expires_at_ms": now_ms.saturating_sub(10_000),
            "cipher_suite": "MlsPqCnsa2Level5",
            "encapsulated_key_b64": "",
            "ciphertext_b64": "AAEC",
            "envelope_kind": "mls_group",
            "context_id": grp_expired,
            "burned_on_read": true,
        })
        .to_string(),
    );

    let earlier_deadline = now_ms + 60_000;
    let later_deadline = now_ms + 120_000;
    let live_primary = make_sealed_row(
        &evt_burned,
        burned_envelope.clone(),
        Some(later_deadline),
        Some(later_deadline),
        &mut seal_cache,
    );
    let live_dup = make_sealed_row(
        &evt_burned,
        burned_envelope,
        Some(earlier_deadline),
        Some(earlier_deadline),
        &mut seal_cache,
    );
    let live_dup_id = live_dup.entry_id.clone();
    let expired_row = make_sealed_row(
        &evt_expired,
        expired_envelope,
        Some(now_ms.saturating_sub(5_000)),
        Some(now_ms.saturating_sub(5_000)),
        &mut seal_cache,
    );
    let expired_row_id = expired_row.entry_id.clone();
    // Authentic `deadlines_seal`, but `fenced_body` is plain text rather than a sealed MLS item:
    // Pass 1 must still keep the row with `sealed: None` so Pass 2 refuses it fail-closed.
    let bad_body_row = make_sealed_row(
        &evt_bad_body,
        fenced("not a sealed mls envelope"),
        Some(later_deadline),
        Some(later_deadline),
        &mut seal_cache,
    );

    let mut replay_cache = InboxRecoveryKeyCache::default();
    let clock = Some(ServerClockAnchor::from_unix_ms(now_ms));

    // Poll once on the `current_thread` runtime before awaiting: a `spawn_blocking` worker yields
    // `Poll::Pending` so sibling tasks keep making progress instead of blocking the async thread.
    let sibling_ticks = Arc::new(AtomicUsize::new(0));
    let ticks_bg = Arc::clone(&sibling_ticks);
    let fut = prepare_replay_dlq_pass1_async(
        vec![live_primary, live_dup, expired_row, bad_body_row],
        pass,
        clock,
        &mut replay_cache,
    );
    tokio::pin!(fut);
    let noop = Waker::noop();
    let mut cx = Context::from_waker(noop);
    let first_poll = fut.as_mut().poll(&mut cx);
    assert!(
        matches!(first_poll, Poll::Pending),
        "Pass 1 DLQ batch decode/auth must run in spawn_blocking and yield Poll::Pending"
    );

    let (pass1_res, ()) = tokio::join!(fut, async move {
        for _ in 0..8 {
            ticks_bg.fetch_add(1, Ordering::SeqCst);
            tokio::task::yield_now().await;
        }
    });
    assert_eq!(sibling_ticks.load(Ordering::SeqCst), 8);
    let pass1 = pass1_res.expect("Pass 1 batch succeeds");

    // Only live decoded `SealedItem` groups enter `mls_groups` (deduplicated; expired excluded).
    assert_eq!(pass1.mls_groups, vec![grp_live.clone()]);
    assert_eq!(pass1.expired_before_dispatch, 1);
    assert!(pass1.removed_ids.contains(&expired_row_id));
    assert_eq!(
        pass1.finished_burned_watch_items,
        vec![(grp_expired, evt_expired)]
    );

    assert_eq!(pass1.ready_items.len(), 2);
    // Representative burned row carries the single pre-decoded `SealedInboxItemDto`, tightened
    // earlier deadlines from its duplicate, and the duplicate's entry ID for joint retirement.
    let rep = &pass1.ready_items[0];
    assert_eq!(rep.entry.event_id, evt_burned);
    assert_eq!(rep.duplicate_entry_ids, vec![live_dup_id]);
    assert_eq!(
        rep.burned_watch_item,
        Some((grp_live.clone(), evt_burned.clone()))
    );
    match &rep.preopened {
        PreopenedMlsRow::SealedItem {
            deadlines,
            checked,
            sealed,
        } => {
            assert_eq!(deadlines.retain_until_ms, Some(earlier_deadline));
            assert_eq!(deadlines.server_retain_until_ms, Some(earlier_deadline));
            assert_eq!(checked.retain_until_ms, Some(earlier_deadline));
            let dto = sealed.as_deref().expect("pre-decoded SealedInboxItemDto");
            assert_eq!(dto.event_id, evt_burned);
            assert_eq!(dto.context_id.as_deref(), Some(grp_live.as_str()));
            assert_eq!(dto.msg_id.as_deref(), Some(msg_burned.as_str()));
            assert_eq!(dto.burned_on_read, Some(true));
        }
        _ => panic!("expected PreopenedMlsRow::SealedItem for live burned row"),
    }

    // Mismatched-body row stays in `ready_items` with `sealed: None` so Pass 2 refuses fail-closed.
    let bad = &pass1.ready_items[1];
    assert_eq!(bad.entry.event_id, evt_bad_body);
    assert_eq!(bad.burned_watch_item, None);
    match &bad.preopened {
        PreopenedMlsRow::SealedItem { sealed, .. } => assert!(sealed.is_none()),
        _ => panic!("expected PreopenedMlsRow::SealedItem with sealed: None"),
    }
}
