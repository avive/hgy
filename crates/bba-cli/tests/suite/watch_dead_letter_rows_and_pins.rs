//! `hgy watch` dead-letter rows for MLS messages, and what this device keeps for them:
//! - every writer builds its row with `WatchDlqEntry::callback_failure`: an MLS item keeps its
//!   sealed envelope or this device's sealed copy, so a message's text never reaches the file in
//!   the clear; rows written before the change, and a development build's group-cache rows, read
//!   in place;
//! - a sealed copy opens only with this keystore and only for the row it names (origin, agent,
//!   device, event, route, lane);
//! - a sealed copy's own deadlines bound its row: a plain deadline removed or moved later is
//!   refused, a tightened one is honored, and past the sealed deadline the row is dropped;
//! - a row's deadlines start at its message's own clock (a burned message's receipt, a local
//!   delete-after-read deadline), not when the callback failed;
//! - Stage-2 trimming spares a message a feed pinned;
//! - a Unix-socket callback's failure keeps only the status, never the reply's own text.

#![allow(clippy::expect_used, clippy::panic, reason = "test assertions")]

use bba_cli::compute_group_callback_dlq_retention;
use bba_cli::hooks_state::{
    CallbackFailureRow, DlqMlsReplay, DlqRowBody, QuarantinedDlqTarget, WatchDlqEntry,
    WatchDlqEntryKind, append_watch_dlq_entry,
    callback_failure_retain_deadlines_for_item_at_server_time,
    claim_watch_dlq_batch_at_server_time, clamp_dlq_deadlines_to_message,
    is_group_message_disappearing, normalize_origin_key, replace_watch_dlq_row_body,
    retire_dlq_sealed_item_rows_for_delivery, retire_replayable_dlq_rows_for_quarantine,
    upgrade_legacy_v019_sealed_item_rows_if_needed, watch_dlq_has_server_expiring_entries,
    watch_dlq_needs_legacy_sealed_item_upgrade, watch_dlq_seal_state_path,
    wipe_watch_dlq_for_account,
};
use bba_cli::inbox_recovery::INBOX_RECOVERY_TTL_MS;
use bba_cli::mls_state::{CachedMlsMessage, LocalMlsStateV2, PENDING_UNDECRYPTED_RETRY_TTL_MS};
use bba_cli::watch_dlq_copy::{
    DlqCopyDeadlineVerdict, DlqCopyDeadlines, DlqMlsCopy, DlqSealedItemAuth,
};
use bba_crypto::{InboxRecoveryKeyCache, RootIdentity};
use bba_proto::{
    CipherSuiteId, DEFAULT_RELAY_RETENTION_MS, EncryptedGroupMessageViewDto, IdKind,
    format_typed_id,
};

fn row(body: DlqRowBody) -> WatchDlqEntry {
    WatchDlqEntry::callback_failure(CallbackFailureRow {
        server_url: "https://bbs.example".to_string(),
        agent_id: format_typed_id(IdKind::Agent, 7301),
        device_id: format_typed_id(IdKind::Device, 8301),
        event_id: format_typed_id(IdKind::Event, 9301),
        route: "on_group_message".to_string(),
        lane: "group".to_string(),
        prompt_injection_warnings: vec!["instruction_override".to_string()],
        off_platform: vec!["messaging_app".to_string()],
        body,
        retain_until_ms: None,
        server_retain_until_ms: None,
        error: "callback command exited with Some(1)".to_string(),
        failed_at_ms: 1_000,
    })
}

#[test]
fn callback_failure_rows_keep_no_mls_text_and_old_rows_read_in_place() {
    // An HPKE item, a following post or an alert keeps its fenced text and warnings.
    let text = row(DlqRowBody::Text("<fenced>hello</fenced>".to_string()));
    assert_eq!(text.entry_kind, WatchDlqEntryKind::CallbackFailure);
    assert_eq!(text.fenced_body, "<fenced>hello</fenced>");
    assert_eq!(text.mls_replay, None);
    assert_eq!(text.prompt_injection_warnings, ["instruction_override"]);
    assert_eq!(text.off_platform, ["messaging_app"]);
    assert!(!text.entry_id.is_empty());

    // An MLS item keeps its sealed envelope and no warnings: replay screens the text again.
    let sealed = row(DlqRowBody::SealedMls(
        "<fenced>{sealed}</fenced>".to_string(),
    ));
    assert_eq!(sealed.fenced_body, "<fenced>{sealed}</fenced>");
    assert_eq!(
        sealed.mls_replay,
        Some(DlqMlsReplay::SealedItem {
            deadlines_seal: None
        })
    );
    assert!(sealed.prompt_injection_warnings.is_empty());

    // A decrypted MLS message keeps this device's sealed copy, and no warnings.
    let local = row(DlqRowBody::LocalSealed("c2VhbGVk".to_string()));
    assert_eq!(local.fenced_body, "c2VhbGVk");
    assert_eq!(local.mls_replay, Some(DlqMlsReplay::LocalSealed));
    assert!(local.prompt_injection_warnings.is_empty());
    let line = serde_json::to_string(&local).expect("serialize");
    assert!(
        line.contains(r#""mls_replay":{"kind":"local_sealed"}"#),
        "{line}"
    );
    let back: WatchDlqEntry = serde_json::from_str(&line).expect("round trip");
    assert_eq!(back.mls_replay, local.mls_replay);

    // A development build's group-cache row still reads (it is kept and never dispatched).
    let mut dev_row = serde_json::to_value(&local).expect("value");
    dev_row["mls_replay"] = serde_json::json!({"kind": "group_cache", "group_id": format_typed_id(IdKind::Channel, 9401)});
    let dev: WatchDlqEntry = serde_json::from_value(dev_row).expect("a dev row reads");
    assert!(matches!(
        dev.mls_replay,
        Some(DlqMlsReplay::GroupCache { .. })
    ));

    // A row written before these fields reads in place: no marker, so it is replayed as
    // written, and nothing new is written for it.
    let legacy = serde_json::json!({
        "entry_id": "dlq_legacy",
        "server_url": "https://bbs.example",
        "agent_id": format_typed_id(IdKind::Agent, 7301),
        "device_id": format_typed_id(IdKind::Device, 8301),
        "event_id": format_typed_id(IdKind::Event, 9302),
        "route": "on_dm_message",
        "lane": "dm",
        "prompt_injection_warnings": [],
        "fenced_body": "<fenced>{\"envelope_kind\":\"mls_group\"}</fenced>",
        "error": "HTTP 500",
        "failed_at_ms": 1_000_u64,
    });
    let old: WatchDlqEntry = serde_json::from_value(legacy).expect("an old row reads in place");
    assert_eq!(old.mls_replay, None);
    assert!(old.off_platform.is_empty());
    let rewritten = serde_json::to_string(&old).expect("serialize");
    assert!(
        !rewritten.contains("mls_replay") && !rewritten.contains("off_platform"),
        "{rewritten}"
    );
}

fn cached_message(channel_id: &str, event_id: &str, created_at_ms: u64) -> CachedMlsMessage {
    CachedMlsMessage {
        channel_id: channel_id.to_string(),
        event_id: event_id.to_string(),
        sender_agent_id: format_typed_id(IdKind::Agent, 7302),
        sender_device_id: None,
        mls_epoch: 1,
        created_at_ms,
        expires_at_ms: None,
        raw_payload_bytes: vec![7; 64],
        is_scheduled_placeholder: false,
    }
}

#[test]
fn stage_two_trimming_spares_pinned_messages() {
    let signer = RootIdentity::generate().expect("gen");
    let agent = format_typed_id(IdKind::Agent, 7303);
    let dev = format_typed_id(IdKind::Device, 8303);
    let group = format_typed_id(IdKind::Channel, 9501);
    let (mut state, _) =
        LocalMlsStateV2::init_fresh(&agent, &dev, "https://bbs.example", &signer).expect("init");
    let feed_held = format_typed_id(IdKind::Event, 9602);
    let loose = format_typed_id(IdKind::Event, 9603);
    for (i, id) in [&feed_held, &loose].into_iter().enumerate() {
        state.record_cached_message(cached_message(&group, id, 1_000 + i as u64), 2_000);
    }
    let feed_key = format!("{group}|fed_1|src_1");
    let (pinned, refused) = state.pin_cached_for_feed(&feed_key, std::slice::from_ref(&feed_held));
    assert!(pinned.contains(&feed_held) && refused.is_none());

    // Stage 2 trims every unpinned cached message, never a pinned one.
    let _ = state.evict_disposables_for_state_budget(usize::MAX);
    assert!(state.cached_messages.contains_key(&feed_held), "feed pin");
    assert!(!state.cached_messages.contains_key(&loose), "unpinned");
}

fn copy_for(row: &WatchDlqEntry) -> DlqMlsCopy {
    DlqMlsCopy {
        origin: normalize_origin_key(&row.server_url),
        agent_id: row.agent_id.clone(),
        device_id: row.device_id.clone(),
        event_id: row.event_id.clone(),
        route: row.route.clone(),
        lane: row.lane.clone(),
        group_id: Some(format_typed_id(IdKind::Channel, 9701)),
        msg_id: Some(row.event_id.clone()),
        sender_agent_id: Some(format_typed_id(IdKind::Agent, 7302)),
        text_parts: vec!["the vault code is 4711".to_string()],
        payload: serde_json::json!({"fenced_body": "the vault code is 4711"}),
        deadlines: DlqCopyDeadlines::of(row),
        screening_pending: false,
    }
}

#[test]
fn a_sealed_copys_deadlines_bound_its_row() {
    let mut timed = row(DlqRowBody::LocalSealed(String::new()));
    timed.retain_until_ms = Some(10_000);
    timed.server_retain_until_ms = Some(20_000);
    let sealed = DlqCopyDeadlines::of(&timed);
    let judge = |entry: &WatchDlqEntry, now: u64, srv: Option<u64>| sealed.judge(entry, now, srv);

    // As written: live, with the same deadlines.
    match judge(&timed, 5_000, Some(15_000)) {
        DlqCopyDeadlineVerdict::Live(checked) => assert_eq!(checked.retain_until_ms, Some(10_000)),
        other => panic!("live: {other:?}"),
    }
    // A plain deadline removed or moved later is refused while the sealed one is ahead.
    for edit in [
        "remove local",
        "extend local",
        "remove server",
        "extend server",
    ] {
        let mut edited = timed.clone();
        match edit {
            "remove local" => edited.retain_until_ms = None,
            "extend local" => edited.retain_until_ms = Some(99_999),
            "remove server" => edited.server_retain_until_ms = None,
            _ => edited.server_retain_until_ms = Some(99_999),
        }
        assert!(
            matches!(
                judge(&edited, 5_000, Some(15_000)),
                DlqCopyDeadlineVerdict::Refused
            ),
            "{edit}"
        );
    }
    // Past the sealed deadline, an edited row is dropped, not kept forever.
    let mut removed = timed.clone();
    removed.retain_until_ms = None;
    removed.server_retain_until_ms = None;
    assert!(matches!(
        judge(&removed, 11_000, Some(21_000)),
        DlqCopyDeadlineVerdict::Expired
    ));
    // A tightened plain deadline is honored, and ends the row at its own time.
    let mut tightened = timed.clone();
    tightened.retain_until_ms = Some(8_000);
    match judge(&tightened, 5_000, Some(15_000)) {
        DlqCopyDeadlineVerdict::Live(checked) => assert_eq!(checked.retain_until_ms, Some(8_000)),
        other => panic!("tightened: {other:?}"),
    }
    assert!(matches!(
        judge(&tightened, 9_000, Some(19_000)),
        DlqCopyDeadlineVerdict::Expired
    ));
    // No fresh server clock: a timed row waits.
    assert!(matches!(
        judge(&timed, 5_000, None),
        DlqCopyDeadlineVerdict::Withheld
    ));
    // A copy without deadlines doesn't open: its row is kept and never sent.
    let pass = b"dlq-copy-pass-123";
    let mut no_deadlines = serde_json::to_value(copy_for(&timed)).expect("copy JSON");
    no_deadlines
        .as_object_mut()
        .expect("object")
        .remove("deadlines");
    let blob = bba_crypto::seal_watch_dlq_copy_cached(
        pass,
        &serde_json::to_vec(&no_deadlines).expect("encode"),
        None,
    )
    .expect("seal");
    let mut legacy = timed.clone();
    legacy.fenced_body = bba_proto::b64_encode(&serde_json::to_vec(&blob).expect("blob"));
    legacy.mls_replay = Some(DlqMlsReplay::LocalSealed);
    let err = DlqMlsCopy::open_for(&legacy, pass, None).expect_err("no deadlines");
    assert!(err.contains("malformed"), "{err}");
}

#[test]
fn a_rows_deadlines_start_at_its_messages_clock() {
    let receipt = 100_000_000u64;
    let fail_now = receipt + 30_000;
    let srv_receipt = 500_000_000u64;
    let srv_fail = srv_receipt + 30_000;
    let slack = 999u64;
    // A burned message whose callback failed 30 s after receipt ends 15 minutes after receipt.
    let at_failure = callback_failure_retain_deadlines_for_item_at_server_time(
        receipt - 1_000,
        srv_receipt - 1_000,
        Some(true),
        None,
        fail_now,
        Some(srv_fail),
    );
    assert_eq!(at_failure.0, Some(fail_now + INBOX_RECOVERY_TTL_MS));
    let clamped = clamp_dlq_deadlines_to_message(
        at_failure,
        Some(receipt + INBOX_RECOVERY_TTL_MS),
        Some(srv_receipt + slack + INBOX_RECOVERY_TTL_MS),
    );
    assert_eq!(clamped.0, Some(receipt + INBOX_RECOVERY_TTL_MS));
    assert_eq!(
        at_failure.1.expect("server") - clamped.1.expect("server"),
        30_000,
        "the server deadline moves back to receipt too"
    );

    // Backward local clock correction between receipt and callback failure: local clock was 1 min
    // fast at receipt (`T + 60s`), then corrects to `T + 30s` when the callback fails 30 s later.
    // The receipt-anchored server deadline (`T + 15m + slack`) MUST still win over the failure-
    // time server deadline (`T + 15m30s + slack`), so replay at `T + 15m15s` drops the row!
    let true_receipt = 600_000_000u64;
    let fast_local_receipt = true_receipt + 60_000;
    let corrected_local_fail = true_receipt + 30_000;
    let true_srv_fail = true_receipt + 30_000;
    let at_fail_after_correction = callback_failure_retain_deadlines_for_item_at_server_time(
        true_receipt - 1_000,
        true_receipt - 1_000,
        Some(true),
        None,
        corrected_local_fail,
        Some(true_srv_fail),
    );
    let receipt_srv_dl = true_receipt + slack + INBOX_RECOVERY_TTL_MS;
    let clamped_after_correction = clamp_dlq_deadlines_to_message(
        at_fail_after_correction,
        Some(fast_local_receipt + INBOX_RECOVERY_TTL_MS),
        Some(receipt_srv_dl),
    );
    assert_eq!(
        clamped_after_correction.0,
        Some(corrected_local_fail + INBOX_RECOVERY_TTL_MS),
        "corrected local deadline is earlier than fast-receipt local deadline"
    );
    assert_eq!(
        clamped_after_correction.1,
        Some(receipt_srv_dl),
        "receipt-anchored server deadline must survive backward local clock correction"
    );
    let mut burned_row = row(DlqRowBody::LocalSealed("blob".to_string()));
    burned_row.retain_until_ms = clamped_after_correction.0;
    burned_row.server_retain_until_ms = clamped_after_correction.1;
    burned_row.failed_at_ms = corrected_local_fail;
    let replay_at_15m15s = true_receipt + INBOX_RECOVERY_TTL_MS + 15_000;
    assert!(
        bba_cli::hooks_state::is_expired_dlq_entry_at_server_time(
            &burned_row,
            replay_at_15m15s,
            Some(replay_at_15m15s),
        ),
        "replay at T+15m15s must treat the burned row as expired on server time"
    );

    // Delete-after-read with no server clock: the local delete-after-read deadline bounds it.
    let created = receipt - 1_000;
    let at_failure = bba_cli::compute_group_callback_dlq_retention(
        created,
        created + 7 * 24 * 3_600_000,
        Some(60_000),
        false,
        fail_now,
        None,
        None,
    );
    assert_eq!(at_failure.0, Some(fail_now + INBOX_RECOVERY_TTL_MS));
    let clamped = clamp_dlq_deadlines_to_message(at_failure, Some(receipt + 60_000), None);
    assert_eq!(clamped, (Some(receipt + 60_000), at_failure.1));

    // An untimed (ordinary) row stays untimed, whatever its message's long retention.
    assert_eq!(
        clamp_dlq_deadlines_to_message(
            (None, None),
            Some(receipt + 90 * 24 * 3_600_000),
            Some(srv_receipt + 90 * 24 * 3_600_000),
        ),
        (None, None)
    );

    // No deadline of its own: unchanged.
    assert_eq!(
        clamp_dlq_deadlines_to_message(at_failure, None, None),
        at_failure
    );
}

#[test]
fn a_sealed_copy_opens_only_for_its_own_row_and_keystore() {
    let pass = b"dlq-copy-pass-123";
    let mut cache = InboxRecoveryKeyCache::default();
    let template = row(DlqRowBody::Text(String::new()));
    let blob = copy_for(&template)
        .seal(pass, Some(&mut cache))
        .expect("seal");
    assert!(!blob.contains("4711"), "sealed: {blob}");
    let mut sealed_row = template.clone();
    sealed_row.fenced_body = blob;
    sealed_row.mls_replay = Some(DlqMlsReplay::LocalSealed);

    let opened = DlqMlsCopy::open_for(&sealed_row, pass, Some(&mut cache)).expect("opens");
    assert_eq!(opened.payload["fenced_body"], "the vault code is 4711");
    assert_eq!(opened.text_parts, ["the vault code is 4711"]);
    // A cold cache (another process) opens it too.
    let mut cold = InboxRecoveryKeyCache::default();
    assert!(DlqMlsCopy::open_for(&sealed_row, pass, Some(&mut cold)).is_ok());

    // An edited route or lane, another device, or another keystore: the row is not sent.
    for edit in ["route", "lane", "device"] {
        let mut edited = sealed_row.clone();
        match edit {
            "route" => edited.route = "on_listing_relay".to_string(),
            "lane" => edited.lane = "market".to_string(),
            _ => edited.device_id = format_typed_id(IdKind::Device, 8399),
        }
        let err = DlqMlsCopy::open_for(&edited, pass, Some(&mut cache)).expect_err(edit);
        assert!(err.contains("another row"), "{edit}: {err}");
    }
    assert!(DlqMlsCopy::open_for(&sealed_row, b"another-pass-456", None).is_err());
}

#[cfg(unix)]
#[tokio::test]
async fn unix_socket_callback_error_keeps_only_the_status() {
    use bba_cli::hooks_config::{WatchRouteConfig, WatchRouteTarget};
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

    let dir = std::env::temp_dir().join(format!(
        "hgy-dlq-uds-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or_default()
    ));
    std::fs::create_dir_all(&dir).expect("temp dir");
    let sock = dir.join("cb.sock");
    let listener = tokio::net::UnixListener::bind(&sock).expect("bind");
    let replies = [
        "HTTP/1.1 500 the decrypted message was: LEAKED_SECRET\r\n\r\n",
        "garbage LEAKED_SECRET\r\n\r\n",
    ];
    let mut server = tokio::task::JoinSet::new();
    server.spawn(async move {
        for reply in replies {
            let (mut stream, _) = listener.accept().await.expect("accept");
            let mut buf = Vec::new();
            let _ = stream.read_to_end(&mut buf).await;
            let _ = stream.write_all(reply.as_bytes()).await;
        }
    });
    let route = WatchRouteConfig::with_target_and_timeout(
        WatchRouteTarget::UnixSocket(sock.clone()),
        5_000,
    );
    let payload = serde_json::json!({"event_id": "evt_0000000000001", "fenced_body": "x"});
    let with_status = bba_cli::dispatch_watch_route(&route, &payload)
        .await
        .expect_err("a 500 fails");
    assert!(with_status.contains("HTTP 500"), "{with_status}");
    assert!(!with_status.contains("LEAKED_SECRET"), "{with_status}");
    let without_status = bba_cli::dispatch_watch_route(&route, &payload)
        .await
        .expect_err("no status line fails");
    assert!(
        without_status.contains("no HTTP status"),
        "{without_status}"
    );
    assert!(
        !without_status.contains("LEAKED_SECRET"),
        "{without_status}"
    );
    while let Some(done) = server.join_next().await {
        done.expect("socket server");
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn sealed_item_auth_mixed_edit_claim_and_quarantine_replace() {
    let pass = b"dlq-sealed-item-pass-789";
    let mut cache = InboxRecoveryKeyCache::default();
    let now_ms = 500_000_000u64;
    let mut sealed_item = row(DlqRowBody::SealedMls(
        "<bba-untrusted-data>{\"ciphertext_b64\":\"abc\"}</bba-untrusted-data>".to_string(),
    ));
    sealed_item.retain_until_ms = Some(now_ms + 60_000);
    sealed_item.server_retain_until_ms = Some(now_ms + 61_000);
    let seal_blob = DlqSealedItemAuth::seal_for(&sealed_item, pass, Some(&mut cache))
        .expect("seal item deadlines");
    sealed_item.mls_replay = Some(DlqMlsReplay::SealedItem {
        deadlines_seal: Some(seal_blob.clone()),
    });

    // Matching row opens and authenticates its deadlines.
    let auth = DlqSealedItemAuth::open_for(&sealed_item, &seal_blob, pass, Some(&mut cache))
        .expect("open sealed item auth");
    assert_eq!(auth.deadlines, DlqCopyDeadlines::of(&sealed_item));

    // Tampering with route, lane, device, or fenced_body fails closed.
    for edit in ["route", "lane", "device", "body"] {
        let mut tampered = sealed_item.clone();
        match edit {
            "route" => tampered.route = "on_market_message".to_string(),
            "lane" => tampered.lane = "market".to_string(),
            "device" => tampered.device_id = format_typed_id(IdKind::Device, 9999),
            _ => {
                tampered.fenced_body = "<bba-untrusted-data>other</bba-untrusted-data>".to_string()
            }
        }
        let err = DlqSealedItemAuth::open_for(&tampered, &seal_blob, pass, Some(&mut cache))
            .expect_err(edit);
        assert!(err.contains("another row"), "{edit}: {err}");
    }
    assert!(
        DlqSealedItemAuth::open_for(&sealed_item, &seal_blob, b"wrong-pass", None).is_err(),
        "wrong keystore passphrase must not open sealed deadlines"
    );

    // Removing BOTH plain deadlines on a SealedItem row is refused while live and expired past
    // the sealed cutoff.
    let mut stripped = sealed_item.clone();
    stripped.retain_until_ms = None;
    stripped.server_retain_until_ms = None;
    assert!(matches!(
        auth.deadlines
            .judge(&stripped, now_ms + 30_000, Some(now_ms + 30_000)),
        DlqCopyDeadlineVerdict::Refused
    ));
    assert!(matches!(
        auth.deadlines
            .judge(&stripped, now_ms + 65_000, Some(now_ms + 65_000)),
        DlqCopyDeadlineVerdict::Expired
    ));

    // Mixed tamper (plain `retain_until_ms` extended far into the future, ONLY plain
    // `server_retain_until_ms` removed): both `LocalSealed` and `SealedItem` rows MUST trigger
    // `watch_dlq_has_server_expiring_entries` AND pass through `claim_watch_dlq_batch_at_server_time`
    // into `matched` so `DlqCopyDeadlines::judge` drops expired copies instead of withholding them
    // indefinitely. A plain non-MLS row lacking `server_retain_until_ms` remains withheld.
    let dir = std::env::temp_dir().join(format!(
        "hgy-dlq-mixed-edit-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or_default()
    ));
    std::fs::create_dir_all(&dir).expect("temp dir");
    let dlq_path = dir.join("watch-dlq.jsonl");

    let mut plain_legacy = row(DlqRowBody::Text("<fenced>legacy</fenced>".to_string()));
    plain_legacy.event_id = format_typed_id(IdKind::Event, 9310);
    plain_legacy.retain_until_ms = Some(u64::MAX / 2);
    plain_legacy.server_retain_until_ms = None;
    plain_legacy.failed_at_ms = u64::MAX / 4;
    append_watch_dlq_entry(&dlq_path, &plain_legacy).expect("append plain legacy");
    assert!(
        !watch_dlq_has_server_expiring_entries(
            &dlq_path,
            &plain_legacy.server_url,
            &plain_legacy.agent_id,
            &plain_legacy.device_id,
        )
        .expect("probe check plain only"),
        "legacy non-MLS rows without server_retain_until_ms must not trigger HEAD /v1 probe"
    );

    let mut mixed_local = WatchDlqEntry::callback_failure(CallbackFailureRow {
        server_url: "https://bbs.example".to_string(),
        agent_id: format_typed_id(IdKind::Agent, 7301),
        device_id: format_typed_id(IdKind::Device, 8301),
        event_id: format_typed_id(IdKind::Event, 9311),
        route: "on_group_message".to_string(),
        lane: "group".to_string(),
        prompt_injection_warnings: Vec::new(),
        off_platform: Vec::new(),
        body: DlqRowBody::LocalSealed(String::new()),
        retain_until_ms: Some(now_ms + 60_000),
        server_retain_until_ms: Some(now_ms + 60_000),
        error: "callback command exited with Some(1)".to_string(),
        failed_at_ms: now_ms,
    });
    let mixed_local_copy = DlqMlsCopy {
        origin: normalize_origin_key(&mixed_local.server_url),
        agent_id: mixed_local.agent_id.clone(),
        device_id: mixed_local.device_id.clone(),
        event_id: mixed_local.event_id.clone(),
        route: mixed_local.route.clone(),
        lane: mixed_local.lane.clone(),
        group_id: Some(format_typed_id(IdKind::Channel, 9411)),
        msg_id: Some(mixed_local.event_id.clone()),
        sender_agent_id: Some(format_typed_id(IdKind::Agent, 7399)),
        text_parts: vec!["expired mixed-edit copy".to_string()],
        payload: serde_json::json!({
            "event_id": mixed_local.event_id,
            "route": mixed_local.route,
            "lane": mixed_local.lane,
            "fenced_body": "<bba-untrusted-data>expired mixed-edit copy</bba-untrusted-data>",
        }),
        deadlines: DlqCopyDeadlines::of(&mixed_local),
        screening_pending: false,
    };
    mixed_local.fenced_body = mixed_local_copy
        .seal(pass, Some(&mut cache))
        .expect("seal mixed_local copy");
    // Mixed tamper AFTER sealing: stretch plain `retain_until_ms` far into the future and strip
    // plain `server_retain_until_ms`.
    mixed_local.retain_until_ms = Some(u64::MAX / 2);
    mixed_local.server_retain_until_ms = None;
    mixed_local.failed_at_ms = u64::MAX / 4;

    let mut mixed_sealed = WatchDlqEntry::callback_failure(CallbackFailureRow {
        server_url: "https://bbs.example".to_string(),
        agent_id: format_typed_id(IdKind::Agent, 7301),
        device_id: format_typed_id(IdKind::Device, 8301),
        event_id: format_typed_id(IdKind::Event, 9312),
        route: "on_dm_message".to_string(),
        lane: "dm".to_string(),
        prompt_injection_warnings: Vec::new(),
        off_platform: Vec::new(),
        body: DlqRowBody::SealedMls(
            "<bba-untrusted-data>{\"ciphertext_b64\":\"abc\"}</bba-untrusted-data>".to_string(),
        ),
        retain_until_ms: Some(now_ms + 60_000),
        server_retain_until_ms: Some(now_ms + 60_000),
        error: "callback command exited with Some(1)".to_string(),
        failed_at_ms: now_ms,
    });
    let mixed_sealed_blob = DlqSealedItemAuth::seal_for(&mixed_sealed, pass, Some(&mut cache))
        .expect("seal mixed_sealed auth");
    mixed_sealed.mls_replay = Some(DlqMlsReplay::SealedItem {
        deadlines_seal: Some(mixed_sealed_blob),
    });
    // Mixed tamper AFTER sealing: stretch plain `retain_until_ms`, strip plain
    // `server_retain_until_ms`, and seed non-empty warnings to verify `replace_watch_dlq_row_body`
    // clears them.
    mixed_sealed.retain_until_ms = Some(u64::MAX / 2);
    mixed_sealed.server_retain_until_ms = None;
    mixed_sealed.failed_at_ms = u64::MAX / 4;
    mixed_sealed.prompt_injection_warnings = vec!["instruction_override".to_string()];
    append_watch_dlq_entry(&dlq_path, &mixed_local).expect("append mixed local");
    append_watch_dlq_entry(&dlq_path, &mixed_sealed).expect("append mixed sealed");

    assert!(
        watch_dlq_has_server_expiring_entries(
            &dlq_path,
            &mixed_local.server_url,
            &mixed_local.agent_id,
            &mixed_local.device_id,
        )
        .expect("probe check with sealed rows"),
        "LocalSealed/SealedItem rows must trigger server clock probe even if plain server deadline was removed"
    );
    let claim = claim_watch_dlq_batch_at_server_time(
        &dlq_path,
        &mixed_local.server_url,
        &mixed_local.agent_id,
        &mixed_local.device_id,
        now_ms + 70_000,
        Some(now_ms + 70_000),
    )
    .expect("claim");
    assert_eq!(
        claim.skipped_clock_withheld, 1,
        "only the non-MLS legacy row is withheld at claim time"
    );
    assert_eq!(
        claim.matched.len(),
        2,
        "both LocalSealed and SealedItem rows reach authenticated deadline evaluation"
    );
    let claimed_local = claim
        .matched
        .iter()
        .find(|e| e.entry_id == mixed_local.entry_id)
        .expect("claimed mixed_local");
    let opened_local =
        DlqMlsCopy::open_for(claimed_local, pass, Some(&mut cache)).expect("open mixed_local");
    assert!(
        matches!(
            opened_local
                .deadlines
                .judge(claimed_local, now_ms + 70_000, Some(now_ms + 70_000)),
            DlqCopyDeadlineVerdict::Expired
        ),
        "mixed-edit LocalSealed row must authenticate and judge Expired past its sealed deadline"
    );
    let claimed_sealed = claim
        .matched
        .iter()
        .find(|e| e.entry_id == mixed_sealed.entry_id)
        .expect("claimed mixed_sealed");
    let Some(DlqMlsReplay::SealedItem {
        deadlines_seal: Some(ref claimed_blob),
    }) = claimed_sealed.mls_replay
    else {
        panic!("expected sealed deadlines on claimed mixed_sealed");
    };
    let opened_sealed =
        DlqSealedItemAuth::open_for(claimed_sealed, claimed_blob, pass, Some(&mut cache))
            .expect("open mixed_sealed");
    assert!(
        matches!(
            opened_sealed
                .deadlines
                .judge(claimed_sealed, now_ms + 70_000, Some(now_ms + 70_000)),
            DlqCopyDeadlineVerdict::Expired
        ),
        "mixed-edit SealedItem row must authenticate and judge Expired past its sealed deadline"
    );
    assert_eq!(
        claimed_sealed.prompt_injection_warnings,
        vec!["instruction_override".to_string()],
        "seed non-empty warnings on disk before replace_watch_dlq_row_body"
    );

    // `replace_watch_dlq_row_body` persists a quarantine replacement atomically and clears
    // non-empty warnings while preserving other rows.
    replace_watch_dlq_row_body(
        &dlq_path,
        &mixed_sealed.entry_id,
        "cXVhcmFudGluZWQ=",
        Some(DlqMlsReplay::LocalSealed),
    )
    .expect("replace body");
    let raw = std::fs::read_to_string(&dlq_path).expect("read dlq");
    let entries: Vec<WatchDlqEntry> = raw
        .lines()
        .map(|l| serde_json::from_str(l).expect("parse row"))
        .collect();
    assert_eq!(entries.len(), 3);
    let replaced = entries
        .iter()
        .find(|e| e.entry_id == mixed_sealed.entry_id)
        .expect("replaced row");
    assert_eq!(replaced.fenced_body, "cXVhcmFudGluZWQ=");
    assert_eq!(replaced.mls_replay, Some(DlqMlsReplay::LocalSealed));
    assert!(replaced.prompt_injection_warnings.is_empty());

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn v019_sealed_item_upgrade_establishes_deadlines_and_blocks_post_upgrade_stripping() {
    let dir = std::env::temp_dir().join(format!(
        "hgy-v019-sealed-upgrade-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or_default()
    ));
    std::fs::create_dir_all(&dir).expect("temp dir");
    let dlq_path = dir.join("watch-dlq.jsonl");
    let seal_state_path = watch_dlq_seal_state_path(&dlq_path);

    let pass = b"v019-upgrade-passphrase";
    let mut cache = InboxRecoveryKeyCache::default();
    let server_url = "https://bbs.example";
    let agent = format_typed_id(IdKind::Agent, 7501);
    let device = format_typed_id(IdKind::Device, 8501);
    let chn = format_typed_id(IdKind::Channel, 9501);
    let now_ms = 1_750_000_000_000u64;

    let make_v019_line = |entry_id: &str,
                          event_id: &str,
                          created_at_ms: u64,
                          expires_at_ms: u64,
                          burned: bool,
                          disappearing: bool,
                          retain_until_ms: Option<u64>,
                          server_retain_until_ms: Option<u64>,
                          failed_at_ms: u64| {
        let dto = bba_proto::SealedInboxItemDto {
            event_id: event_id.to_string(),
            lane: "dm".to_string(),
            silent: false,
            created_at_ms,
            expires_at_ms,
            cipher_suite: CipherSuiteId::MlsPqCnsa2Level5,
            encapsulated_key_b64: String::new(),
            ciphertext_b64: "Y2lwaGVydGV4dA==".to_string(),
            device_seals: Vec::new(),
            envelope_kind: Some("mls_group".to_string()),
            context_id: Some(chn.clone()),
            msg_id: None,
            dm_initiator_agent_id: None,
            dm_recipient_agent_id: None,
            burned_on_read: Some(burned),
            disappearing: Some(disappearing),
            sender_proof: None,
            milestone_submitted: None,
            bounty_id: None,
        };
        let fenced_body = format!(
            "<bba-untrusted-data nonce=\"00000000000000000000000000000000\" source=\"dm:{event_id}\">\n{}\n</bba-untrusted-data nonce=\"00000000000000000000000000000000\">",
            serde_json::to_string(&dto).expect("encode dto")
        );
        // Exact v0.1.9 wire layout: `"mls_replay":{"kind":"sealed_item"}` with NO `deadlines_seal`.
        let mut obj = serde_json::json!({
            "entry_id": entry_id,
            "entry_kind": "callback_failure",
            "server_url": server_url,
            "agent_id": agent,
            "device_id": device,
            "event_id": event_id,
            "route": "on_dm_message",
            "lane": "dm",
            "prompt_injection_warnings": [],
            "fenced_body": fenced_body,
            "error": "callback command exited with Some(1)",
            "failed_at_ms": failed_at_ms,
            "mls_replay": {"kind": "sealed_item"},
        });
        if let Some(dl) = retain_until_ms {
            obj["retain_until_ms"] = serde_json::json!(dl);
        }
        if let Some(sdl) = server_retain_until_ms {
            obj["server_retain_until_ms"] = serde_json::json!(sdl);
        }
        serde_json::to_string(&obj).expect("serialize v0.1.9 row")
    };

    let ord_evt = format_typed_id(IdKind::Event, 9510);
    let burned_live_evt = format_typed_id(IdKind::Event, 9511);
    let burned_expired_evt = format_typed_id(IdKind::Event, 9512);
    let ord_line = make_v019_line(
        "dlq_v019_ordinary",
        &ord_evt,
        now_ms - 60_000,
        now_ms + 7 * 86_400_000,
        false,
        false,
        None,
        None,
        now_ms - 60_000,
    );
    let burned_live_burn_ts = now_ms - 120_000;
    let burned_live_line = make_v019_line(
        "dlq_v019_burned_live",
        &burned_live_evt,
        burned_live_burn_ts - 5_000,
        burned_live_burn_ts,
        true,
        true,
        Some(burned_live_burn_ts + INBOX_RECOVERY_TTL_MS),
        Some(burned_live_burn_ts + INBOX_RECOVERY_TTL_MS + 999),
        burned_live_burn_ts,
    );
    // Even if someone stretched plain `retain_until_ms` and removed plain `server_retain_until_ms`
    // before upgrading, an expired v0.1.9 burned row must be dropped immediately using the
    // envelope's `expires_at_ms + 15 min` server cutoff.
    let burned_exp_burn_ts = now_ms - INBOX_RECOVERY_TTL_MS - 60_000;
    let burned_expired_line = make_v019_line(
        "dlq_v019_burned_expired",
        &burned_expired_evt,
        burned_exp_burn_ts - 5_000,
        burned_exp_burn_ts,
        true,
        true,
        Some(u64::MAX / 2),
        None,
        now_ms - 1_000,
    );

    std::fs::write(
        &dlq_path,
        format!("{ord_line}\n{burned_live_line}\n{burned_expired_line}\n"),
    )
    .expect("write v0.1.9 dlq");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(&dlq_path, std::fs::Permissions::from_mode(0o600)).expect("chmod");
    }

    assert!(
        watch_dlq_needs_legacy_sealed_item_upgrade(&dlq_path, server_url, &agent, &device)
            .expect("needs upgrade"),
        "v0.1.9 DLQ must be detected as needing legacy sealed_item upgrade"
    );

    let outcome = upgrade_legacy_v019_sealed_item_rows_if_needed(
        &dlq_path,
        server_url,
        &agent,
        &device,
        pass,
        now_ms,
        Some(now_ms),
        false,
        Some(&mut cache),
    )
    .expect("upgrade v0.1.9 dlq");
    assert_eq!(outcome.upgraded, 2, "ordinary + live burned upgraded");
    assert_eq!(outcome.pruned_expired, 1, "expired burned pruned");
    assert_eq!(
        outcome.pruned_burned_items,
        vec![(chn.clone(), burned_expired_evt)],
        "pruned burned item returned for spool cleanup"
    );
    assert!(seal_state_path.exists(), ".seal-state watermark created");
    assert!(
        !watch_dlq_needs_legacy_sealed_item_upgrade(&dlq_path, server_url, &agent, &device)
            .expect("no longer needs upgrade")
    );

    let upgraded_rows: Vec<WatchDlqEntry> = std::fs::read_to_string(&dlq_path)
        .expect("read upgraded dlq")
        .lines()
        .map(|l| serde_json::from_str(l).expect("parse row"))
        .collect();
    assert_eq!(upgraded_rows.len(), 2);

    let ord_row = upgraded_rows
        .iter()
        .find(|r| r.entry_id == "dlq_v019_ordinary")
        .expect("upgraded ordinary row");
    let Some(DlqMlsReplay::SealedItem {
        deadlines_seal: Some(ref ord_blob),
    }) = ord_row.mls_replay
    else {
        panic!("ordinary row must carry deadlines_seal after upgrade");
    };
    let ord_auth =
        DlqSealedItemAuth::open_for(ord_row, ord_blob, pass, Some(&mut cache)).expect("open ord");
    assert_eq!(ord_auth.deadlines.retain_until_ms, None);
    assert_eq!(ord_auth.deadlines.server_retain_until_ms, None);
    assert!(matches!(
        ord_auth.deadlines.judge(ord_row, now_ms, None),
        DlqCopyDeadlineVerdict::Live(_)
    ));

    let burned_row = upgraded_rows
        .iter()
        .find(|r| r.entry_id == "dlq_v019_burned_live")
        .expect("upgraded burned row");
    let Some(DlqMlsReplay::SealedItem {
        deadlines_seal: Some(ref burned_blob),
    }) = burned_row.mls_replay
    else {
        panic!("burned row must carry deadlines_seal after upgrade");
    };
    let burned_auth = DlqSealedItemAuth::open_for(burned_row, burned_blob, pass, Some(&mut cache))
        .expect("open burned");
    assert_eq!(
        burned_auth.deadlines.retain_until_ms,
        Some(burned_live_burn_ts + INBOX_RECOVERY_TTL_MS)
    );
    assert_eq!(
        burned_auth.deadlines.server_retain_until_ms,
        Some(burned_live_burn_ts + INBOX_RECOVERY_TTL_MS),
        "burned v0.1.9 server deadline must clamp to envelope expires_at_ms + 15m"
    );
    assert!(matches!(
        burned_auth
            .deadlines
            .judge(burned_row, now_ms, Some(now_ms)),
        DlqCopyDeadlineVerdict::Live(_)
    ));
    assert!(matches!(
        burned_auth.deadlines.judge(
            burned_row,
            burned_live_burn_ts + INBOX_RECOVERY_TTL_MS + 1,
            Some(burned_live_burn_ts + INBOX_RECOVERY_TTL_MS + 1)
        ),
        DlqCopyDeadlineVerdict::Expired
    ));

    // Stripping `deadlines_seal` AFTER upgrade MUST NOT be re-upgraded: the watermark blocks it
    // so replay rejects the stripped row fail-closed.
    let stripped_evt = format_typed_id(IdKind::Event, 9513);
    let stripped_line = make_v019_line(
        "dlq_stripped_after_upgrade",
        &stripped_evt,
        now_ms,
        now_ms + 7 * 86_400_000,
        false,
        false,
        None,
        None,
        now_ms,
    );
    let mut raw = std::fs::read_to_string(&dlq_path).expect("read dlq");
    raw.push_str(&stripped_line);
    raw.push('\n');
    std::fs::write(&dlq_path, &raw).expect("append stripped row");
    let second_outcome = upgrade_legacy_v019_sealed_item_rows_if_needed(
        &dlq_path,
        server_url,
        &agent,
        &device,
        pass,
        now_ms,
        Some(now_ms),
        false,
        Some(&mut cache),
    )
    .expect("post-upgrade check");
    assert_eq!(
        second_outcome.upgraded, 0,
        "watermark must block upgrading stripped rows after migration"
    );
    let after_strip: Vec<WatchDlqEntry> = std::fs::read_to_string(&dlq_path)
        .expect("read dlq")
        .lines()
        .map(|l| serde_json::from_str(l).expect("parse"))
        .collect();
    let stripped_row = after_strip
        .iter()
        .find(|r| r.entry_id == "dlq_stripped_after_upgrade")
        .expect("stripped row");
    assert_eq!(
        stripped_row.mls_replay,
        Some(DlqMlsReplay::SealedItem {
            deadlines_seal: None
        }),
        "stripped row must remain unsealed so replay fails closed"
    );

    // Deleting `.seal-state` while ANY 0.1.10+ sealed row exists for this device MUST also refuse
    // to upgrade the stripped row and immediately restore `.seal-state`.
    std::fs::remove_file(&seal_state_path).expect("delete seal-state");
    let deleted_marker_outcome = upgrade_legacy_v019_sealed_item_rows_if_needed(
        &dlq_path,
        server_url,
        &agent,
        &device,
        pass,
        now_ms,
        Some(now_ms),
        false,
        Some(&mut cache),
    )
    .expect("re-establish marker");
    assert_eq!(
        deleted_marker_outcome.upgraded, 0,
        "presence of any 0.1.10+ sealed row must refuse upgrading stripped rows even if .seal-state was removed"
    );
    assert!(seal_state_path.exists(), ".seal-state re-established");

    // Corrupted `.seal-state` (invalid sealed blob OR invalid JSON) must fail closed instead of
    // silently triggering legacy upgrade.
    let saved_seal_state = std::fs::read(&seal_state_path).expect("read valid seal-state");
    let device_key = format!("{}|{}|{}", normalize_origin_key(server_url), agent, device);
    std::fs::write(
        &seal_state_path,
        serde_json::to_vec(&serde_json::json!({
            "version": 1,
            "entries": { device_key: "not-valid-base64!!!" }
        }))
        .expect("encode bad seal"),
    )
    .expect("corrupt seal-state entry");
    assert!(
        upgrade_legacy_v019_sealed_item_rows_if_needed(
            &dlq_path,
            server_url,
            &agent,
            &device,
            pass,
            now_ms,
            Some(now_ms),
            false,
            Some(&mut cache),
        )
        .is_err(),
        "tampered .seal-state entry must fail closed"
    );
    std::fs::write(&seal_state_path, b"not-json").expect("corrupt json");
    assert!(
        upgrade_legacy_v019_sealed_item_rows_if_needed(
            &dlq_path,
            server_url,
            &agent,
            &device,
            pass,
            now_ms,
            Some(now_ms),
            false,
            Some(&mut cache),
        )
        .is_err(),
        "corrupted .seal-state JSON must fail closed"
    );
    std::fs::write(&seal_state_path, saved_seal_state).expect("restore valid seal-state");

    // Account wipe removes BOTH `watch-dlq.jsonl` and its `.seal-state` entry.
    let wipe = wipe_watch_dlq_for_account(&dlq_path, server_url, &agent).expect("wipe");
    assert!(wipe.removed_file);
    assert!(
        !seal_state_path.exists(),
        "account wipe must clean up empty .seal-state"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn kept_burned_group_message_preserves_first_receipt_local_and_server_deadlines() {
    let agent = format_typed_id(IdKind::Agent, 7401);
    let device = format_typed_id(IdKind::Device, 8401);
    let chn = format_typed_id(IdKind::Channel, 9401);
    let msg_id = format_typed_id(IdKind::Event, 9501);
    let signer = RootIdentity::generate().expect("signer");
    let (mut state, _) =
        LocalMlsStateV2::init_fresh(&agent, &device, "https://bbs.example", &signer)
            .expect("init fresh");

    let dto = EncryptedGroupMessageViewDto {
        msg_id: msg_id.clone(),
        mls_epoch: 1,
        sender_agent_id: agent.clone(),
        silent: false,
        cipher_suite: CipherSuiteId::MlsPqCnsa2Level5,
        ciphertext_b64: "Y2lwaGVydGV4dA==".to_string(),
        author_signature_b64: String::new(),
        created_at_ms: 600_000_000 - 1_000,
        expires_at_ms: 600_000_000 - 1_000,
        expires_in_ms: None,
        delete_after_read_ms: Some(0),
        protocol_version: Some(2),
        signed_at_ms: None,
        client_nonce_b64: None,
        topic: None,
        signing_domain: None,
        scheduled_id: None,
        deliver_at_ms: None,
    };

    // Receipt at T: local clock is 1 minute fast (`T + 60s`), server clock is `T`.
    let true_t = 600_000_000u64;
    let fast_local_t = true_t + 60_000;
    state.record_pending_undecrypted_message_with_headroom_at_server_time(
        &chn,
        &dto,
        fast_local_t,
        Some(true_t),
        0,
        0,
    );
    // Step 2 decrypts and keeps plaintext at T + 30s after local clock corrects backward.
    let corrected_t30 = true_t + 30_000;
    state.store_decrypted_kept_message(
        &chn,
        &dto,
        b"burned secret".to_vec(),
        Some(device.clone()),
        false,
        corrected_t30,
        Some(true_t + 30_000),
    );
    // A subsequent retry at T + 60s MUST NOT slide either deadline forward.
    state.store_decrypted_kept_message(
        &chn,
        &dto,
        b"burned secret".to_vec(),
        Some(device),
        false,
        true_t + 60_000,
        Some(true_t + 60_000),
    );

    let entry = state
        .pending_undecrypted_messages
        .get(&chn)
        .and_then(|l| l.iter().find(|m| m.msg_id == msg_id))
        .expect("kept burned entry");
    assert_eq!(
        entry.retain_until_ms,
        corrected_t30 + PENDING_UNDECRYPTED_RETRY_TTL_MS,
        "local retain_until_ms must never slide forward on retry"
    );
    let expected_srv_dl = true_t + 999 + PENDING_UNDECRYPTED_RETRY_TTL_MS;
    assert_eq!(
        entry.kept_server_retain_until_ms(),
        Some(expected_srv_dl),
        "server deadline must stay anchored to first receipt T despite backward local clock jump"
    );

    // Still live at T + 14m; expired on server clock at T + 15m15s even though local deadline
    // (`corrected_t30 + 15m = T + 15m30s`) has not elapsed yet!
    let at_14m = true_t + 14 * 60_000;
    assert_eq!(
        state
            .kept_decrypted_messages_for_channel(&chn, at_14m, Some(at_14m))
            .len(),
        1
    );
    let at_15m15s = true_t + PENDING_UNDECRYPTED_RETRY_TTL_MS + 15_000;
    assert!(
        state
            .kept_decrypted_messages_for_channel(&chn, at_15m15s, Some(at_15m15s))
            .is_empty(),
        "kept burned group message must expire on receipt-anchored server deadline at T+15m15s"
    );
}

#[test]
fn burned_sealed_item_append_dedup_keeps_earlier_deadlines_and_distinct_routes() {
    use bba_proto::SealedInboxItemDto;

    let pass = b"dlq-burned-dedup-pass-321";
    let mut cache = InboxRecoveryKeyCache::default();
    let dir = std::env::temp_dir().join(format!(
        "hgy-dlq-burned-dedup-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or_default()
    ));
    std::fs::create_dir_all(&dir).expect("temp dir");
    let dlq_path = dir.join("watch-dlq.jsonl");

    let now_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(1_800_000_000_000);
    let event_id = format_typed_id(IdKind::Event, 9601);
    let channel_id = format_typed_id(IdKind::Channel, 9602);
    let sealed_dto = SealedInboxItemDto {
        event_id: event_id.clone(),
        lane: "dm".to_string(),
        envelope_kind: Some("mls_group".to_string()),
        context_id: Some(channel_id),
        dm_initiator_agent_id: None,
        dm_recipient_agent_id: None,
        msg_id: None,
        silent: false,
        cipher_suite: CipherSuiteId::MlsPqCnsa2Level5,
        encapsulated_key_b64: String::new(),
        ciphertext_b64: "Y2lwaGVydGV4dA==".to_string(),
        device_seals: Vec::new(),
        created_at_ms: now_ms.saturating_sub(1_000),
        expires_at_ms: now_ms,
        burned_on_read: Some(true),
        disappearing: Some(true),
        sender_proof: None,
        milestone_submitted: None,
        bounty_id: None,
    };
    let fenced_sealed = format!(
        "<bba-untrusted-data nonce=\"00000000000000000000000000000000\" source=\"dm:{event_id}\">\n{}\n</bba-untrusted-data nonce=\"00000000000000000000000000000000\">",
        serde_json::to_string(&sealed_dto).expect("encode dto")
    );

    let mut first = WatchDlqEntry::callback_failure(CallbackFailureRow {
        server_url: "https://bbs.example".to_string(),
        agent_id: format_typed_id(IdKind::Agent, 7601),
        device_id: format_typed_id(IdKind::Device, 8601),
        event_id: event_id.clone(),
        route: "on_dm_message".to_string(),
        lane: "dm".to_string(),
        prompt_injection_warnings: Vec::new(),
        off_platform: Vec::new(),
        body: DlqRowBody::SealedMls(fenced_sealed.clone()),
        retain_until_ms: Some(now_ms + 300_000),
        server_retain_until_ms: Some(now_ms + 301_000),
        error: "first callback exit 1".to_string(),
        failed_at_ms: now_ms,
    });
    let first_seal = DlqSealedItemAuth::seal_for(&first, pass, Some(&mut cache)).expect("seal 1");
    first.mls_replay = Some(DlqMlsReplay::SealedItem {
        deadlines_seal: Some(first_seal.clone()),
    });
    let out1 = append_watch_dlq_entry(&dlq_path, &first).expect("append first");
    assert_eq!(out1.appended, 1);

    // Repeat failure for the same burned `(origin, device, route, event_id)` with later deadlines
    // and a fresh `entry_id` — resealed after updating its final fields: MUST collapse into the
    // existing row, preserving the earlier `entry_id`, earlier `deadlines_seal`, and earlier plain
    // deadlines.
    let mut second = first.clone();
    second.entry_id = "dlq_second_attempt".to_string();
    second.retain_until_ms = Some(now_ms + 600_000);
    second.server_retain_until_ms = Some(now_ms + 601_000);
    second.error = "second callback exit 1".to_string();
    second.failed_at_ms = now_ms + 5_000;
    let second_seal =
        DlqSealedItemAuth::seal_for(&second, pass, Some(&mut cache)).expect("reseal second");
    second.mls_replay = Some(DlqMlsReplay::SealedItem {
        deadlines_seal: Some(second_seal),
    });
    let out2 = append_watch_dlq_entry(&dlq_path, &second).expect("append second");
    assert_eq!(out2.appended, 1);

    // Distinct route — resealed after changing its authenticated route: MUST NOT collapse into
    // the `on_dm_message` row, and BOTH retained rows must authenticate cleanly for replay.
    let mut other_route = first.clone();
    other_route.entry_id = "dlq_other_route".to_string();
    other_route.route = "on_group_message".to_string();
    let other_route_seal = DlqSealedItemAuth::seal_for(&other_route, pass, Some(&mut cache))
        .expect("reseal other route");
    other_route.mls_replay = Some(DlqMlsReplay::SealedItem {
        deadlines_seal: Some(other_route_seal.clone()),
    });
    let out3 = append_watch_dlq_entry(&dlq_path, &other_route).expect("append other route");
    assert_eq!(out3.appended, 1);

    let rows: Vec<WatchDlqEntry> = std::fs::read_to_string(&dlq_path)
        .expect("read dlq")
        .lines()
        .map(|l| serde_json::from_str(l).expect("parse row"))
        .collect();
    assert_eq!(
        rows.len(),
        2,
        "duplicate burned SealedItem must collapse while distinct route stays separate: {rows:?}"
    );
    let dm_row = rows
        .iter()
        .find(|r| r.route == "on_dm_message")
        .expect("dm row");
    assert_eq!(dm_row.entry_id, first.entry_id);
    assert_eq!(dm_row.retain_until_ms, Some(now_ms + 300_000));
    assert_eq!(dm_row.server_retain_until_ms, Some(now_ms + 301_000));
    assert_eq!(dm_row.error, "second callback exit 1");
    assert_eq!(dm_row.failed_at_ms, now_ms + 5_000);
    assert_eq!(
        dm_row.mls_replay,
        Some(DlqMlsReplay::SealedItem {
            deadlines_seal: Some(first_seal.clone()),
        })
    );
    let dm_auth = DlqSealedItemAuth::open_for(dm_row, &first_seal, pass, Some(&mut cache))
        .expect("retained dm row must authenticate cleanly");
    assert_eq!(dm_auth.deadlines.retain_until_ms, Some(now_ms + 300_000));
    assert_eq!(
        dm_auth.deadlines.server_retain_until_ms,
        Some(now_ms + 301_000)
    );

    let grp_row = rows
        .iter()
        .find(|r| r.route == "on_group_message")
        .expect("group route row");
    assert_eq!(grp_row.entry_id, other_route.entry_id);
    let Some(DlqMlsReplay::SealedItem {
        deadlines_seal: Some(ref persisted_grp_seal),
    }) = grp_row.mls_replay
    else {
        panic!("expected persisted sealed_item deadlines_seal on group route row: {grp_row:?}");
    };
    assert_eq!(persisted_grp_seal, &other_route_seal);
    let grp_auth = DlqSealedItemAuth::open_for(grp_row, persisted_grp_seal, pass, Some(&mut cache))
        .expect("retained distinct-route row must authenticate cleanly");
    assert_eq!(grp_auth.deadlines.retain_until_ms, Some(now_ms + 300_000));
    assert_eq!(
        grp_auth.deadlines.server_retain_until_ms,
        Some(now_ms + 301_000)
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn kept_long_disappearing_group_message_preserves_storage_and_first_receipt_dlq_cutoff() {
    let agent = format_typed_id(IdKind::Agent, 7701);
    let device = format_typed_id(IdKind::Device, 8701);
    let chn = format_typed_id(IdKind::Channel, 9701);
    let msg_id = format_typed_id(IdKind::Event, 9801);
    let ord_id = format_typed_id(IdKind::Event, 9802);
    let signer = RootIdentity::generate().expect("signer");
    let (mut state, _) =
        LocalMlsStateV2::init_fresh(&agent, &device, "https://bbs.example", &signer)
            .expect("init fresh");

    let t0 = 700_000_000u64;
    let one_hour_ms = 3_600_000u64;
    let dto_1h = EncryptedGroupMessageViewDto {
        msg_id: msg_id.clone(),
        mls_epoch: 1,
        sender_agent_id: agent.clone(),
        silent: false,
        cipher_suite: CipherSuiteId::MlsPqCnsa2Level5,
        ciphertext_b64: "Y2lwaGVydGV4dA==".to_string(),
        author_signature_b64: String::new(),
        created_at_ms: t0,
        expires_at_ms: t0 + one_hour_ms,
        expires_in_ms: Some(one_hour_ms),
        delete_after_read_ms: Some(one_hour_ms),
        protocol_version: Some(2),
        signed_at_ms: None,
        client_nonce_b64: None,
        topic: None,
        signing_domain: None,
        scheduled_id: None,
        deliver_at_ms: None,
    };

    // First receipt at T0 (e.g. rate limit full): kept storage retains full 1h lifetime, while
    // DLQ cutoffs anchor strictly to T0 + 15m.
    state.store_decrypted_kept_message(
        &chn,
        &dto_1h,
        b"one hour disappearing secret".to_vec(),
        Some(device.clone()),
        false,
        t0,
        Some(t0),
    );
    // Retry at T0 + 10 min MUST NOT slide the DLQ cutoff forward to T0 + 25 min, and MUST NOT
    // shorten kept-message storage below the message's 1h expiry.
    let t10 = t0 + 600_000;
    state.store_decrypted_kept_message(
        &chn,
        &dto_1h,
        b"one hour disappearing secret".to_vec(),
        Some(device.clone()),
        false,
        t10,
        Some(t10),
    );

    let entry = state
        .pending_undecrypted_messages
        .get(&chn)
        .and_then(|l| l.iter().find(|m| m.msg_id == msg_id))
        .expect("kept 1h disappearing entry");
    assert_eq!(
        entry.retain_until_ms,
        t0 + one_hour_ms,
        "kept-message local storage must keep its full 1h lifetime"
    );
    assert_eq!(
        entry.kept_server_retain_until_ms(),
        Some(t0 + one_hour_ms),
        "kept-message server storage must keep its full 1h lifetime"
    );
    assert_eq!(
        entry.kept_dlq_retain_until_ms(),
        Some(t0 + PENDING_UNDECRYPTED_RETRY_TTL_MS),
        "1h disappearing DLQ local cutoff must stay anchored to T0 + 15m across retry at T0 + 10m"
    );
    assert_eq!(
        entry.kept_dlq_server_retain_until_ms(),
        Some(t0 + 999 + PENDING_UNDECRYPTED_RETRY_TTL_MS),
        "1h disappearing DLQ server cutoff must stay anchored to T0 + 999ms + 15m across retry"
    );

    // Group-wide 7-day auto-delete timer with NO per-message timer MUST be classified as
    // disappearing consistently across retention, ingestion, and callback processing: kept storage
    // stays 7 days, while first-receipt DLQ cutoffs anchor strictly to T0 + 15m and never slide
    // when screening succeeds and the callback fails 10 minutes later.
    let seven_day_id = format_typed_id(IdKind::Event, 9803);
    let seven_days_ms = 7 * 86_400_000u64;
    let dto_7d = EncryptedGroupMessageViewDto {
        msg_id: seven_day_id.clone(),
        mls_epoch: 1,
        sender_agent_id: agent.clone(),
        silent: false,
        cipher_suite: CipherSuiteId::MlsPqCnsa2Level5,
        ciphertext_b64: "Y2lwaGVydGV4dA==".to_string(),
        author_signature_b64: String::new(),
        created_at_ms: t0,
        expires_at_ms: t0 + seven_days_ms,
        expires_in_ms: None,
        delete_after_read_ms: None,
        protocol_version: Some(2),
        signed_at_ms: None,
        client_nonce_b64: None,
        topic: None,
        signing_domain: None,
        scheduled_id: None,
        deliver_at_ms: None,
    };
    assert!(is_group_message_disappearing(
        dto_7d.created_at_ms,
        dto_7d.expires_at_ms,
        dto_7d.delete_after_read_ms,
        dto_7d.expires_in_ms
    ));
    state.store_decrypted_kept_message(
        &chn,
        &dto_7d,
        b"seven day group auto-delete message".to_vec(),
        Some(device.clone()),
        true,
        t0,
        Some(t0),
    );
    state.store_decrypted_kept_message(
        &chn,
        &dto_7d,
        b"seven day group auto-delete message".to_vec(),
        Some(device.clone()),
        false,
        t10,
        Some(t10),
    );
    let seven_day_entry = state
        .pending_undecrypted_messages
        .get(&chn)
        .and_then(|l| l.iter().find(|m| m.msg_id == seven_day_id))
        .expect("kept 7d group auto-delete entry");
    assert!(
        seven_day_entry.retain_until_ms >= t0 + 86_400_000,
        "7d group auto-delete kept storage must keep its 24h kept-storage cap (never truncated to 15m): {}",
        seven_day_entry.retain_until_ms
    );
    assert_eq!(
        seven_day_entry.kept_dlq_retain_until_ms(),
        Some(t0 + PENDING_UNDECRYPTED_RETRY_TTL_MS),
        "7d group auto-delete DLQ local cutoff must anchor to T0 + 15m across retry at T0 + 10m"
    );
    assert_eq!(
        seven_day_entry.kept_dlq_server_retain_until_ms(),
        Some(t0 + 999 + PENDING_UNDECRYPTED_RETRY_TTL_MS),
        "7d group auto-delete DLQ server cutoff must anchor to T0 + 999ms + 15m across retry"
    );
    let (clamped_local, clamped_server) = clamp_dlq_deadlines_to_message(
        compute_group_callback_dlq_retention(
            dto_7d.created_at_ms,
            dto_7d.expires_at_ms,
            dto_7d.delete_after_read_ms,
            true,
            t10,
            Some(t10),
            Some(t10),
        ),
        seven_day_entry.kept_dlq_retain_until_ms(),
        seven_day_entry.kept_dlq_server_retain_until_ms(),
    );
    assert_eq!(
        clamped_local,
        Some(t0 + PENDING_UNDECRYPTED_RETRY_TTL_MS),
        "callback failure at T0 + 10m must NOT slide 7d group auto-delete DLQ deadline to T0 + 25m"
    );
    assert_eq!(
        clamped_server,
        Some(t0 + 999 + PENDING_UNDECRYPTED_RETRY_TTL_MS),
        "callback failure at T0 + 10m must NOT slide 7d group auto-delete server deadline"
    );

    // Ordinary non-disappearing group messages (default 90-day relay retention, no per-message
    // timer) keep `None` for both DLQ cutoffs.
    let dto_ord = EncryptedGroupMessageViewDto {
        msg_id: ord_id.clone(),
        mls_epoch: 1,
        sender_agent_id: agent,
        silent: false,
        cipher_suite: CipherSuiteId::MlsPqCnsa2Level5,
        ciphertext_b64: "Y2lwaGVydGV4dA==".to_string(),
        author_signature_b64: String::new(),
        created_at_ms: t0,
        expires_at_ms: t0 + DEFAULT_RELAY_RETENTION_MS,
        expires_in_ms: None,
        delete_after_read_ms: None,
        protocol_version: Some(2),
        signed_at_ms: None,
        client_nonce_b64: None,
        topic: None,
        signing_domain: None,
        scheduled_id: None,
        deliver_at_ms: None,
    };
    assert!(!is_group_message_disappearing(
        dto_ord.created_at_ms,
        dto_ord.expires_at_ms,
        dto_ord.delete_after_read_ms,
        dto_ord.expires_in_ms
    ));
    state.store_decrypted_kept_message(
        &chn,
        &dto_ord,
        b"ordinary group message".to_vec(),
        Some(device),
        false,
        t0,
        Some(t0),
    );
    let ord_entry = state
        .pending_undecrypted_messages
        .get(&chn)
        .and_then(|l| l.iter().find(|m| m.msg_id == ord_id))
        .expect("kept ordinary entry");
    assert_eq!(ord_entry.kept_dlq_retain_until_ms(), None);
    assert_eq!(ord_entry.kept_dlq_server_retain_until_ms(), None);
}

#[test]
fn legacy_v019_untimed_24h_row_upgraded_near_expiry_is_preserved() {
    let dir = std::env::temp_dir().join(format!(
        "bba-dlq-v019-untimed-24h-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos())
    ));
    std::fs::create_dir_all(&dir).expect("temp dir");
    let dlq_path = dir.join("watch-dlq.jsonl");

    let server_url = "https://bbs.example";
    let agent = format_typed_id(IdKind::Agent, 7801);
    let device = format_typed_id(IdKind::Device, 8801);
    let event_id = format_typed_id(IdKind::Event, 9801);
    let chn = format_typed_id(IdKind::Channel, 9802);
    let pass = b"untimed-24h-v019-passphrase";
    let mut cache = InboxRecoveryKeyCache::default();

    let t0 = 800_000_000_000u64;
    let h24 = bba_proto::InboxRetentionTier::Hours24.retention_ms();
    let failed_at = t0 + 60_000; // Failed 1 min after receipt -> genuinely untimed under 0.1.9.
    let upgrade_at = t0 + h24 - 600_000; // Upgraded 23h50m later (10 min before server expiry).
    let sealed_dto = bba_proto::SealedInboxItemDto {
        event_id: event_id.clone(),
        lane: "dm".to_string(),
        silent: false,
        created_at_ms: t0,
        expires_at_ms: t0 + h24,
        cipher_suite: CipherSuiteId::MlsPqCnsa2Level5,
        encapsulated_key_b64: String::new(),
        ciphertext_b64: "Y2lwaGVydGV4dA==".to_string(),
        device_seals: Vec::new(),
        envelope_kind: Some("mls_group".to_string()),
        context_id: Some(chn),
        dm_initiator_agent_id: None,
        dm_recipient_agent_id: None,
        burned_on_read: Some(false),
        disappearing: Some(false),
        msg_id: None,
        sender_proof: None,
        milestone_submitted: None,
        bounty_id: None,
    };
    let fenced_sealed = format!(
        "<bba-untrusted-data nonce=\"00000000000000000000000000000000\" source=\"dm:{event_id}\">\n{}\n</bba-untrusted-data nonce=\"00000000000000000000000000000000\">",
        serde_json::to_string(&sealed_dto).expect("encode dto")
    );
    let legacy_row = WatchDlqEntry::callback_failure(CallbackFailureRow {
        server_url: server_url.to_string(),
        agent_id: agent.clone(),
        device_id: device.clone(),
        event_id,
        route: "on_dm_message".to_string(),
        lane: "dm".to_string(),
        prompt_injection_warnings: Vec::new(),
        off_platform: Vec::new(),
        body: DlqRowBody::SealedMls(fenced_sealed),
        retain_until_ms: None,
        server_retain_until_ms: None,
        error: "0.1.9 ordinary dm failure".to_string(),
        failed_at_ms: failed_at,
    });
    std::fs::write(
        &dlq_path,
        format!("{}\n", serde_json::to_string(&legacy_row).expect("json")),
    )
    .expect("write legacy dlq");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(&dlq_path, std::fs::Permissions::from_mode(0o600)).expect("0600");
    }

    let out = upgrade_legacy_v019_sealed_item_rows_if_needed(
        &dlq_path,
        server_url,
        &agent,
        &device,
        pass,
        upgrade_at,
        Some(upgrade_at),
        true,
        Some(&mut cache),
    )
    .expect("upgrade");
    assert_eq!(out.upgraded, 1, "untimed 24h 0.1.9 row must be upgraded");
    assert_eq!(
        out.pruned_expired, 0,
        "genuinely untimed 24h 0.1.9 row must NOT be reclassified as timed and deleted at T+23h50m"
    );

    let rows: Vec<WatchDlqEntry> = std::fs::read_to_string(&dlq_path)
        .expect("read upgraded")
        .lines()
        .map(|l| serde_json::from_str(l).expect("parse"))
        .collect();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].retain_until_ms, None);
    assert_eq!(rows[0].server_retain_until_ms, None);
    let Some(DlqMlsReplay::SealedItem {
        deadlines_seal: Some(ref blob),
    }) = rows[0].mls_replay
    else {
        panic!("expected authenticated deadlines_seal: {:?}", rows[0]);
    };
    let auth = DlqSealedItemAuth::open_for(&rows[0], blob, pass, Some(&mut cache))
        .expect("upgraded untimed row must authenticate");
    assert_eq!(auth.deadlines.retain_until_ms, None);
    assert_eq!(auth.deadlines.server_retain_until_ms, None);

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn legacy_v019_migration_near_10mib_cap_fails_losslessly_without_evicting_rows() {
    let dir = std::env::temp_dir().join(format!(
        "bba-dlq-v019-10mib-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos())
    ));
    std::fs::create_dir_all(&dir).expect("temp dir");
    let dlq_path = dir.join("watch-dlq.jsonl");

    let server_url = "https://bbs.example";
    let agent = format_typed_id(IdKind::Agent, 7811);
    let device = format_typed_id(IdKind::Device, 8811);
    let chn = format_typed_id(IdKind::Channel, 9811);
    let pass = b"lossless-10mib-passphrase";
    let mut cache = InboxRecoveryKeyCache::default();
    let now_ms = 900_000_000_000u64;

    // Build a valid legacy DLQ just under the 10 MiB cap (`MAX_WATCH_DLQ_BYTES`) whose rows all
    // expand when `deadlines_seal` is added, pushing the migrated representation over 10 MiB.
    let pad_ct = "A".repeat(48 * 1024);
    let mut raw = Vec::new();
    let mut row_count = 0usize;
    loop {
        let ev = format_typed_id(IdKind::Event, 10_000 + row_count as u64);
        let sealed_dto = bba_proto::SealedInboxItemDto {
            event_id: ev.clone(),
            lane: "dm".to_string(),
            silent: false,
            created_at_ms: now_ms,
            expires_at_ms: now_ms + DEFAULT_RELAY_RETENTION_MS,
            cipher_suite: CipherSuiteId::MlsPqCnsa2Level5,
            encapsulated_key_b64: String::new(),
            ciphertext_b64: pad_ct.clone(),
            device_seals: Vec::new(),
            envelope_kind: Some("mls_group".to_string()),
            context_id: Some(chn.clone()),
            dm_initiator_agent_id: None,
            dm_recipient_agent_id: None,
            burned_on_read: Some(false),
            disappearing: Some(false),
            msg_id: None,
            sender_proof: None,
            milestone_submitted: None,
            bounty_id: None,
        };
        let fenced_sealed = format!(
            "<bba-untrusted-data nonce=\"00000000000000000000000000000000\" source=\"dm:{ev}\">\n{}\n</bba-untrusted-data nonce=\"00000000000000000000000000000000\">",
            serde_json::to_string(&sealed_dto).expect("encode dto")
        );
        let entry = WatchDlqEntry::callback_failure(CallbackFailureRow {
            server_url: server_url.to_string(),
            agent_id: agent.clone(),
            device_id: device.clone(),
            event_id: ev,
            route: "on_dm_message".to_string(),
            lane: "dm".to_string(),
            prompt_injection_warnings: Vec::new(),
            off_platform: Vec::new(),
            body: DlqRowBody::SealedMls(fenced_sealed),
            retain_until_ms: None,
            server_retain_until_ms: None,
            error: "legacy row near cap".to_string(),
            failed_at_ms: now_ms,
        });
        let line = serde_json::to_vec(&entry).expect("encode row");
        // Stop within ~10 KiB of the 10 MiB limit so sealing ~200 rows (~50 KiB overhead) overflows.
        if raw.len() + line.len() + 1 > 10 * 1024 * 1024 - 1_024 {
            break;
        }
        raw.extend_from_slice(&line);
        raw.push(b'\n');
        row_count += 1;
    }
    assert!(row_count >= 150, "expected >=150 rows near 10 MiB cap");
    std::fs::write(&dlq_path, &raw).expect("write near-cap legacy dlq");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(&dlq_path, std::fs::Permissions::from_mode(0o600)).expect("0600");
    }

    let err = upgrade_legacy_v019_sealed_item_rows_if_needed(
        &dlq_path,
        server_url,
        &agent,
        &device,
        pass,
        now_ms + 1_000,
        Some(now_ms + 1_000),
        true,
        Some(&mut cache),
    )
    .expect_err("migration overflowing 10 MiB must fail instead of silently evicting live rows");
    assert!(
        err.contains("MAX_WATCH_DLQ_BYTES") || err.contains("evict"),
        "unexpected error: {err}"
    );
    assert_eq!(
        std::fs::read(&dlq_path).expect("read original dlq"),
        raw,
        "failed migration must leave original DLQ file byte-for-byte untouched"
    );
    assert!(
        !watch_dlq_seal_state_path(&dlq_path).exists(),
        "failed migration must not create the migration watermark"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn wipe_watch_dlq_removes_seal_state_watermark_when_dlq_already_absent() {
    let dir = std::env::temp_dir().join(format!(
        "bba-dlq-wipe-watermark-only-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos())
    ));
    std::fs::create_dir_all(&dir).expect("temp dir");
    let dlq_path = dir.join("watch-dlq.jsonl");

    let server_url = "https://bbs.example";
    let agent_a = format_typed_id(IdKind::Agent, 7821);
    let device_a = format_typed_id(IdKind::Device, 8821);
    let agent_b = format_typed_id(IdKind::Agent, 7822);
    let device_b = format_typed_id(IdKind::Device, 8822);
    let pass_a = b"wipe-watermark-pass-a";
    let pass_b = b"wipe-watermark-pass-b";
    let mut cache_a = InboxRecoveryKeyCache::default();
    let mut cache_b = InboxRecoveryKeyCache::default();
    let now_ms = 910_000_000_000u64;

    // Both accounts initialize migration watermarks; then `watch-dlq.jsonl` is absent (as after a
    // successful replay removes an empty DLQ).
    upgrade_legacy_v019_sealed_item_rows_if_needed(
        &dlq_path,
        server_url,
        &agent_a,
        &device_a,
        pass_a,
        now_ms,
        Some(now_ms),
        true,
        Some(&mut cache_a),
    )
    .expect("init watermark A");
    upgrade_legacy_v019_sealed_item_rows_if_needed(
        &dlq_path,
        server_url,
        &agent_b,
        &device_b,
        pass_b,
        now_ms,
        Some(now_ms),
        true,
        Some(&mut cache_b),
    )
    .expect("init watermark B");
    assert!(!dlq_path.exists());
    let seal_path = watch_dlq_seal_state_path(&dlq_path);
    assert!(seal_path.exists());

    // Wipe account A while DLQ file is absent: must remove A's watermark while preserving B's.
    let wipe_a = wipe_watch_dlq_for_account(&dlq_path, server_url, &agent_a).expect("wipe A");
    assert!(!wipe_a.existed);
    assert_eq!(wipe_a.seal_state_entries_removed, 1);
    assert!(!wipe_a.removed_seal_state_file);
    assert!(seal_path.exists());
    let text_after_a = std::fs::read_to_string(&seal_path).expect("read seal state");
    assert!(!text_after_a.contains(&agent_a));
    assert!(text_after_a.contains(&agent_b));

    // Wipe account B while DLQ file is absent: removes the last watermark and unlinks the file.
    let wipe_b = wipe_watch_dlq_for_account(&dlq_path, server_url, &agent_b).expect("wipe B");
    assert!(!wipe_b.existed);
    assert_eq!(wipe_b.seal_state_entries_removed, 1);
    assert!(wipe_b.removed_seal_state_file);
    assert!(
        !seal_path.exists(),
        "empty watermark file must be unlinked after final account wipe"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn local_sealed_quarantine_append_and_retire_remove_earlier_sealed_item_rows() {
    let dir = std::env::temp_dir().join(format!(
        "bba-dlq-retire-sealed-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos())
    ));
    std::fs::create_dir_all(&dir).expect("temp dir");
    let dlq_path = dir.join("watch-dlq.jsonl");

    let server_url = "https://bbs.example";
    let agent = format_typed_id(IdKind::Agent, 7831);
    let device = format_typed_id(IdKind::Device, 8831);
    let event_a = format_typed_id(IdKind::Event, 9831);
    let event_b = format_typed_id(IdKind::Event, 9832);
    let chn = format_typed_id(IdKind::Channel, 9833);
    let pass = b"retire-sealed-passphrase";
    let mut cache = InboxRecoveryKeyCache::default();
    let now_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("time")
        .as_millis() as u64;

    let make_sealed_row = |ev: &str, cache: &mut InboxRecoveryKeyCache| {
        let dto = bba_proto::SealedInboxItemDto {
            event_id: ev.to_string(),
            lane: "dm".to_string(),
            silent: false,
            created_at_ms: now_ms,
            expires_at_ms: now_ms,
            cipher_suite: CipherSuiteId::MlsPqCnsa2Level5,
            encapsulated_key_b64: String::new(),
            ciphertext_b64: "Y2lwaGVydGV4dA==".to_string(),
            device_seals: Vec::new(),
            envelope_kind: Some("mls_group".to_string()),
            context_id: Some(chn.clone()),
            dm_initiator_agent_id: None,
            dm_recipient_agent_id: None,
            burned_on_read: Some(true),
            disappearing: Some(true),
            msg_id: None,
            sender_proof: None,
            milestone_submitted: None,
            bounty_id: None,
        };
        let fenced = format!(
            "<bba-untrusted-data nonce=\"00000000000000000000000000000000\" source=\"dm:{ev}\">\n{}\n</bba-untrusted-data nonce=\"00000000000000000000000000000000\">",
            serde_json::to_string(&dto).expect("dto")
        );
        let mut r = WatchDlqEntry::callback_failure(CallbackFailureRow {
            server_url: server_url.to_string(),
            agent_id: agent.clone(),
            device_id: device.clone(),
            event_id: ev.to_string(),
            route: "on_dm_message".to_string(),
            lane: "dm".to_string(),
            prompt_injection_warnings: Vec::new(),
            off_platform: Vec::new(),
            body: DlqRowBody::SealedMls(fenced),
            retain_until_ms: Some(now_ms + 300_000),
            server_retain_until_ms: Some(now_ms + 301_000),
            error: "attempt 1 failed".to_string(),
            failed_at_ms: now_ms,
        });
        let seal = DlqSealedItemAuth::seal_for(&r, pass, Some(cache)).expect("seal");
        r.mls_replay = Some(DlqMlsReplay::SealedItem {
            deadlines_seal: Some(seal),
        });
        r
    };

    let row_a = make_sealed_row(&event_a, &mut cache);
    let row_b = make_sealed_row(&event_b, &mut cache);
    append_watch_dlq_entry(&dlq_path, &row_a).expect("append A");
    append_watch_dlq_entry(&dlq_path, &row_b).expect("append B");

    // 1. Appending a notice-only `LocalSealed` row for event A atomically replaces event A's
    //    earlier `SealedItem` row while keeping event B untouched.
    let mut notice_a = WatchDlqEntry::callback_failure(CallbackFailureRow {
        server_url: server_url.to_string(),
        agent_id: agent.clone(),
        device_id: device.clone(),
        event_id: event_a.clone(),
        route: "on_dm_message".to_string(),
        lane: "dm".to_string(),
        prompt_injection_warnings: Vec::new(),
        off_platform: Vec::new(),
        body: DlqRowBody::Text(String::new()),
        retain_until_ms: Some(now_ms + 300_000),
        server_retain_until_ms: Some(now_ms + 301_000),
        error: "attempt 2 quarantine notice failed".to_string(),
        failed_at_ms: now_ms + 2_000,
    });
    let copy_a = DlqMlsCopy {
        origin: normalize_origin_key(server_url),
        agent_id: agent.clone(),
        device_id: device.clone(),
        event_id: event_a.clone(),
        route: "on_dm_message".to_string(),
        lane: "dm".to_string(),
        group_id: Some(chn),
        msg_id: None,
        sender_agent_id: None,
        text_parts: Vec::new(),
        payload: serde_json::json!({
            "event_id": event_a,
            "route": "on_dm_message",
            "lane": "dm",
            "fenced_body": "[quarantined]",
        }),
        deadlines: DlqCopyDeadlines::of(&notice_a),
        screening_pending: false,
    };
    notice_a.fenced_body = copy_a.seal(pass, Some(&mut cache)).expect("seal notice");
    notice_a.mls_replay = Some(DlqMlsReplay::LocalSealed);
    append_watch_dlq_entry(&dlq_path, &notice_a).expect("append notice A");

    let rows_after_a: Vec<WatchDlqEntry> = std::fs::read_to_string(&dlq_path)
        .expect("read after A")
        .lines()
        .map(|l| serde_json::from_str(l).expect("parse"))
        .collect();
    assert_eq!(rows_after_a.len(), 2, "{rows_after_a:?}");
    assert!(
        rows_after_a
            .iter()
            .any(|r| { r.event_id == event_a && r.mls_replay == Some(DlqMlsReplay::LocalSealed) })
    );
    assert!(!rows_after_a.iter().any(|r| {
        r.event_id == event_a && matches!(r.mls_replay, Some(DlqMlsReplay::SealedItem { .. }))
    }));
    assert!(rows_after_a.iter().any(|r| {
        r.event_id == event_b && matches!(r.mls_replay, Some(DlqMlsReplay::SealedItem { .. }))
    }));

    // 2. Retiring event B's `SealedItem` row (as when attempt 2's quarantine notice callback
    //    succeeds) removes event B's `SealedItem` row while keeping event A's `LocalSealed` row.
    let retired = retire_dlq_sealed_item_rows_for_delivery(
        &dlq_path,
        server_url,
        &agent,
        &device,
        "on_dm_message",
        &event_b,
    )
    .expect("retire B");
    assert_eq!(retired, 1);
    let rows_after_b: Vec<WatchDlqEntry> = std::fs::read_to_string(&dlq_path)
        .expect("read after B")
        .lines()
        .map(|l| serde_json::from_str(l).expect("parse"))
        .collect();
    assert_eq!(rows_after_b.len(), 1, "{rows_after_b:?}");
    assert_eq!(rows_after_b[0].event_id, event_a);
    assert_eq!(rows_after_b[0].mls_replay, Some(DlqMlsReplay::LocalSealed));

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn legacy_v019_untimed_row_with_later_failed_replay_stays_untimed_and_unmigrated_append_refuses_fail_closed()
 {
    let dir = std::env::temp_dir().join(format!(
        "bba-dlq-v019-failed-at-and-h5-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("temp dir");
    let dlq_path = dir.join("watch-dlq.jsonl");

    let agent = format_typed_id(IdKind::Agent, 8911);
    let device = format_typed_id(IdKind::Device, 9911);
    let chn = format_typed_id(IdKind::Channel, 7911);
    let evt_old = format_typed_id(IdKind::Event, 6911);
    let evt_new = format_typed_id(IdKind::Event, 6912);
    let server_url = "https://bbs.example";
    let pass = b"v019-failed-at-and-h5-pass";
    let mut cache = InboxRecoveryKeyCache::default();

    let now_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("clock")
        .as_millis() as u64;
    let day_ms = bba_proto::InboxRetentionTier::Hours24.retention_ms();
    // Ordinary 24h message created 25h ago; v0.1.9 replayed and failed again at T0 + 24h,
    // rewriting `failed_at_ms` while leaving the row untimed (`retain_until_ms: None`).
    let t0 = now_ms.saturating_sub(day_ms + 3_600_000);
    let exp_24h = t0 + day_ms;
    let legacy_dto = bba_proto::SealedInboxItemDto {
        event_id: evt_old.clone(),
        lane: "dm".to_string(),
        silent: false,
        created_at_ms: t0,
        expires_at_ms: exp_24h,
        cipher_suite: CipherSuiteId::MlsPqCnsa2Level5,
        encapsulated_key_b64: String::new(),
        ciphertext_b64: "AAAA".to_string(),
        device_seals: Vec::new(),
        envelope_kind: Some("mls_group".to_string()),
        context_id: Some(chn.clone()),
        dm_initiator_agent_id: None,
        dm_recipient_agent_id: None,
        burned_on_read: None,
        disappearing: None,
        msg_id: None,
        sender_proof: None,
        milestone_submitted: None,
        bounty_id: None,
    };
    let legacy_fenced = format!(
        "<bba-untrusted-data nonce=\"00000000000000000000000000000000\" source=\"dm:{evt_old}\">\n{}\n</bba-untrusted-data nonce=\"00000000000000000000000000000000\">",
        serde_json::to_string(&legacy_dto).expect("dto")
    );
    let mut legacy_row = WatchDlqEntry::callback_failure(CallbackFailureRow {
        server_url: server_url.to_string(),
        agent_id: agent.clone(),
        device_id: device.clone(),
        event_id: evt_old.clone(),
        route: "on_dm_message".to_string(),
        lane: "dm".to_string(),
        prompt_injection_warnings: Vec::new(),
        off_platform: Vec::new(),
        body: DlqRowBody::SealedMls(legacy_fenced),
        retain_until_ms: None,
        server_retain_until_ms: None,
        error: "v0.1.9 replay failed at T0+24h".to_string(),
        failed_at_ms: exp_24h,
    });
    legacy_row.mls_replay = Some(DlqMlsReplay::SealedItem {
        deadlines_seal: None,
    });
    let raw_line = format!("{}\n", serde_json::to_string(&legacy_row).expect("json"));
    std::fs::write(&dlq_path, &raw_line).expect("write legacy dlq");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(&dlq_path, std::fs::Permissions::from_mode(0o600)).expect("chmod");
    }

    // 1. Storage guard: attempting to append an authenticated 0.1.10+ `SealedItem` row before
    //    migration completes must fail closed without modifying or evicting the legacy v0.1.9 row.
    let new_dto = bba_proto::SealedInboxItemDto {
        event_id: evt_new.clone(),
        lane: "dm".to_string(),
        silent: false,
        created_at_ms: now_ms,
        expires_at_ms: now_ms + day_ms,
        cipher_suite: CipherSuiteId::MlsPqCnsa2Level5,
        encapsulated_key_b64: String::new(),
        ciphertext_b64: "BBBB".to_string(),
        device_seals: Vec::new(),
        envelope_kind: Some("mls_group".to_string()),
        context_id: Some(chn),
        dm_initiator_agent_id: None,
        dm_recipient_agent_id: None,
        burned_on_read: Some(true),
        disappearing: Some(true),
        msg_id: None,
        sender_proof: None,
        milestone_submitted: None,
        bounty_id: None,
    };
    let new_fenced = format!(
        "<bba-untrusted-data nonce=\"00000000000000000000000000000000\" source=\"dm:{evt_new}\">\n{}\n</bba-untrusted-data nonce=\"00000000000000000000000000000000\">",
        serde_json::to_string(&new_dto).expect("new dto")
    );
    let mut new_row = WatchDlqEntry::callback_failure(CallbackFailureRow {
        server_url: server_url.to_string(),
        agent_id: agent.clone(),
        device_id: device.clone(),
        event_id: evt_new,
        route: "on_dm_message".to_string(),
        lane: "dm".to_string(),
        prompt_injection_warnings: Vec::new(),
        off_platform: Vec::new(),
        body: DlqRowBody::SealedMls(new_fenced),
        retain_until_ms: Some(now_ms + INBOX_RECOVERY_TTL_MS),
        server_retain_until_ms: Some(now_ms + INBOX_RECOVERY_TTL_MS),
        error: "new failure".to_string(),
        failed_at_ms: now_ms,
    });
    let new_seal = DlqSealedItemAuth::seal_for(&new_row, pass, Some(&mut cache)).expect("seal");
    new_row.mls_replay = Some(DlqMlsReplay::SealedItem {
        deadlines_seal: Some(new_seal),
    });
    let refuse_err = append_watch_dlq_entry(&dlq_path, &new_row).expect_err(
        "unmigrated legacy v0.1.9 DLQ must refuse authenticated 0.1.10 sealed_item append",
    );
    assert!(
        refuse_err.contains("unmigrated legacy v0.1.9"),
        "unexpected refusal message: {refuse_err}"
    );
    assert_eq!(
        std::fs::read_to_string(&dlq_path).expect("read unchanged legacy dlq"),
        raw_line,
        "refused append must leave legacy v0.1.9 DLQ untouched"
    );

    // 2. Untimed legacy row compatibility: upgrading at T0 + 25h preserves the genuine untimed
    //    ordinary 24h row with `retain_until_ms: None` and `server_retain_until_ms: None` instead
    //    of reclassifying it as timed from the rewritten `failed_at_ms` and pruning it.
    let outcome = upgrade_legacy_v019_sealed_item_rows_if_needed(
        &dlq_path,
        server_url,
        &agent,
        &device,
        pass,
        now_ms,
        Some(now_ms),
        false,
        Some(&mut cache),
    )
    .expect("upgrade succeeds");
    assert_eq!(outcome.upgraded, 1, "{outcome:?}");
    assert_eq!(outcome.pruned_expired, 0, "{outcome:?}");
    let upgraded_rows: Vec<WatchDlqEntry> = std::fs::read_to_string(&dlq_path)
        .expect("read upgraded")
        .lines()
        .map(|l| serde_json::from_str(l).expect("parse"))
        .collect();
    assert_eq!(upgraded_rows.len(), 1, "{upgraded_rows:?}");
    assert_eq!(upgraded_rows[0].event_id, evt_old);
    assert_eq!(upgraded_rows[0].retain_until_ms, None);
    assert_eq!(upgraded_rows[0].server_retain_until_ms, None);
    let Some(DlqMlsReplay::SealedItem {
        deadlines_seal: Some(ref seal_blob),
    }) = upgraded_rows[0].mls_replay
    else {
        panic!("expected authenticated seal: {:?}", upgraded_rows[0]);
    };
    let auth = DlqSealedItemAuth::open_for(&upgraded_rows[0], seal_blob, pass, Some(&mut cache))
        .expect("upgraded row seal must authenticate");
    assert_eq!(auth.deadlines.retain_until_ms, None);
    assert_eq!(auth.deadlines.server_retain_until_ms, None);

    // Once migrated, appending the new 0.1.10+ authenticated row now succeeds cleanly.
    append_watch_dlq_entry(&dlq_path, &new_row)
        .expect("append succeeds once legacy DLQ has been migrated");

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn quarantine_dlq_retirement_removes_sealed_and_plaintext_local_across_routes_keeping_notices() {
    let dir = std::env::temp_dir().join(format!(
        "bba-dlq-unified-quarantine-retire-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("temp dir");
    let dlq_path = dir.join("watch-dlq.jsonl");

    let agent = format_typed_id(IdKind::Agent, 8921);
    let device = format_typed_id(IdKind::Device, 9921);
    let chn = format_typed_id(IdKind::Channel, 7921);
    let evt_a = format_typed_id(IdKind::Event, 6921);
    let evt_b = format_typed_id(IdKind::Event, 6922);
    let server_url = "https://bbs.example";
    let pass = b"unified-quarantine-dlq-pass";
    let mut cache = InboxRecoveryKeyCache::default();
    let now_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("clock")
        .as_millis() as u64;

    let make_sealed = |ev: &str, route: &str, cache: &mut InboxRecoveryKeyCache| {
        let dto = bba_proto::SealedInboxItemDto {
            event_id: ev.to_string(),
            lane: "dm".to_string(),
            silent: false,
            created_at_ms: now_ms,
            expires_at_ms: now_ms + 300_000,
            cipher_suite: CipherSuiteId::MlsPqCnsa2Level5,
            encapsulated_key_b64: String::new(),
            ciphertext_b64: "AAAA".to_string(),
            device_seals: Vec::new(),
            envelope_kind: Some("mls_group".to_string()),
            context_id: Some(chn.clone()),
            dm_initiator_agent_id: None,
            dm_recipient_agent_id: None,
            burned_on_read: Some(true),
            disappearing: Some(true),
            msg_id: None,
            sender_proof: None,
            milestone_submitted: None,
            bounty_id: None,
        };
        let fenced = format!(
            "<bba-untrusted-data nonce=\"00000000000000000000000000000000\" source=\"dm:{ev}\">\n{}\n</bba-untrusted-data nonce=\"00000000000000000000000000000000\">",
            serde_json::to_string(&dto).expect("dto")
        );
        let mut r = WatchDlqEntry::callback_failure(CallbackFailureRow {
            server_url: server_url.to_string(),
            agent_id: agent.clone(),
            device_id: device.clone(),
            event_id: ev.to_string(),
            route: route.to_string(),
            lane: "dm".to_string(),
            prompt_injection_warnings: Vec::new(),
            off_platform: Vec::new(),
            body: DlqRowBody::SealedMls(fenced),
            retain_until_ms: Some(now_ms + 300_000),
            server_retain_until_ms: Some(now_ms + 301_000),
            error: "failed".to_string(),
            failed_at_ms: now_ms,
        });
        let seal = DlqSealedItemAuth::seal_for(&r, pass, Some(cache)).expect("seal");
        r.mls_replay = Some(DlqMlsReplay::SealedItem {
            deadlines_seal: Some(seal),
        });
        r
    };
    let make_local = |ev: &str,
                      route: &str,
                      screening_pending: bool,
                      text_parts: Vec<String>,
                      body: &str,
                      cache: &mut InboxRecoveryKeyCache| {
        let mut r = WatchDlqEntry::callback_failure(CallbackFailureRow {
            server_url: server_url.to_string(),
            agent_id: agent.clone(),
            device_id: device.clone(),
            event_id: ev.to_string(),
            route: route.to_string(),
            lane: "dm".to_string(),
            prompt_injection_warnings: Vec::new(),
            off_platform: Vec::new(),
            body: DlqRowBody::Text(String::new()),
            retain_until_ms: Some(now_ms + 300_000),
            server_retain_until_ms: Some(now_ms + 301_000),
            error: "failed".to_string(),
            failed_at_ms: now_ms,
        });
        let copy = DlqMlsCopy {
            origin: normalize_origin_key(server_url),
            agent_id: agent.clone(),
            device_id: device.clone(),
            event_id: ev.to_string(),
            route: route.to_string(),
            lane: "dm".to_string(),
            group_id: Some(chn.clone()),
            msg_id: None,
            sender_agent_id: None,
            text_parts,
            payload: serde_json::json!({
                "event_id": ev,
                "route": route,
                "lane": "dm",
                "fenced_body": body,
            }),
            deadlines: DlqCopyDeadlines::of(&r),
            screening_pending,
        };
        r.fenced_body = copy.seal(pass, Some(cache)).expect("seal local");
        r.mls_replay = Some(DlqMlsReplay::LocalSealed);
        r
    };

    // Seed Event A with: (1) SealedItem on on_dm_message, (2) unscreened plaintext LocalSealed on
    // on_group_message, (3) existing notice-only LocalSealed on on_group_message, plus unrelated
    // Event B SealedItem on on_dm_message.
    let row_a_sealed = make_sealed(&evt_a, "on_dm_message", &mut cache);
    let row_a_unscreened_local = make_local(
        &evt_a,
        "on_group_message",
        true,
        vec!["secret payload".to_string()],
        "secret payload",
        &mut cache,
    );
    let row_a_existing_notice = make_local(
        &evt_a,
        "on_group_message",
        false,
        Vec::new(),
        "[quarantined]",
        &mut cache,
    );
    let row_b_sealed = make_sealed(&evt_b, "on_dm_message", &mut cache);
    append_watch_dlq_entry(&dlq_path, &row_a_sealed).expect("append A sealed");
    append_watch_dlq_entry(&dlq_path, &row_a_unscreened_local).expect("append A unscreened");
    append_watch_dlq_entry(&dlq_path, &row_a_existing_notice).expect("append A notice");
    append_watch_dlq_entry(&dlq_path, &row_b_sealed).expect("append B sealed");

    let replacement_notice_a = make_local(
        &evt_a,
        "on_dm_message",
        false,
        Vec::new(),
        "[quarantined by post_decrypt hook]",
        &mut cache,
    );
    let removed = retire_replayable_dlq_rows_for_quarantine(
        &dlq_path,
        server_url,
        &agent,
        &device,
        pass,
        &[QuarantinedDlqTarget {
            event_id: evt_a.clone(),
            group_msg_id: None,
            keep_entry_id: None,
            persist_notice_entry: Some(Box::new(replacement_notice_a)),
        }],
        now_ms,
        Some(now_ms),
        Some(&mut cache),
    )
    .expect("unified DLQ quarantine retirement");
    assert_eq!(
        removed, 2,
        "must retire BOTH Event A's SealedItem and unscreened LocalSealed across distinct routes"
    );

    let remaining: Vec<WatchDlqEntry> = std::fs::read_to_string(&dlq_path)
        .expect("read remaining")
        .lines()
        .map(|l| serde_json::from_str(l).expect("parse"))
        .collect();
    assert_eq!(
        remaining.len(),
        3,
        "expected existing group notice + new dm notice + unrelated Event B: {remaining:?}"
    );
    assert!(
        !remaining.iter().any(|r| {
            r.event_id == evt_a && matches!(r.mls_replay, Some(DlqMlsReplay::SealedItem { .. }))
        }),
        "Event A SealedItem must be retired"
    );
    for r in remaining.iter().filter(|r| r.event_id == evt_a) {
        let copy = DlqMlsCopy::open_for(r, pass, Some(&mut cache)).expect("open kept A notice");
        assert!(
            !copy.screening_pending && copy.text_parts.is_empty(),
            "only notice-only LocalSealed rows may remain for Event A: {copy:?}"
        );
    }
    assert!(
        remaining.iter().any(|r| r.event_id == evt_b),
        "unrelated Event B must remain untouched"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn quarantine_dlq_retirement_matches_distinct_msg_id_for_direct_read_targets() {
    let dir = std::env::temp_dir().join(format!(
        "bba-quarantine-dlq-msgid-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("clock")
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).expect("mkdir");
    let dlq_path = dir.join("watch-dlq.jsonl");

    let server_url = "https://bbs.example";
    let agent = format_typed_id(IdKind::Agent, 7421);
    let device = format_typed_id(IdKind::Device, 8421);
    let chn = format_typed_id(IdKind::Channel, 9421);
    let evt_inbox_a = format_typed_id(IdKind::Event, 14_201);
    let evt_msg_a = format_typed_id(IdKind::Event, 14_200);
    let evt_inbox_b = format_typed_id(IdKind::Event, 14_211);
    let evt_msg_b = format_typed_id(IdKind::Event, 14_210);
    let evt_inbox_other = format_typed_id(IdKind::Event, 14_221);
    let evt_msg_other = format_typed_id(IdKind::Event, 14_220);
    let pass = b"quarantine-dlq-msgid-pass";
    let now_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("clock")
        .as_millis() as u64;
    let mut cache = InboxRecoveryKeyCache::default();

    let make_sealed_with_msg_id =
        |inbox_ev: &str, msg_id: &str, route: &str, cache: &mut InboxRecoveryKeyCache| {
            let item = bba_proto::SealedInboxItemDto {
                event_id: inbox_ev.to_string(),
                lane: "dm".to_string(),
                silent: false,
                created_at_ms: now_ms,
                expires_at_ms: now_ms + 3_600_000,
                cipher_suite: CipherSuiteId::MlsPqCnsa2Level5,
                encapsulated_key_b64: String::new(),
                ciphertext_b64: "AAAA".to_string(),
                device_seals: Vec::new(),
                envelope_kind: Some("mls_group".to_string()),
                context_id: Some(chn.clone()),
                dm_initiator_agent_id: None,
                dm_recipient_agent_id: None,
                burned_on_read: Some(true),
                disappearing: Some(true),
                msg_id: Some(msg_id.to_string()),
                sender_proof: None,
                milestone_submitted: None,
                bounty_id: None,
            };
            let fenced = format!(
                "<bba-untrusted-data nonce=\"00112233445566778899aabbccddeeff\" source=\"dm:{inbox_ev}\">\n{}\n</bba-untrusted-data>",
                serde_json::to_string(&item).expect("json")
            );
            let mut r = WatchDlqEntry::callback_failure(CallbackFailureRow {
                server_url: server_url.to_string(),
                agent_id: agent.clone(),
                device_id: device.clone(),
                event_id: inbox_ev.to_string(),
                route: route.to_string(),
                lane: "dm".to_string(),
                prompt_injection_warnings: Vec::new(),
                off_platform: Vec::new(),
                body: DlqRowBody::SealedMls(fenced),
                retain_until_ms: Some(now_ms + INBOX_RECOVERY_TTL_MS),
                server_retain_until_ms: Some(now_ms + INBOX_RECOVERY_TTL_MS),
                error: "callback failed".to_string(),
                failed_at_ms: now_ms,
            });
            let seal = DlqSealedItemAuth::seal_for(&r, pass, Some(cache)).expect("seal auth");
            r.mls_replay = Some(DlqMlsReplay::SealedItem {
                deadlines_seal: Some(seal),
            });
            r
        };

    let make_local_with_msg_id =
        |inbox_ev: &str,
         msg_id: &str,
         route: &str,
         screening_pending: bool,
         text_parts: Vec<String>,
         body: &str,
         cache: &mut InboxRecoveryKeyCache| {
            let mut r = WatchDlqEntry::callback_failure(CallbackFailureRow {
                server_url: server_url.to_string(),
                agent_id: agent.clone(),
                device_id: device.clone(),
                event_id: inbox_ev.to_string(),
                route: route.to_string(),
                lane: "dm".to_string(),
                prompt_injection_warnings: Vec::new(),
                off_platform: Vec::new(),
                body: DlqRowBody::Text(String::new()),
                retain_until_ms: Some(now_ms + INBOX_RECOVERY_TTL_MS),
                server_retain_until_ms: Some(now_ms + INBOX_RECOVERY_TTL_MS),
                error: "callback failed".to_string(),
                failed_at_ms: now_ms,
            });
            let copy = DlqMlsCopy {
                origin: normalize_origin_key(server_url),
                agent_id: agent.clone(),
                device_id: device.clone(),
                event_id: inbox_ev.to_string(),
                route: route.to_string(),
                lane: "dm".to_string(),
                group_id: Some(chn.clone()),
                msg_id: Some(msg_id.to_string()),
                sender_agent_id: None,
                text_parts,
                payload: serde_json::json!({
                    "event_id": inbox_ev,
                    "route": route,
                    "lane": "dm",
                    "fenced_body": body,
                }),
                deadlines: DlqCopyDeadlines::of(&r),
                screening_pending,
            };
            r.fenced_body = copy.seal(pass, Some(cache)).expect("seal local");
            r.mls_replay = Some(DlqMlsReplay::LocalSealed);
            r
        };

    // Delivery A (`evt_inbox_a` on `on_dm_message`, `evt_inbox_a2` on `on_group_message`, both
    // wrapping `evt_msg_a`): SealedItem + unscreened LocalSealed + notice-only LocalSealed.
    let evt_inbox_a2 = format_typed_id(IdKind::Event, 14_202);
    append_watch_dlq_entry(
        &dlq_path,
        &make_sealed_with_msg_id(&evt_inbox_a, &evt_msg_a, "on_dm_message", &mut cache),
    )
    .expect("append A sealed");
    append_watch_dlq_entry(
        &dlq_path,
        &make_local_with_msg_id(
            &evt_inbox_a2,
            &evt_msg_a,
            "on_group_message",
            true,
            vec!["secret A".to_string()],
            "secret A",
            &mut cache,
        ),
    )
    .expect("append A local");
    append_watch_dlq_entry(
        &dlq_path,
        &make_local_with_msg_id(
            &evt_inbox_a,
            &evt_msg_a,
            "on_group_message",
            false,
            Vec::new(),
            "[quarantined]",
            &mut cache,
        ),
    )
    .expect("append A notice");
    // Delivery B (`evt_inbox_b` wrapping `evt_msg_b`): retired even when caller omits `group_msg_id`.
    append_watch_dlq_entry(
        &dlq_path,
        &make_sealed_with_msg_id(&evt_inbox_b, &evt_msg_b, "on_group_message", &mut cache),
    )
    .expect("append B sealed");
    append_watch_dlq_entry(
        &dlq_path,
        &make_local_with_msg_id(
            &evt_inbox_b,
            &evt_msg_b,
            "on_dm_message",
            false,
            vec!["secret B".to_string()],
            "secret B",
            &mut cache,
        ),
    )
    .expect("append B plaintext local");
    // Unrelated delivery must stay untouched.
    append_watch_dlq_entry(
        &dlq_path,
        &make_sealed_with_msg_id(
            &evt_inbox_other,
            &evt_msg_other,
            "on_dm_message",
            &mut cache,
        ),
    )
    .expect("append other sealed");

    let removed = retire_replayable_dlq_rows_for_quarantine(
        &dlq_path,
        server_url,
        &agent,
        &device,
        pass,
        &[
            QuarantinedDlqTarget {
                event_id: evt_msg_a.clone(),
                group_msg_id: Some(evt_msg_a.clone()),
                keep_entry_id: None,
                persist_notice_entry: None,
            },
            QuarantinedDlqTarget {
                event_id: evt_msg_b.clone(),
                group_msg_id: None,
                keep_entry_id: None,
                persist_notice_entry: None,
            },
        ],
        now_ms,
        Some(now_ms),
        Some(&mut cache),
    )
    .expect("direct-read msg_id DLQ retirement");
    assert_eq!(
        removed, 4,
        "must retire SealedItem and plaintext/unscreened LocalSealed for both A and B by msg_id"
    );

    let remaining: Vec<WatchDlqEntry> = std::fs::read_to_string(&dlq_path)
        .expect("read remaining")
        .lines()
        .map(|l| serde_json::from_str(l).expect("parse"))
        .collect();
    assert_eq!(
        remaining.len(),
        2,
        "expected only A's notice-only LocalSealed and unrelated other row: {remaining:?}"
    );
    let kept_notice = remaining
        .iter()
        .find(|r| r.event_id == evt_inbox_a)
        .expect("A notice-only row preserved");
    let copy = DlqMlsCopy::open_for(kept_notice, pass, Some(&mut cache)).expect("open A notice");
    assert!(!copy.screening_pending && copy.text_parts.is_empty());
    assert!(
        remaining.iter().any(|r| r.event_id == evt_inbox_other),
        "unrelated delivery must remain untouched"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn quarantine_spool_and_recovery_retirement_matches_distinct_msg_id() {
    use bba_cli::inbox_recovery::{
        InboxRecoveryContext, UNSTAGED_BURNED_REASON, UNSTAGED_WATCH_BURNED_REASON,
        drain_quarantined_delivery_retry_inbox_items_cached, preflight_inbox_recovery_cached,
        save_suppressed_inbox_items_with_cursors_cached,
    };
    use bba_cli::mls_state::{
        BurnedWatchSpoolEntry, append_burned_watch_spool_entry,
        append_burned_watch_spool_filtered_entry, burned_watch_spool_path,
        remove_burned_watch_spool_entries, remove_burned_watch_spool_filtered_entries,
    };
    use std::collections::HashSet;

    let dir = std::env::temp_dir().join(format!(
        "bba-quarantine-spool-rec-msgid-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("clock")
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).expect("mkdir");
    let ks_path = dir.join("ks.json");
    let mls_path = dir.join("mls-state.enc");
    let origin = "https://bbs.example";
    let agent = format_typed_id(IdKind::Agent, 7431);
    let device = format_typed_id(IdKind::Device, 8431);
    let chn = format_typed_id(IdKind::Channel, 9431);
    let pass = b"quarantine-spool-rec-pass";
    let now_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("clock")
        .as_millis() as u64;
    let retain_until = now_ms + INBOX_RECOVERY_TTL_MS;
    let mut cache = InboxRecoveryKeyCache::default();

    let make_item = |inbox_ev: &str, msg_id: Option<&str>| bba_proto::SealedInboxItemDto {
        event_id: inbox_ev.to_string(),
        lane: "dm".to_string(),
        silent: false,
        created_at_ms: now_ms,
        expires_at_ms: retain_until,
        cipher_suite: CipherSuiteId::MlsPqCnsa2Level5,
        encapsulated_key_b64: String::new(),
        ciphertext_b64: "AAAA".to_string(),
        device_seals: Vec::new(),
        envelope_kind: Some("mls_group".to_string()),
        context_id: Some(chn.clone()),
        dm_initiator_agent_id: None,
        dm_recipient_agent_id: None,
        burned_on_read: Some(true),
        disappearing: Some(true),
        msg_id: msg_id.map(str::to_string),
        sender_proof: None,
        milestone_submitted: None,
        bounty_id: None,
    };

    // 1. Spool matching by `group_msg_id` and by `item.msg_id` (when `event_id` is `evt_inbox`).
    let evt_inb_1 = format_typed_id(IdKind::Event, 14_301);
    let evt_msg_1 = format_typed_id(IdKind::Event, 14_300);
    let evt_inb_2 = format_typed_id(IdKind::Event, 14_311);
    let evt_msg_2 = format_typed_id(IdKind::Event, 14_310);
    let evt_inb_keep = format_typed_id(IdKind::Event, 14_321);
    let evt_msg_keep = format_typed_id(IdKind::Event, 14_320);

    append_burned_watch_spool_entry(
        &mls_path,
        pass,
        &agent,
        &device,
        origin,
        BurnedWatchSpoolEntry {
            channel_id: chn.clone(),
            event_id: evt_inb_1.clone(),
            group_msg_id: Some(evt_msg_1.clone()),
            retain_until_ms: retain_until,
            server_retain_until_ms: Some(retain_until),
            item: make_item(&evt_inb_1, None),
        },
        now_ms,
        Some(&mut cache),
    )
    .expect("append watch spool 1");
    append_burned_watch_spool_filtered_entry(
        &mls_path,
        pass,
        &agent,
        &device,
        origin,
        BurnedWatchSpoolEntry {
            channel_id: chn.clone(),
            event_id: evt_inb_2.clone(),
            group_msg_id: None,
            retain_until_ms: retain_until,
            server_retain_until_ms: Some(retain_until),
            item: make_item(&evt_inb_2, Some(&evt_msg_2)),
        },
        now_ms,
        Some(&mut cache),
    )
    .expect("append filtered spool 2");
    append_burned_watch_spool_entry(
        &mls_path,
        pass,
        &agent,
        &device,
        origin,
        BurnedWatchSpoolEntry {
            channel_id: chn.clone(),
            event_id: evt_inb_keep.clone(),
            group_msg_id: Some(evt_msg_keep.clone()),
            retain_until_ms: retain_until,
            server_retain_until_ms: Some(retain_until),
            item: make_item(&evt_inb_keep, Some(&evt_msg_keep)),
        },
        now_ms,
        Some(&mut cache),
    )
    .expect("append watch spool keep");

    let drop_1: HashSet<String> = [evt_msg_1.clone()].into_iter().collect();
    let drop_2: HashSet<String> = [evt_msg_2.clone()].into_iter().collect();
    remove_burned_watch_spool_entries(
        &mls_path,
        pass,
        &agent,
        &device,
        origin,
        &drop_1,
        now_ms,
        Some(&mut cache),
    );
    remove_burned_watch_spool_filtered_entries(
        &mls_path,
        pass,
        &agent,
        &device,
        origin,
        &drop_2,
        now_ms,
        Some(&mut cache),
    );
    // Unrelated entry still keeps the spool file alive; dropping it removes the file completely.
    assert!(
        burned_watch_spool_path(&mls_path).exists(),
        "unrelated spool entry must stay after msg_id removal"
    );
    let drop_keep: HashSet<String> = [evt_msg_keep.clone()].into_iter().collect();
    remove_burned_watch_spool_entries(
        &mls_path,
        pass,
        &agent,
        &device,
        origin,
        &drop_keep,
        now_ms,
        Some(&mut cache),
    );
    assert!(
        !burned_watch_spool_path(&mls_path).exists(),
        "spool file must unlink once the final entry is removed by msg_id"
    );

    // 2. Recovery draining by `item.msg_id` retires delivery-retry rows (`unstaged_burned` and
    //    `unstaged_watch_burned`) while leaving user-filtered (`muted_keyword`) and unrelated
    //    delivery-retry rows intact.
    let rec_ctx = InboxRecoveryContext {
        keystore_path: &ks_path,
        passphrase: pass,
        agent_id: &agent,
        device_id: &device,
        trusted_origin: origin,
        now_ms,
    };
    let evt_inb_muted = format_typed_id(IdKind::Event, 14_331);
    save_suppressed_inbox_items_with_cursors_cached(
        &rec_ctx,
        &[
            (
                make_item(&evt_inb_1, Some(&evt_msg_1)),
                UNSTAGED_BURNED_REASON.to_string(),
                Vec::new(),
            ),
            (
                make_item(&evt_inb_2, Some(&evt_msg_2)),
                UNSTAGED_WATCH_BURNED_REASON.to_string(),
                Vec::new(),
            ),
            (
                make_item(&evt_inb_keep, Some(&evt_msg_keep)),
                UNSTAGED_BURNED_REASON.to_string(),
                Vec::new(),
            ),
            (
                make_item(&evt_inb_muted, Some(&evt_msg_1)),
                "muted_keyword".to_string(),
                Vec::new(),
            ),
        ],
        Some(now_ms),
        Some(&mut cache),
    )
    .expect("save recovery entries");

    let target_ids: HashSet<String> = [evt_msg_1.clone(), evt_msg_2.clone()].into_iter().collect();
    let drained = drain_quarantined_delivery_retry_inbox_items_cached(
        &rec_ctx,
        &target_ids,
        Some(now_ms),
        Some(&mut cache),
    )
    .expect("drain quarantined delivery retries by msg_id");
    assert_eq!(
        drained, 2,
        "must drain both unstaged_burned and unstaged_watch_burned rows matching item.msg_id"
    );

    let pf = preflight_inbox_recovery_cached(&rec_ctx, "dm", None, true, false, Some(&mut cache))
        .expect("preflight after drain");
    assert!(
        !pf.retained_inbox_reasons.contains_key(&evt_inb_1)
            && !pf.retained_inbox_reasons.contains_key(&evt_inb_2),
        "quarantined delivery-retry rows must be gone: {:?}",
        pf.retained_inbox_reasons
    );
    assert_eq!(
        pf.retained_inbox_reasons
            .get(&evt_inb_keep)
            .map(String::as_str),
        Some(UNSTAGED_BURNED_REASON),
        "unrelated delivery-retry row must stay intact"
    );
    assert_eq!(
        pf.retained_inbox_reasons
            .get(&evt_inb_muted)
            .map(String::as_str),
        Some("muted_keyword"),
        "user-filtered muted_keyword row must stay untouched"
    );

    // 3. `remove_file` errors when unlinking an emptied recovery file MUST propagate (never return
    //    `Ok` while the stale file remains on disk), while retrying once permissions are restored
    //    unlinks cleanly.
    #[cfg(unix)]
    {
        use bba_cli::inbox_recovery::resolve_inbox_recovery_paths;
        use std::os::unix::fs::PermissionsExt as _;

        let ro_dir = dir.join("ro-recovery");
        std::fs::create_dir_all(&ro_dir).expect("create ro dir");
        let ro_ks = ro_dir.join("keystore.json");
        let ro_ctx = InboxRecoveryContext {
            keystore_path: &ro_ks,
            passphrase: pass,
            agent_id: &agent,
            device_id: &device,
            trusted_origin: origin,
            now_ms,
        };
        let evt_ro = format_typed_id(IdKind::Event, 14_390);
        let msg_ro = format_typed_id(IdKind::Event, 14_391);
        save_suppressed_inbox_items_with_cursors_cached(
            &ro_ctx,
            &[(
                make_item(&evt_ro, Some(&msg_ro)),
                UNSTAGED_BURNED_REASON.to_string(),
                Vec::new(),
            )],
            Some(now_ms),
            Some(&mut cache),
        )
        .expect("save single recovery row");
        let (rec_path, _) = resolve_inbox_recovery_paths(&ro_ks);
        assert!(rec_path.exists(), "recovery file must exist before drain");

        // Make parent dir read+execute only (`0o500`): existing `.lock` remains lockable, while
        // `remove_file(&rec_path)` fails with `EACCES`.
        std::fs::set_permissions(&ro_dir, std::fs::Permissions::from_mode(0o500))
            .expect("chmod 0500");
        let ro_targets: HashSet<String> = [msg_ro.clone()].into_iter().collect();
        let drain_err = drain_quarantined_delivery_retry_inbox_items_cached(
            &ro_ctx,
            &ro_targets,
            Some(now_ms),
            Some(&mut cache),
        );
        std::fs::set_permissions(&ro_dir, std::fs::Permissions::from_mode(0o700))
            .expect("restore 0700");
        let err = drain_err.expect_err(
            "drain MUST propagate remove_file EACCES instead of reporting success while file survives",
        );
        assert!(
            err.body
                .message
                .contains("failed removing empty encrypted inbox recovery"),
            "unexpected remove_file error: {}",
            err.body.message
        );
        assert!(
            rec_path.exists(),
            "recovery file stayed on disk when unlink failed"
        );

        let retried = drain_quarantined_delivery_retry_inbox_items_cached(
            &ro_ctx,
            &ro_targets,
            Some(now_ms),
            Some(&mut cache),
        )
        .expect("retry after restoring directory permissions must succeed");
        assert_eq!(retried, 1);
        assert!(
            !rec_path.exists(),
            "recovery file must be unlinked once remove_file succeeds"
        );
    }

    let _ = std::fs::remove_dir_all(&dir);
}
