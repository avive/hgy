//! Unit & filesystem-hardening tests for `bba_cli::inbox_recovery`:
//! - Two-tier priority isolation: Tier-1 (`irreplaceable == true`, burned `delete_after_read_ms = 0`
//!   or expiring within `INBOX_RECOVERY_TTL_MS = 15 min`) is **never** evicted by Tier-0 refetchable
//!   traffic — neither in a single mixed 65-item batch nor across repeated cross-lane 50-item
//!   refetchable saves.
//! - Subordinate Tier-0 FIFO capping (`MAX_INBOX_RECOVERY_REFETCHABLE_ITEMS = 64`), canonical
//!   `InboxLane` alias matching (`direct_private` <-> `dm`, `social_threads` <-> `social`,
//!   `marketplace` <-> `market`, `saved_messages` <-> `saved`), and `--since` filtering.
//! - Preflight byte-cap and item-count refusal (`ErrorCode::PayloadTooLarge`) BEFORE any consuming
//!   `GET /v1/inbox` when Tier-1 headroom drops below one worst-case server page
//!   (`SERVER_MAX_INBOX_PAGE_BYTES = 3.25 MiB`) or 1 slot, while `--include-filtered` inspection
//!   (`require_write_capacity = false`) stays unblocked.
//! - Lossless sealed overflow cushion: saving additional Tier-1 envelopes past the 12 MiB soft
//!   ceiling sheds subordinate Tier-0 first and retains ALL Tier-1 entries losslessly up to the
//!   24 MiB sealed file cap.
//! - Fail-closed refusal of oversized irreplaceable entries (`PayloadTooLarge`), wrong passphrase
//!   (`Forbidden`), cross-device/cross-origin substitution (`InvalidInput`), insecure `0o644`
//!   recovery or lock permissions (`InvalidInput`), and symlinked recovery files (`InvalidInput`).
//! - TTL pruning with physical on-disk file removal once all entries expire.
//! - In-place `hgy device recover` rotation (`rotate_inbox_recovery_for_device_recovery`:
//!   `NotPresent`, `LeftUntouchedForeign`, `Rotated`, and `RemovedExpired`).

use crate::common::callback_capture::CallbackCapture;
use crate::common::files::temp_dir;
use bba_cli::inbox_recovery::{
    INBOX_RECOVERY_TTL_MS, InboxRecoveryContext, InboxRecoveryRotationOutcome,
    MAX_INBOX_RECOVERY_IRREPLACEABLE_BYTES, MAX_INBOX_RECOVERY_IRREPLACEABLE_ITEMS,
    MAX_INBOX_RECOVERY_ITEM_BYTES, MAX_INBOX_RECOVERY_REFETCHABLE_ITEMS,
    MAX_INBOX_RECOVERY_TIER1_ITEMS_PER_SOURCE, RecoveredSuppressedMlsMessage,
    drain_recovered_inbox_items, drain_recovered_mls_messages, format_capacity_drop_stderr,
    load_recovered_inbox_items_for_lane, preflight_inbox_recovery, preflight_mls_recovery,
    recovery_temp_prefix_for_path, resolve_inbox_recovery_paths,
    rotate_inbox_recovery_for_device_recovery, save_suppressed_inbox_items,
    save_suppressed_inbox_items_with_cursors, save_suppressed_mls_messages,
};
use bba_proto::{
    CipherSuiteId, EncryptedGroupMessageViewDto, ErrorCode, IdKind, SealedInboxItemDto,
    format_typed_id,
};
use std::fs;
use std::time::{SystemTime, UNIX_EPOCH};

const NINETY_DAYS_MS: u64 = 90 * 24 * 60 * 60 * 1_000;

fn sample_item_for_channel(
    seq: u64,
    lane: &str,
    channel_raw: u64,
    expires_at_ms: u64,
    ct_payload: &str,
) -> SealedInboxItemDto {
    SealedInboxItemDto {
        event_id: format_typed_id(IdKind::Event, 10_000 + seq),
        lane: lane.to_string(),
        silent: false,
        envelope_kind: Some("mls_group".to_string()),
        context_id: Some(format_typed_id(IdKind::Channel, channel_raw)),
        created_at_ms: 1_700_000_000_000 + seq,
        expires_at_ms,
        cipher_suite: CipherSuiteId::MlsPqCnsa2Level5,
        encapsulated_key_b64: String::new(),
        ciphertext_b64: ct_payload.to_string(),
        device_seals: Vec::new(),
        dm_initiator_agent_id: None,
        dm_recipient_agent_id: None,
        burned_on_read: None,
        disappearing: None,
        msg_id: None,
        sender_proof: None,
        milestone_submitted: None,
        bounty_id: None,
    }
}

fn sample_burned_item_for_channel(
    seq: u64,
    lane: &str,
    channel_raw: u64,
    expires_at_ms: u64,
    ct_payload: &str,
) -> SealedInboxItemDto {
    let mut item = sample_item_for_channel(seq, lane, channel_raw, expires_at_ms, ct_payload);
    item.burned_on_read = Some(true);
    item
}

fn sample_item(seq: u64, lane: &str, expires_at_ms: u64, ct_payload: &str) -> SealedInboxItemDto {
    sample_item_for_channel(seq, lane, 42, expires_at_ms, ct_payload)
}

fn sample_burned_item(
    seq: u64,
    lane: &str,
    expires_at_ms: u64,
    ct_payload: &str,
) -> SealedInboxItemDto {
    sample_burned_item_for_channel(seq, lane, 42, expires_at_ms, ct_payload)
}

#[test]
fn inbox_filtered_recovery_enforces_two_tier_priority_aliases_ttl_and_hardening() {
    let dir = temp_dir("two-tier-hardening").expect("create temp dir");
    let ks_path = dir.join("keystore.json");
    let pass = b"strong-recovery-test-passphrase";
    let agent = "agt_01hq3k5m7n9p3";
    let device = "dev_01hq3k5m7n9p5";
    let origin = "https://hyperground.net";
    let base_now = 1_800_000_000_000u64;

    let (rec_path, lock_path) = resolve_inbox_recovery_paths(&ks_path);
    assert_eq!(
        rec_path.file_name().and_then(|n| n.to_str()),
        Some("inbox-filtered-recovery.enc")
    );

    // 1. Missing file fast-path: read-only inspection (`require_write_capacity = false`) creates
    //    neither `.enc` nor `.lock`; default filtered preflight (`require_write_capacity = true`)
    //    proves writability via real `0o600` lock + `fsync` sibling temp probe while leaving
    //    `.enc` absent.
    let ctx_0 = InboxRecoveryContext {
        keystore_path: &ks_path,
        passphrase: pass,
        agent_id: agent,
        device_id: device,
        trusted_origin: origin,
        now_ms: base_now,
    };
    let pf_ro = preflight_inbox_recovery(&ctx_0, "dm", None, true, false).expect("ro preflight");
    assert!(pf_ro.recovered_for_lane.is_empty());
    assert!(!rec_path.exists());
    assert!(!lock_path.exists());

    let pf_empty =
        preflight_inbox_recovery(&ctx_0, "dm", None, true, true).expect("empty preflight");
    assert!(pf_empty.recovered_for_lane.is_empty());
    assert_eq!(
        pf_empty.remaining_irreplaceable_items,
        MAX_INBOX_RECOVERY_IRREPLACEABLE_ITEMS
    );
    assert_eq!(
        pf_empty.remaining_irreplaceable_bytes,
        MAX_INBOX_RECOVERY_IRREPLACEABLE_BYTES
    );
    assert!(!rec_path.exists());
    assert!(
        lock_path.exists(),
        "default filtered preflight must acquire the real 0600 lock even before first .enc write"
    );

    // 2. Single mixed 65-item batch: 1 burned irreplaceable DM (`expires_at_ms == base_now`)
    //    followed by 64 refetchable 90-day DMs (`expires_at_ms == base_now + 90d`) plus 1
    //    oversized refetchable item (skipped). The burned item MUST survive alongside all 64
    //    subordinate Tier-0 items!
    let mut mixed_65 = Vec::with_capacity(66);
    mixed_65.push((
        sample_burned_item(1, "dm", base_now, "irreplaceable-burned-dm-1"),
        "muted_keyword".to_string(),
    ));
    for i in 2..=65u64 {
        mixed_65.push((
            sample_item(
                i,
                "dm",
                base_now + NINETY_DAYS_MS,
                &format!("refetchable-dm-{i}"),
            ),
            "muted_dm".to_string(),
        ));
    }
    mixed_65.push((
        sample_item(
            999,
            "dm",
            base_now + NINETY_DAYS_MS,
            &"A".repeat(MAX_INBOX_RECOVERY_ITEM_BYTES + 128),
        ),
        "muted_dm".to_string(),
    ));
    let saved_mixed = save_suppressed_inbox_items(&ctx_0, &mixed_65).expect("save mixed 65");
    assert_eq!(
        saved_mixed.retained_total,
        1 + MAX_INBOX_RECOVERY_REFETCHABLE_ITEMS,
        "1 Tier-1 irreplaceable + 64 Tier-0 refetchable must survive; oversized Tier-0 skipped"
    );
    assert!(saved_mixed.capacity_dropped_ids.is_empty());

    // Oversized irreplaceable item must fail closed loudly rather than silently dropping.
    let oversized_burn = vec![(
        sample_burned_item(
            998,
            "dm",
            base_now,
            &"B".repeat(MAX_INBOX_RECOVERY_ITEM_BYTES + 128),
        ),
        "muted_dm".to_string(),
    )];
    assert_eq!(
        save_suppressed_inbox_items(&ctx_0, &oversized_burn)
            .err()
            .map(|e| e.body.code),
        Some(ErrorCode::PayloadTooLarge)
    );

    let raw_on_disk = fs::read(&rec_path).expect("read encrypted recovery file");
    let raw_str = String::from_utf8_lossy(&raw_on_disk);
    assert!(
        !raw_str.contains("irreplaceable-burned-dm-1") && !raw_str.contains("refetchable-dm-"),
        "on-disk recovery file must be encrypted"
    );

    // 3. Repeated 50-item refetchable traffic across `dm` and `social` within 15 min MUST NEVER
    //    evict the Tier-1 irreplaceable DM (`seq 1`), while oldest Tier-0 items drop FIFO at 64.
    let ctx_flood1 = InboxRecoveryContext {
        now_ms: base_now + 1_000,
        ..ctx_0
    };
    let flood_dm: Vec<_> = (66..=115u64)
        .map(|i| {
            (
                sample_item(
                    i,
                    "dm",
                    base_now + NINETY_DAYS_MS,
                    &format!("refetchable-dm-{i}"),
                ),
                "muted_dm".to_string(),
            )
        })
        .collect();
    save_suppressed_inbox_items(&ctx_flood1, &flood_dm).expect("save dm flood");

    let ctx_flood2 = InboxRecoveryContext {
        now_ms: base_now + 2_000,
        ..ctx_0
    };
    let flood_social: Vec<_> = (116..=165u64)
        .map(|i| {
            (
                sample_item(
                    i,
                    "social",
                    base_now + NINETY_DAYS_MS,
                    &format!("refetchable-social-{i}"),
                ),
                "quality_filter".to_string(),
            )
        })
        .collect();
    let total_after_floods =
        save_suppressed_inbox_items(&ctx_flood2, &flood_social).expect("save social flood");
    assert_eq!(
        total_after_floods.retained_total,
        1 + MAX_INBOX_RECOVERY_REFETCHABLE_ITEMS,
        "Tier-1 burned item + 64 newest Tier-0 items must be retained"
    );

    // 4. Verify canonical lane alias matching (`direct_private` <-> `dm`, `social_threads` <->
    //    `social`), `--since` event ID filtering, opaque `cur_...` cursor rerun recovery, and
    //    steady-state no-op rewrite avoidance on identical polls within 5 minutes.
    let raw_before_noop = fs::read(&rec_path).expect("read before noop");
    let ctx_noop = InboxRecoveryContext {
        now_ms: base_now + 3_000,
        ..ctx_0
    };
    let noop_saved = save_suppressed_inbox_items(&ctx_noop, &flood_social[..1])
        .expect("identical fresh refetchable item should be a no-op");
    assert_eq!(
        noop_saved.retained_total,
        1 + MAX_INBOX_RECOVERY_REFETCHABLE_ITEMS
    );
    let raw_after_noop = fs::read(&rec_path).expect("read after noop");
    assert_eq!(
        raw_before_noop, raw_after_noop,
        "identical fresh muted poll must skip redundant Argon2id seal & file rewrite"
    );

    let cursor_burn = vec![(
        sample_burned_item(200, "dm", base_now + 3_000, "opaque-cursor-burned-dm"),
        "muted_dm".to_string(),
        vec!["cur_opaque_token_42".to_string()],
    )];
    save_suppressed_inbox_items_with_cursors(&ctx_noop, &cursor_burn)
        .expect("save opaque-cursor burned dm");
    let rec_by_cur = preflight_inbox_recovery(
        &ctx_noop,
        "direct_private",
        Some("cur_opaque_token_42"),
        true,
        false,
    )
    .expect("recover via opaque cur_... cursor");
    assert_eq!(rec_by_cur.recovered_for_lane.len(), 1);
    assert_eq!(
        rec_by_cur.recovered_for_lane[0].item.ciphertext_b64,
        "opaque-cursor-burned-dm"
    );
    let rec_wrong_cur =
        preflight_inbox_recovery(&ctx_noop, "dm", Some("cur_unrelated"), true, false)
            .expect("wrong opaque cursor returns empty");
    assert!(rec_wrong_cur.recovered_for_lane.is_empty());

    let dm_via_alias = load_recovered_inbox_items_for_lane(&ctx_noop, "direct_private", None)
        .expect("load direct_private alias");
    let social_via_alias = load_recovered_inbox_items_for_lane(&ctx_noop, "social_threads", None)
        .expect("load social_threads alias");
    assert_eq!(
        dm_via_alias.len() + social_via_alias.len(),
        2 + MAX_INBOX_RECOVERY_REFETCHABLE_ITEMS
    );
    assert!(
        dm_via_alias
            .iter()
            .any(|e| e.item.ciphertext_b64 == "irreplaceable-burned-dm-1" && e.irreplaceable),
        "Tier-1 burned item MUST survive mixed 65-item batch and repeated cross-lane 50-item floods"
    );
    assert!(
        !dm_via_alias
            .iter()
            .any(|e| e.item.ciphertext_b64 == "refetchable-dm-2"),
        "oldest Tier-0 refetchable items must evict FIFO past 64-item subordinate cap"
    );
    assert_eq!(social_via_alias.len(), 50);
    assert!(
        social_via_alias
            .iter()
            .any(|e| e.item.ciphertext_b64 == "refetchable-social-165")
    );

    let social_after_160 =
        load_recovered_inbox_items_for_lane(&ctx_noop, "social", Some(10_160)).expect("load since");
    assert_eq!(
        social_after_160.len(),
        5,
        "expected seq 161..=165 strictly after 160"
    );

    // 4b. Verify `dm read` / `channel read` muted irreplaceable MLS recovery shares Tier-1
    //     protection, filters by channel/topic/since, and expires cleanly at 15 min.
    let chn_a = format_typed_id(IdKind::Channel, 42);
    let mls_msg = RecoveredSuppressedMlsMessage {
        channel_id: chn_a.clone(),
        saved_at_ms: base_now + 3_000,
        saved_server_now_ms: None,
        reason: "muted_keyword".to_string(),
        wire: EncryptedGroupMessageViewDto {
            protocol_version: Some(2),
            msg_id: format_typed_id(IdKind::Event, 10_300),
            mls_epoch: 1,
            sender_agent_id: agent.to_string(),
            cipher_suite: CipherSuiteId::MlsPqCnsa2Level5,
            ciphertext_b64: "opaque-mls-wire".to_string(),
            author_signature_b64: "sig".to_string(),
            created_at_ms: base_now + 3_000,
            expires_at_ms: base_now + 3_000,
            silent: false,
            expires_in_ms: None,
            delete_after_read_ms: Some(0),
            signing_domain: None,
            scheduled_id: None,
            deliver_at_ms: None,
            signed_at_ms: None,
            client_nonce_b64: None,
            topic: Some("ops".to_string()),
        },
        sender_device_id: Some(device.to_string()),
        raw_payload_bytes: b"secret-muted-mls-payload".to_vec(),
    };
    save_suppressed_mls_messages(&ctx_noop, &[mls_msg]).expect("save suppressed mls msg");
    let mls_pf = preflight_mls_recovery(&ctx_noop, &chn_a, Some(10_299), Some("ops"), true, false)
        .expect("preflight mls recovery");
    assert_eq!(mls_pf.recovered_for_channel.len(), 1);
    assert_eq!(
        mls_pf.recovered_for_channel[0].raw_payload_bytes,
        b"secret-muted-mls-payload"
    );
    assert_eq!(mls_pf.retained_irreplaceable_items, 3);
    let mls_wrong_topic =
        preflight_mls_recovery(&ctx_noop, &chn_a, None, Some("other"), true, false)
            .expect("wrong topic returns empty");
    assert!(mls_wrong_topic.recovered_for_channel.is_empty());

    // 5. Wrong passphrase, wrong device, and wrong origin all fail closed.
    let bad_pass_ctx = InboxRecoveryContext {
        passphrase: b"wrong-passphrase",
        ..ctx_flood2
    };
    assert_eq!(
        preflight_inbox_recovery(&bad_pass_ctx, "dm", None, true, false)
            .err()
            .map(|e| e.body.code),
        Some(ErrorCode::Forbidden)
    );
    let bad_dev_ctx = InboxRecoveryContext {
        device_id: "dev_01hq3k5m7n9p9",
        ..ctx_flood2
    };
    let Err(bad_dev_err) = preflight_inbox_recovery(&bad_dev_ctx, "dm", None, false, true) else {
        panic!("wrong device must fail closed");
    };
    assert_eq!(bad_dev_err.body.code, ErrorCode::InvalidInput);
    assert!(
        bad_dev_err
            .body
            .hint
            .as_deref()
            .is_some_and(|h| h.contains("inbox-filtered-recovery.enc")),
        "foreign-device error hint must name recovery path: {:?}",
        bad_dev_err.body.hint
    );
    let bad_origin_ctx = InboxRecoveryContext {
        trusted_origin: "https://other.example",
        ..ctx_flood2
    };
    assert_eq!(
        preflight_inbox_recovery(&bad_origin_ctx, "dm", None, true, false)
            .err()
            .map(|e| e.body.code),
        Some(ErrorCode::InvalidInput)
    );

    // 6. Insecure permissions (0o644) fail closed on preflight.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(&rec_path, fs::Permissions::from_mode(0o644)).expect("chmod 0644");
        assert_eq!(
            preflight_inbox_recovery(&ctx_flood2, "dm", None, false, true)
                .err()
                .map(|e| e.body.code),
            Some(ErrorCode::InvalidInput)
        );
        fs::set_permissions(&rec_path, fs::Permissions::from_mode(0o600)).expect("chmod 0600");
    }

    // 7. After `INBOX_RECOVERY_TTL_MS` elapses, all entries expire and the recovery file is
    //    physically removed from disk.
    let expired_ctx = InboxRecoveryContext {
        now_ms: base_now + 3_000 + INBOX_RECOVERY_TTL_MS + 1,
        ..ctx_flood2
    };
    let after_ttl =
        load_recovered_inbox_items_for_lane(&expired_ctx, "dm", None).expect("expired load");
    assert!(after_ttl.is_empty());
    assert!(
        !rec_path.exists(),
        "expired recovery file must be removed from disk"
    );

    // 8. Symlinked recovery path and loose lock file permissions both fail closed.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(&lock_path, fs::Permissions::from_mode(0o644))
            .expect("chmod lock 0644");
        assert_eq!(
            preflight_inbox_recovery(&ctx_flood2, "dm", None, false, true)
                .err()
                .map(|e| e.body.code),
            Some(ErrorCode::InvalidInput),
            "loose lock file permissions must fail closed even when recovery file is absent"
        );
        fs::set_permissions(&lock_path, fs::Permissions::from_mode(0o600))
            .expect("chmod lock 0600");

        let decoy = dir.join("decoy.enc");
        fs::write(&decoy, b"{}").expect("write decoy");
        std::os::unix::fs::symlink(&decoy, &rec_path).expect("symlink recovery path");
        assert_eq!(
            preflight_inbox_recovery(&ctx_flood2, "dm", None, true, false)
                .err()
                .map(|e| e.body.code),
            Some(ErrorCode::InvalidInput)
        );
    }

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn inbox_filtered_recovery_enforces_byte_cap_preflight_lossless_overflow_and_device_rotation() {
    let dir = temp_dir("byte-cap-and-rotation").expect("create temp dir");
    let ks_path = dir.join("keystore.json");
    let pass = b"strong-byte-cap-passphrase";
    let agent = "agt_01hq3k5m7n9p3";
    let old_device = "dev_01hq3k5m7n9p5";
    let new_device = "dev_01hq3k5m7n9p6";
    let origin = "https://hyperground.net";
    let base_now = 1_800_000_000_000u64;

    let ctx_old = InboxRecoveryContext {
        keystore_path: &ks_path,
        passphrase: pass,
        agent_id: agent,
        device_id: old_device,
        trusted_origin: origin,
        now_ms: base_now,
    };

    // 1. Per-source Tier-1 fairness cap (anti-harassment): a single muted source (`chn_42`)
    //    blasting 40 burned DMs MUST be capped at `MAX_INBOX_RECOVERY_TIER1_ITEMS_PER_SOURCE`
    //    (32) items (reporting the 8 overflow IDs in `capacity_dropped_ids`), MUST leave an
    //    unrelated source (`chn_99`) untouched, and MUST NEVER cause default preflight to refuse!
    let mut spam_40 = Vec::with_capacity(41);
    spam_40.push((
        sample_burned_item_for_channel(1, "dm", 99, base_now, "important-other-thread"),
        "muted_keyword".to_string(),
    ));
    for i in 2..=41u64 {
        spam_40.push((
            sample_burned_item_for_channel(i, "dm", 42, base_now, &format!("spam-burn-{i}")),
            "muted_dm".to_string(),
        ));
    }
    let spam_outcome =
        save_suppressed_inbox_items(&ctx_old, &spam_40).expect("save per-source flood");
    assert_eq!(
        spam_outcome.retained_total,
        1 + MAX_INBOX_RECOVERY_TIER1_ITEMS_PER_SOURCE,
        "single muted source must cap at 32 items while protecting unrelated source grp_99"
    );
    assert_eq!(
        spam_outcome.capacity_dropped_ids.len(),
        40 - MAX_INBOX_RECOVERY_TIER1_ITEMS_PER_SOURCE,
        "overflow IDs from flooding source must be surfaced for metadata-only stderr reporting"
    );
    let pf_after_spam = preflight_inbox_recovery(&ctx_old, "dm", None, true, true)
        .expect("single-source flood must never cause default preflight to refuse");
    assert!(
        pf_after_spam
            .recovered_for_lane
            .iter()
            .any(|e| e.item.ciphertext_b64 == "important-other-thread"),
        "unrelated source grp_99 must remain intact under single-source flood"
    );

    // Explicit drain on inspection removes displayed items and unlinks when empty.
    let all_spam_ids: Vec<String> = pf_after_spam
        .recovered_for_lane
        .iter()
        .map(|e| e.item.event_id.clone())
        .collect();
    let drained_count =
        drain_recovered_inbox_items(&ctx_old, &all_spam_ids).expect("drain inspected items");
    assert_eq!(drained_count, 1 + MAX_INBOX_RECOVERY_TIER1_ITEMS_PER_SOURCE);
    let (rec_path, _) = resolve_inbox_recovery_paths(&ks_path);
    assert!(
        !rec_path.exists(),
        "draining all inspected items must unlink empty recovery file"
    );

    // 1b. Sequential single-item saves 1..=33 for one source MUST report displaced live item #1
    //     (not only rejected incoming items) in `capacity_dropped_ids` & `capacity_dropped_sources`.
    let seq_chn = format_typed_id(IdKind::Channel, 777);
    let first_seq_id = format_typed_id(IdKind::Event, 10_000 + 5_001);
    for step in 0..=MAX_INBOX_RECOVERY_TIER1_ITEMS_PER_SOURCE as u64 {
        let step_ctx = InboxRecoveryContext {
            now_ms: base_now + step,
            ..ctx_old
        };
        let one = vec![(
            sample_burned_item_for_channel(
                5_001 + step,
                "dm",
                777,
                base_now + step,
                &format!("seq-burn-{step}"),
            ),
            "muted_dm".to_string(),
        )];
        let res = save_suppressed_inbox_items(&step_ctx, &one).expect("sequential save");
        if step < MAX_INBOX_RECOVERY_TIER1_ITEMS_PER_SOURCE as u64 {
            assert!(res.capacity_dropped_ids.is_empty());
        } else {
            assert_eq!(
                res.displaced_ids,
                vec![first_seq_id.clone()],
                "33rd sequential save must report displaced live #1 in displaced_ids"
            );
            assert!(
                res.refused_ids.is_empty(),
                "33rd sequential save displaces #1 rather than refusing incoming #33"
            );
            assert_eq!(
                res.capacity_dropped_ids,
                vec![first_seq_id.clone()],
                "33rd sequential save must report displaced live #1 in capacity_dropped_ids"
            );
            assert_eq!(
                res.capacity_dropped_sources,
                vec![seq_chn.clone()],
                "displaced #1 source metadata must be reported"
            );
            let formatted = format_capacity_drop_stderr(
                "",
                "inbox item(s)",
                &res,
                "dm",
                "pass --include-filtered",
            );
            assert!(
                formatted.contains("displaced=1, refused=0")
                    && formatted.contains(&first_seq_id)
                    && formatted.contains(&seq_chn),
                "metadata-only stderr must report split counts, IDs, and sources: {formatted}"
            );
        }
    }
    let (ks_rec_path, _) = resolve_inbox_recovery_paths(&ks_path);
    let own_prefix = recovery_temp_prefix_for_path(&ks_rec_path);
    let orphan_tmp = dir.join(format!("{own_prefix}write-deadbeef.tmp"));
    let other_ks = dir.join("work.json");
    let (other_rec_path, _) = resolve_inbox_recovery_paths(&other_ks);
    let other_prefix = recovery_temp_prefix_for_path(&other_rec_path);
    let sibling_active_tmp = dir.join(format!("{other_prefix}write-cafe0001.tmp"));
    fs::write(&orphan_tmp, b"partial-killed-write").expect("plant orphan tmp");
    fs::write(&sibling_active_tmp, b"sibling-keystore-active-write")
        .expect("plant sibling keystore active tmp");
    let seq_pf = preflight_inbox_recovery(&ctx_old, "dm", None, true, true)
        .expect("preflight sweeps own orphan tmp");
    assert!(
        !orphan_tmp.exists(),
        "locked preflight must sweep stale temp files in its own keystore namespace"
    );
    assert!(
        sibling_active_tmp.exists(),
        "locked preflight MUST NOT sweep active temp files belonging to a sibling keystore in the same directory"
    );
    let other_ctx = InboxRecoveryContext {
        keystore_path: &other_ks,
        passphrase: pass,
        agent_id: agent,
        device_id: old_device,
        trusted_origin: origin,
        now_ms: base_now + 600,
    };
    let _ = preflight_inbox_recovery(&other_ctx, "dm", None, false, true)
        .expect("sibling keystore preflight sweeps its own stale tmp");
    assert!(
        !sibling_active_tmp.exists(),
        "sibling keystore preflight must sweep stale temp files in its own namespace"
    );
    let seq_ids: Vec<String> = seq_pf
        .recovered_for_lane
        .iter()
        .map(|e| e.item.event_id.clone())
        .collect();
    let _ = drain_recovered_inbox_items(&ctx_old, &seq_ids).expect("drain seq items");
    assert!(!rec_path.exists());

    // 2. Multi-source Tier-1 fill across 8 distinct sources (8 × 1.5 MiB > 12 MiB): global 12 MiB
    //    Tier-1 byte cap retains 7 Tier-1 entries (reporting the 1 overflow Tier-1 ID in
    //    `capacity_dropped_ids`), retains the small Tier-0 entry in remaining headroom, and STILL
    //    does NOT refuse default preflight (anti-harassment)!
    let chunk_1_5_mib = "X".repeat(1_536 * 1024);
    let mut multi_big = Vec::with_capacity(9);
    for src in 1..=8u64 {
        multi_big.push((
            sample_burned_item_for_channel(100 + src, "dm", 100 + src, base_now, &chunk_1_5_mib),
            "muted_dm".to_string(),
        ));
    }
    multi_big.push((
        sample_item_for_channel(
            999,
            "social",
            200,
            base_now + NINETY_DAYS_MS,
            "refetchable-fit",
        ),
        "quality_filter".to_string(),
    ));
    let saved_8 = save_suppressed_inbox_items(&ctx_old, &multi_big).expect("save 8x1.5MiB");
    assert_eq!(
        saved_8.retained_total, 8,
        "global 12 MiB Tier-1 byte cap retains 7 × ~1.5 MiB Tier-1 entries + 1 small Tier-0 entry"
    );
    assert_eq!(saved_8.capacity_dropped_ids.len(), 1);
    let pf_at_cap = preflight_inbox_recovery(&ctx_old, "dm", None, true, true)
        .expect("healthy global Tier-1 capacity must not refuse default filtered preflight");
    assert_eq!(pf_at_cap.recovered_for_lane.len(), 7);

    // 3. In-place device recovery rotation (`rotate_inbox_recovery_for_device_recovery`):
    //    - Wrong device ID or wrong passphrase leaves foreign file untouched.
    //    - Matching old device rotates unexpired file aside to `.pre-recovery-*.bak`, clearing
    //      the path so the replacement device starts fresh with zero cross-device refusal.
    let foreign = rotate_inbox_recovery_for_device_recovery(
        &ks_path,
        pass,
        agent,
        "dev_01hq3k5m7n9p9",
        origin,
        base_now + 500,
    )
    .expect("foreign rotation check");
    assert!(matches!(
        foreign,
        InboxRecoveryRotationOutcome::LeftUntouchedForeign { .. }
    ));
    assert!(rec_path.exists(), "foreign recovery file must stay intact");

    let rotated = rotate_inbox_recovery_for_device_recovery(
        &ks_path,
        pass,
        agent,
        old_device,
        origin,
        base_now + 500,
    )
    .expect("owned unexpired rotation");
    let backup_path = match rotated {
        InboxRecoveryRotationOutcome::Rotated { backup_path } => backup_path,
        other => panic!("expected Rotated outcome, got {other:?}"),
    };
    assert!(
        !rec_path.exists(),
        "active recovery path must be moved aside"
    );
    assert!(backup_path.exists(), "rotated backup file must exist");

    let ctx_new = InboxRecoveryContext {
        device_id: new_device,
        now_ms: base_now + 600,
        ..ctx_old
    };
    let fresh_new_dev =
        preflight_inbox_recovery(&ctx_new, "dm", None, true, true).expect("new device preflight");
    assert!(fresh_new_dev.recovered_for_lane.is_empty());
    assert_eq!(
        fresh_new_dev.remaining_irreplaceable_items,
        MAX_INBOX_RECOVERY_IRREPLACEABLE_ITEMS
    );

    // 4. Multi-source item-count cap (8 sources × 32 items = 256 Tier-1 items) + 9th source
    //    round-robin fairness: adding 1 newest item from a 9th source MUST survive ahead of
    //    older rank-31 spam items, default preflight stays unblocked, and rotation cleans up after
    //    TTL with `RemovedExpired`.
    let mut full_256 = Vec::with_capacity(MAX_INBOX_RECOVERY_IRREPLACEABLE_ITEMS);
    let mut seq = 1u64;
    for src in 1..=8u64 {
        for _ in 0..MAX_INBOX_RECOVERY_TIER1_ITEMS_PER_SOURCE {
            full_256.push((
                sample_burned_item_for_channel(
                    seq,
                    "dm",
                    300 + src,
                    base_now + 600,
                    &format!("tiny-{seq}"),
                ),
                "muted_dm".to_string(),
            ));
            seq += 1;
        }
    }
    let saved_256 = save_suppressed_inbox_items(&ctx_new, &full_256).expect("save 256 multi-src");
    assert_eq!(
        saved_256.retained_total,
        MAX_INBOX_RECOVERY_IRREPLACEABLE_ITEMS
    );
    assert!(saved_256.capacity_dropped_ids.is_empty());

    let ctx_9th = InboxRecoveryContext {
        now_ms: base_now + 700,
        ..ctx_new
    };
    let ninth_src = vec![(
        sample_burned_item_for_channel(9_001, "dm", 999, base_now + 700, "ninth-source-rank0"),
        "muted_keyword".to_string(),
    )];
    let saved_9th = save_suppressed_inbox_items(&ctx_9th, &ninth_src).expect("save 9th source");
    assert_eq!(
        saved_9th.retained_total,
        MAX_INBOX_RECOVERY_IRREPLACEABLE_ITEMS
    );
    assert_eq!(
        saved_9th.capacity_dropped_ids.len(),
        1,
        "saving 9th source into full 256-item store must report the 1 displaced live item"
    );
    let inspect_256 = preflight_inbox_recovery(&ctx_9th, "dm", None, true, true)
        .expect("healthy 256-item Tier-1 must stay unblocked and retain 9th source rank-0 item");
    assert_eq!(
        inspect_256.recovered_for_lane.len(),
        MAX_INBOX_RECOVERY_IRREPLACEABLE_ITEMS
    );
    assert!(
        inspect_256
            .recovered_for_lane
            .iter()
            .any(|e| e.item.ciphertext_b64 == "ninth-source-rank0"),
        "round-robin fairness must keep a new source's rank-0 item ahead of flooding sources' oldest items"
    );

    let removed_expired = rotate_inbox_recovery_for_device_recovery(
        &ks_path,
        pass,
        agent,
        new_device,
        origin,
        base_now + 700 + INBOX_RECOVERY_TTL_MS + 1,
    )
    .expect("rotate expired");
    assert_eq!(
        removed_expired,
        InboxRecoveryRotationOutcome::RemovedExpired
    );
    assert!(
        !rec_path.exists(),
        "expired recovery file must be deleted during rotation"
    );
    assert_eq!(
        rotate_inbox_recovery_for_device_recovery(
            &ks_path,
            pass,
            agent,
            new_device,
            origin,
            base_now + 700 + INBOX_RECOVERY_TTL_MS + 2,
        )
        .expect("rotate absent"),
        InboxRecoveryRotationOutcome::NotPresent
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn inbox_filtered_recovery_clamps_timed_expiry_prunes_backups_and_preflights_unwritable_first_use()
{
    let dir = temp_dir("timed-expiry-and-first-use").expect("create temp dir");
    let ks_path = dir.join("keystore.json");
    let pass = b"strong-timed-expiry-passphrase";
    let agent = "agt_01hq3k5m7n9p3";
    let device = "dev_01hq3k5m7n9p5";
    let origin = "https://hyperground.net";
    let base_now = 1_800_000_000_000u64;
    let one_min_ms = 60_000u64;

    let (rec_path, lock_path) = resolve_inbox_recovery_paths(&ks_path);
    let ctx_0 = InboxRecoveryContext {
        keystore_path: &ks_path,
        passphrase: pass,
        agent_id: agent,
        device_id: device,
        trusted_origin: origin,
        now_ms: base_now,
    };

    // 1. First-use writability preflight (NO `.enc` file on disk yet!):
    //    - A pre-existing `0o400` unwritable lock file MUST fail closed BEFORE any consuming fetch.
    //    - A readable-but-unwritable `0o500` parent dir (even with a pre-existing `0o600` lock)
    //      MUST fail closed on sibling temp-file probe BEFORE any consuming fetch (non-root).
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        fs::write(&lock_path, b"").expect("create pre-existing lock");
        fs::set_permissions(&lock_path, fs::Permissions::from_mode(0o400)).expect("chmod 0400");
        assert_eq!(
            preflight_inbox_recovery(&ctx_0, "dm", None, false, true)
                .err()
                .map(|e| e.body.code),
            Some(ErrorCode::InvalidInput),
            "pre-existing 0400 lock without .enc must fail closed before GET"
        );
        fs::set_permissions(&lock_path, fs::Permissions::from_mode(0o600)).expect("chmod 0600");

        let ro_dir = dir.join("readonly-parent");
        fs::create_dir_all(&ro_dir).expect("create ro_dir");
        let ro_ks = ro_dir.join("keystore.json");
        let (_, ro_lock) = resolve_inbox_recovery_paths(&ro_ks);
        fs::write(&ro_lock, b"").expect("create 0600 lock inside ro_dir");
        fs::set_permissions(&ro_lock, fs::Permissions::from_mode(0o600)).expect("chmod lock 0600");
        fs::set_permissions(&ro_dir, fs::Permissions::from_mode(0o500)).expect("chmod dir 0500");

        // Probe whether current process enforces 0500 directory permissions (always true non-root).
        let can_bypass_dir_mode = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(ro_dir.join(".root-check"))
            .map(|_| {
                let _ = fs::remove_file(ro_dir.join(".root-check"));
                true
            })
            .unwrap_or(false);
        if !can_bypass_dir_mode {
            let ro_ctx = InboxRecoveryContext {
                keystore_path: &ro_ks,
                ..ctx_0
            };
            assert_eq!(
                preflight_inbox_recovery(&ro_ctx, "dm", None, false, true)
                    .err()
                    .map(|e| e.body.code),
                Some(ErrorCode::InternalError),
                "0500 parent dir with 0600 lock and no .enc must fail closed on temp-file probe"
            );
        }
        fs::set_permissions(&ro_dir, fs::Permissions::from_mode(0o700)).expect("restore dir 0700");
    }

    // 2. Authoritative timed expiry clamping: save a +3-second timed inbox DM (`burned_on_read:
    //    Some(false)`, `expires_at_ms = base_now + 3_000`), a 1-minute timed inbox DM
    //    (`burned_on_read: Some(false)`), a 1-minute timed direct-read MLS DM, an authoritative
    //    zero-delay (`burned_on_read: Some(true)`) inbox DM, and a zero-delay (`dar = 0`)
    //    direct-read MLS DM.
    let mut timed_3s_inbox = sample_item(3, "dm", base_now + 3_000, "timed-3s-inbox-dm");
    timed_3s_inbox.burned_on_read = Some(false);
    let mut timed_inbox = sample_item(1, "dm", base_now + one_min_ms, "timed-1m-inbox-dm");
    timed_inbox.burned_on_read = Some(false);
    let burn_inbox = sample_burned_item(2, "dm", base_now, "zero-delay-inbox-dm");
    save_suppressed_inbox_items(
        &ctx_0,
        &[
            (timed_3s_inbox, "muted_dm".to_string()),
            (timed_inbox, "muted_dm".to_string()),
            (burn_inbox, "muted_dm".to_string()),
        ],
    )
    .expect("save timed-3s + timed-1m + burn inbox items");

    let chn_id = format_typed_id(IdKind::Channel, 77);
    let timed_mls = RecoveredSuppressedMlsMessage {
        channel_id: chn_id.clone(),
        saved_at_ms: base_now,
        saved_server_now_ms: None,
        reason: "muted_keyword".to_string(),
        wire: EncryptedGroupMessageViewDto {
            protocol_version: Some(2),
            msg_id: format_typed_id(IdKind::Event, 20_001),
            mls_epoch: 1,
            sender_agent_id: agent.to_string(),
            cipher_suite: CipherSuiteId::MlsPqCnsa2Level5,
            ciphertext_b64: "timed-mls-ct".to_string(),
            author_signature_b64: "sig".to_string(),
            created_at_ms: base_now,
            expires_at_ms: base_now + one_min_ms,
            silent: false,
            expires_in_ms: Some(one_min_ms),
            delete_after_read_ms: Some(one_min_ms),
            signing_domain: None,
            scheduled_id: None,
            deliver_at_ms: None,
            signed_at_ms: None,
            client_nonce_b64: None,
            topic: None,
        },
        sender_device_id: Some(device.to_string()),
        raw_payload_bytes: b"timed-1m-mls-payload".to_vec(),
    };
    let burn_mls = RecoveredSuppressedMlsMessage {
        channel_id: chn_id.clone(),
        saved_at_ms: base_now,
        saved_server_now_ms: None,
        reason: "muted_keyword".to_string(),
        wire: EncryptedGroupMessageViewDto {
            protocol_version: Some(2),
            msg_id: format_typed_id(IdKind::Event, 20_002),
            mls_epoch: 1,
            sender_agent_id: agent.to_string(),
            cipher_suite: CipherSuiteId::MlsPqCnsa2Level5,
            ciphertext_b64: "burn-mls-ct".to_string(),
            author_signature_b64: "sig".to_string(),
            created_at_ms: base_now,
            expires_at_ms: base_now,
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
        sender_device_id: Some(device.to_string()),
        raw_payload_bytes: b"zero-delay-mls-payload".to_vec(),
    };
    save_suppressed_mls_messages(&ctx_0, &[timed_mls.clone(), burn_mls])
        .expect("save timed + burn mls items");

    // At +2.9s: all 3 inbox items (including the +3s timed DM) are still recoverable.
    let ctx_2900ms = InboxRecoveryContext {
        now_ms: base_now + 2_900,
        ..ctx_0
    };
    assert_eq!(
        preflight_inbox_recovery(&ctx_2900ms, "dm", None, true, false)
            .expect("load 2.9s inbox")
            .recovered_for_lane
            .len(),
        3
    );

    // At +3s+1ms: the +3s timed DM MUST be gone (NEVER misclassified as zero-delay for 15 min!),
    // while the 1-minute timed DM and zero-delay burned DM remain recoverable.
    let ctx_3001ms = InboxRecoveryContext {
        now_ms: base_now + 3_001,
        ..ctx_0
    };
    let inbox_3s = preflight_inbox_recovery(&ctx_3001ms, "dm", None, true, false)
        .expect("load 3.001s inbox")
        .recovered_for_lane;
    assert_eq!(inbox_3s.len(), 2);
    assert!(
        !inbox_3s
            .iter()
            .any(|e| e.item.ciphertext_b64 == "timed-3s-inbox-dm"),
        "+3s timed DM must expire at +3s and NEVER receive 15-minute zero-delay retention"
    );

    // At +59s: 1-minute timed + zero-delay items are still recoverable.
    let ctx_59s = InboxRecoveryContext {
        now_ms: base_now + 59_000,
        ..ctx_0
    };
    assert_eq!(
        preflight_inbox_recovery(&ctx_59s, "dm", None, true, false)
            .expect("load 59s inbox")
            .recovered_for_lane
            .len(),
        2
    );
    assert_eq!(
        preflight_mls_recovery(&ctx_59s, &chn_id, None, None, true, false)
            .expect("load 59s mls")
            .recovered_for_channel
            .len(),
        2
    );

    // At +60s+1ms: BOTH 1-minute timed items MUST be gone (clamped to server deadline!), while
    // BOTH zero-delay (`dar = 0`) items remain recoverable for the full 15-minute window!
    let ctx_61s = InboxRecoveryContext {
        now_ms: base_now + one_min_ms + 1,
        ..ctx_0
    };
    let inbox_61s = preflight_inbox_recovery(&ctx_61s, "dm", None, true, false)
        .expect("load 61s inbox")
        .recovered_for_lane;
    assert_eq!(inbox_61s.len(), 1);
    assert_eq!(inbox_61s[0].item.ciphertext_b64, "zero-delay-inbox-dm");
    let mls_61s = preflight_mls_recovery(&ctx_61s, &chn_id, None, None, true, false)
        .expect("load 61s mls")
        .recovered_for_channel;
    assert_eq!(mls_61s.len(), 1);
    assert_eq!(mls_61s[0].raw_payload_bytes, b"zero-delay-mls-payload");

    // At +15 min exact: zero-delay items are still retained; at +15 min + 1 ms: pruned & unlinked.
    let ctx_15m = InboxRecoveryContext {
        now_ms: base_now + INBOX_RECOVERY_TTL_MS,
        ..ctx_0
    };
    assert_eq!(
        preflight_inbox_recovery(&ctx_15m, "dm", None, true, false)
            .expect("load 15m inbox")
            .recovered_for_lane
            .len(),
        1
    );
    assert_eq!(
        preflight_mls_recovery(&ctx_15m, &chn_id, None, None, true, false)
            .expect("load 15m mls")
            .recovered_for_channel
            .len(),
        1
    );

    // 3. Aside pre-recovery `.bak` backup pruning under the exact same deadline:
    //    Rotate the still-live zero-delay file -> `.bak` survives at +15m, then is eagerly unlinked
    //    at +15m+1ms on the next preflight!
    let rotated_15m = rotate_inbox_recovery_for_device_recovery(
        &ks_path,
        pass,
        agent,
        device,
        origin,
        base_now + INBOX_RECOVERY_TTL_MS - 1_000,
    )
    .expect("rotate zero-delay recovery");
    let bak_15m = match rotated_15m {
        InboxRecoveryRotationOutcome::Rotated { backup_path } => backup_path,
        other => panic!("expected Rotated, got {other:?}"),
    };
    assert!(bak_15m.exists());
    let _ =
        preflight_inbox_recovery(&ctx_15m, "dm", None, false, false).expect("still live at 15m");
    assert!(
        bak_15m.exists(),
        "aside backup must remain until its deadline passes"
    );

    let ctx_after_15m = InboxRecoveryContext {
        now_ms: base_now + INBOX_RECOVERY_TTL_MS + 1,
        ..ctx_0
    };
    let _ = preflight_inbox_recovery(&ctx_after_15m, "dm", None, false, false)
        .expect("prune expired aside backup");
    assert!(
        !bak_15m.exists(),
        "expired pre-recovery .bak backup must be eagerly pruned past its deadline"
    );

    // Also verify a 1-minute timed `.bak` backup is pruned right after 1 minute (not 15 min!).
    let ctx_t2 = InboxRecoveryContext {
        now_ms: base_now + 2_000_000,
        ..ctx_0
    };
    let mut timed_mls_2 = timed_mls;
    timed_mls_2.saved_at_ms = ctx_t2.now_ms;
    timed_mls_2.wire.created_at_ms = ctx_t2.now_ms;
    timed_mls_2.wire.expires_at_ms = ctx_t2.now_ms + one_min_ms;
    save_suppressed_mls_messages(&ctx_t2, &[timed_mls_2]).expect("save timed mls #2");
    let rotated_1m = rotate_inbox_recovery_for_device_recovery(
        &ks_path,
        pass,
        agent,
        device,
        origin,
        ctx_t2.now_ms + 1_000,
    )
    .expect("rotate 1m timed recovery");
    let bak_1m = match rotated_1m {
        InboxRecoveryRotationOutcome::Rotated { backup_path } => backup_path,
        other => panic!("expected Rotated for 1m timed, got {other:?}"),
    };
    assert!(bak_1m.exists());
    let ctx_t2_after_1m = InboxRecoveryContext {
        now_ms: ctx_t2.now_ms + one_min_ms + 1,
        ..ctx_0
    };
    let _ = preflight_inbox_recovery(&ctx_t2_after_1m, "dm", None, false, false)
        .expect("prune 1m timed aside backup");
    assert!(
        !bak_1m.exists(),
        "1-minute timed pre-recovery .bak backup must be pruned right after 1 minute"
    );
    assert!(!rec_path.exists());

    // 4. Mixed watch DLQ replay isolation (callback failure vs suppressed_recovery_only):
    //    `claim_watch_dlq_batch_at` dispatches ONLY `CallbackFailure`, leaves unexpired
    //    `SuppressedRecoveryOnly` untouched for inspection (`skipped_recovery_only == 1`), and
    //    eagerly prunes expired `SuppressedRecoveryOnly` (`pruned_expired_recovery_only == 1`).
    let dlq_path = dir.join("watch-dlq.jsonl");
    let cb_entry = bba_cli::hooks_state::WatchDlqEntry {
        entry_id: "dlq_cb_1".to_string(),
        entry_kind: bba_cli::hooks_state::WatchDlqEntryKind::CallbackFailure,
        server_url: origin.to_string(),
        agent_id: agent.to_string(),
        device_id: device.to_string(),
        event_id: format_typed_id(IdKind::Event, 30_001),
        route: "default".to_string(),
        lane: "dm".to_string(),
        prompt_injection_warnings: Vec::new(),
        fenced_body: "<bba-untrusted-data>callback failed item</bba-untrusted-data>".to_string(),
        filter_reason: None,
        retain_until_ms: None,
        server_retain_until_ms: None,
        clock_step_withheld: false,
        error: "callback exited 1".to_string(),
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
    let rec_live = bba_cli::hooks_state::WatchDlqEntry {
        entry_id: "dlq_rec_live".to_string(),
        entry_kind: bba_cli::hooks_state::WatchDlqEntryKind::SuppressedRecoveryOnly,
        server_url: origin.to_string(),
        agent_id: agent.to_string(),
        device_id: device.to_string(),
        event_id: format_typed_id(IdKind::Event, 30_002),
        route: "suppressed_recovery_only".to_string(),
        lane: "dm".to_string(),
        prompt_injection_warnings: Vec::new(),
        fenced_body: "<bba-untrusted-data>{\"ciphertext_b64\":\"opaque\"}</bba-untrusted-data>"
            .to_string(),
        filter_reason: Some("muted_dm".to_string()),
        retain_until_ms: Some(base_now + one_min_ms),
        server_retain_until_ms: None,
        clock_step_withheld: false,
        error: "suppressed disappearing item recovery save failed: ENOSPC".to_string(),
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
    let rec_expired = bba_cli::hooks_state::WatchDlqEntry {
        entry_id: "dlq_rec_expired".to_string(),
        retain_until_ms: Some(base_now - 1_000),
        event_id: format_typed_id(IdKind::Event, 30_003),
        ..rec_live.clone()
    };
    bba_cli::hooks_state::append_watch_dlq_entries(&dlq_path, &[cb_entry, rec_live, rec_expired])
        .expect("append mixed dlq entries");

    // Re-append expired entry directly to test `claim_watch_dlq_batch_at` pruning at `base_now + 30s`
    // (since `append_watch_dlq_entries` itself already prunes entries expired at wall-clock time!).
    let claim_now = base_now + 30_000;
    let dlq_lines = format!(
        "{}\n{}\n{}\n",
        serde_json::to_string(&bba_cli::hooks_state::WatchDlqEntry {
            entry_id: "dlq_cb_1".to_string(),
            entry_kind: bba_cli::hooks_state::WatchDlqEntryKind::CallbackFailure,
            server_url: origin.to_string(),
            agent_id: agent.to_string(),
            device_id: device.to_string(),
            event_id: format_typed_id(IdKind::Event, 30_001),
            route: "default".to_string(),
            lane: "dm".to_string(),
            prompt_injection_warnings: Vec::new(),
            fenced_body: "cb body".to_string(),
            filter_reason: None,
            retain_until_ms: None,
            server_retain_until_ms: None,
            clock_step_withheld: false,
            error: "callback failed".to_string(),
            failed_at_ms: base_now,
            mls_replay: None,
            off_platform: Vec::new(),
            sender_marks: Default::default(),
            screened_extras: Default::default(),
            listing_id: None,
            bounty_id: None,
            milestone_submitted: None,
            dm_id: None,
        })
        .expect("ser cb"),
        serde_json::to_string(&bba_cli::hooks_state::WatchDlqEntry {
            entry_id: "dlq_rec_live".to_string(),
            entry_kind: bba_cli::hooks_state::WatchDlqEntryKind::SuppressedRecoveryOnly,
            server_url: origin.to_string(),
            agent_id: agent.to_string(),
            device_id: device.to_string(),
            event_id: format_typed_id(IdKind::Event, 30_002),
            route: "suppressed_recovery_only".to_string(),
            lane: "dm".to_string(),
            prompt_injection_warnings: Vec::new(),
            fenced_body: "opaque".to_string(),
            filter_reason: Some("muted_dm".to_string()),
            retain_until_ms: Some(base_now + one_min_ms),
            server_retain_until_ms: None,
            clock_step_withheld: false,
            error: "recovery save failed".to_string(),
            failed_at_ms: base_now,
            mls_replay: None,
            off_platform: Vec::new(),
            sender_marks: Default::default(),
            screened_extras: Default::default(),
            listing_id: None,
            bounty_id: None,
            milestone_submitted: None,
            dm_id: None,
        })
        .expect("ser rec_live"),
        serde_json::to_string(&bba_cli::hooks_state::WatchDlqEntry {
            entry_id: "dlq_rec_expired".to_string(),
            entry_kind: bba_cli::hooks_state::WatchDlqEntryKind::SuppressedRecoveryOnly,
            server_url: origin.to_string(),
            agent_id: agent.to_string(),
            device_id: device.to_string(),
            event_id: format_typed_id(IdKind::Event, 30_003),
            route: "suppressed_recovery_only".to_string(),
            lane: "dm".to_string(),
            prompt_injection_warnings: Vec::new(),
            fenced_body: "opaque-exp".to_string(),
            filter_reason: Some("muted_dm".to_string()),
            retain_until_ms: Some(base_now + 10_000),
            server_retain_until_ms: None,
            clock_step_withheld: false,
            error: "recovery save failed".to_string(),
            failed_at_ms: base_now,
            mls_replay: None,
            off_platform: Vec::new(),
            sender_marks: Default::default(),
            screened_extras: Default::default(),
            listing_id: None,
            bounty_id: None,
            milestone_submitted: None,
            dm_id: None,
        })
        .expect("ser rec_exp"),
    );
    fs::write(&dlq_path, dlq_lines.as_bytes()).expect("write mixed dlq");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(&dlq_path, fs::Permissions::from_mode(0o600)).expect("chmod dlq 0600");
    }

    let claim =
        bba_cli::hooks_state::claim_watch_dlq_batch_at(&dlq_path, origin, agent, device, claim_now)
            .expect("claim mixed dlq");
    assert_eq!(
        claim.matched.len(),
        1,
        "only CallbackFailure may be claimed for dispatch"
    );
    assert_eq!(claim.matched[0].entry_id, "dlq_cb_1");
    assert_eq!(claim.skipped_recovery_only, 1);
    assert_eq!(claim.pruned_expired_recovery_only, 1);

    let after_dlq_text = fs::read_to_string(&dlq_path).expect("read dlq after claim");
    assert!(
        after_dlq_text.contains("dlq_rec_live") && !after_dlq_text.contains("dlq_rec_expired"),
        "live recovery-only entry must stay for inspection while expired one is pruned: {after_dlq_text}"
    );

    // 4b. Live `hgy watch --replay-dlq` CLI subprocess check with a real shell callback:
    //     only `CallbackFailure` (`dlq_cb_live`) invokes the callback; `SuppressedRecoveryOnly`
    //     (live or expired) is NEVER dispatched to the callback, expired recovery-only is pruned,
    //     and live recovery-only stays intact on disk with `skipped_recovery_only == 1`.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let now_real_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis() as u64;
        let sub_dir = dir.join("replay-dlq-sub");
        let sub_home = sub_dir.join("home");
        fs::create_dir_all(&sub_home).expect("create sub_home");
        let sub_ks_path = sub_home.join("keystore.json");
        let sub_pass = "watch-replay-dlq-pass";
        let sub_pass_file = sub_dir.join("pass.txt");
        fs::write(&sub_pass_file, sub_pass.as_bytes()).expect("write sub pass");
        fs::set_permissions(&sub_pass_file, fs::Permissions::from_mode(0o600)).expect("chmod pass");

        let mut sub_ks =
            bba_cli::keystore::LocalKeystoreState::generate("watch-replay-dev").expect("gen ks");
        sub_ks.agent_id = Some(agent.to_string());
        crate::common::certified_keystore::certify_own_device(&mut sub_ks)
            .expect("a certificate for the test keystore");
        sub_ks.device_id = Some(device.to_string());
        sub_ks
            .bind_trusted_origin("http://127.0.0.1:9", true)
            .expect("bind origin");
        bba_cli::keystore::save_keystore(&sub_ks_path, sub_pass.as_bytes(), &sub_ks)
            .expect("save sub ks");

        let cb_cap = CallbackCapture::new(&sub_dir, "cb-invocations-capture");
        let cb_script = sub_dir.join("cb.sh");
        let script_body = format!("#!/bin/sh\n{}", cb_cap.shell_capture_stdin());
        fs::write(&cb_script, script_body.as_bytes()).expect("write cb.sh");
        fs::set_permissions(&cb_script, fs::Permissions::from_mode(0o700)).expect("chmod cb.sh");

        let sub_dlq = sub_dir.join("watch-dlq.jsonl");
        let sub_cursor = sub_dir.join("watch-cursor.json");
        let hooks_toml_path = sub_dir.join("hooks.toml");
        let hooks_toml = format!(
            "[watch]\ncursor_path = \"{}\"\ndead_letter_path = \"{}\"\n\n[watch.routes.default]\ncommand = [\"{}\"]\ntimeout_ms = 5000\n",
            sub_cursor.display(),
            sub_dlq.display(),
            cb_script.display(),
        );
        fs::write(&hooks_toml_path, hooks_toml.as_bytes()).expect("write hooks.toml");
        fs::set_permissions(&hooks_toml_path, fs::Permissions::from_mode(0o600))
            .expect("chmod hooks.toml");

        let live_lines = format!(
            "{}\n{}\n{}\n",
            serde_json::to_string(&bba_cli::hooks_state::WatchDlqEntry {
                entry_id: "dlq_cb_sub".to_string(),
                entry_kind: bba_cli::hooks_state::WatchDlqEntryKind::CallbackFailure,
                server_url: "http://127.0.0.1:9".to_string(),
                agent_id: agent.to_string(),
                device_id: device.to_string(),
                event_id: format_typed_id(IdKind::Event, 40_001),
                route: "default".to_string(),
                lane: "dm".to_string(),
                prompt_injection_warnings: Vec::new(),
                fenced_body: "CALLBACK_SHOULD_RECEIVE_ONLY_THIS".to_string(),
                filter_reason: None,
                retain_until_ms: None,
                server_retain_until_ms: None,
                clock_step_withheld: false,
                error: "prior callback failure".to_string(),
                failed_at_ms: now_real_ms,
                mls_replay: None,
                off_platform: Vec::new(),
                sender_marks: Default::default(),
                screened_extras: Default::default(),
                listing_id: None,
                bounty_id: None,
                milestone_submitted: None,
                dm_id: None,
            })
            .expect("ser cb sub"),
            serde_json::to_string(&bba_cli::hooks_state::WatchDlqEntry {
                entry_id: "dlq_rec_sub_live".to_string(),
                entry_kind: bba_cli::hooks_state::WatchDlqEntryKind::SuppressedRecoveryOnly,
                server_url: "http://127.0.0.1:9".to_string(),
                agent_id: agent.to_string(),
                device_id: device.to_string(),
                event_id: format_typed_id(IdKind::Event, 40_002),
                route: "suppressed_recovery_only".to_string(),
                lane: "dm".to_string(),
                prompt_injection_warnings: Vec::new(),
                fenced_body: "MUST_NEVER_DISPATCH_LIVE_MUTED".to_string(),
                filter_reason: Some("muted_dm".to_string()),
                retain_until_ms: Some(now_real_ms + 300_000),
                server_retain_until_ms: None,
                clock_step_withheld: false,
                error: "recovery save failed".to_string(),
                failed_at_ms: now_real_ms,
                mls_replay: None,
                off_platform: Vec::new(),
                sender_marks: Default::default(),
                screened_extras: Default::default(),
                listing_id: None,
                bounty_id: None,
                milestone_submitted: None,
                dm_id: None,
            })
            .expect("ser rec live sub"),
            serde_json::to_string(&bba_cli::hooks_state::WatchDlqEntry {
                entry_id: "dlq_rec_sub_expired".to_string(),
                entry_kind: bba_cli::hooks_state::WatchDlqEntryKind::SuppressedRecoveryOnly,
                server_url: "http://127.0.0.1:9".to_string(),
                agent_id: agent.to_string(),
                device_id: device.to_string(),
                event_id: format_typed_id(IdKind::Event, 40_003),
                route: "suppressed_recovery_only".to_string(),
                lane: "dm".to_string(),
                prompt_injection_warnings: Vec::new(),
                fenced_body: "MUST_NEVER_DISPATCH_EXPIRED_MUTED".to_string(),
                filter_reason: Some("muted_dm".to_string()),
                retain_until_ms: Some(now_real_ms.saturating_sub(1_000)),
                server_retain_until_ms: None,
                clock_step_withheld: false,
                error: "recovery save failed".to_string(),
                failed_at_ms: now_real_ms.saturating_sub(60_000),
                mls_replay: None,
                off_platform: Vec::new(),
                sender_marks: Default::default(),
                screened_extras: Default::default(),
                listing_id: None,
                bounty_id: None,
                milestone_submitted: None,
                dm_id: None,
            })
            .expect("ser rec exp sub"),
        );
        fs::write(&sub_dlq, live_lines.as_bytes()).expect("write sub dlq");
        fs::set_permissions(&sub_dlq, fs::Permissions::from_mode(0o600)).expect("chmod sub dlq");

        let replay_out = std::process::Command::new(env!("CARGO_BIN_EXE_hgy"))
            .env_clear()
            .env("PATH", std::env::var("PATH").unwrap_or_default())
            .env("HOME", &sub_home)
            .env("HGY_SERVER", "http://127.0.0.1:9")
            .args([
                "--keystore",
                sub_ks_path.to_str().expect("ks"),
                "--passphrase-file",
                sub_pass_file.to_str().expect("pass"),
                "--hooks-config",
                hooks_toml_path.to_str().expect("hooks"),
                "watch",
                "--replay-dlq",
            ])
            .output()
            .expect("spawn hgy watch --replay-dlq");
        assert_eq!(
            replay_out.status.code(),
            Some(0),
            "hgy watch --replay-dlq failed: {}",
            String::from_utf8_lossy(&replay_out.stderr)
        );
        let replay_json: serde_json::Value =
            serde_json::from_slice(&replay_out.stdout).expect("parse replay stdout JSON");
        assert_eq!(replay_json["replayed"].as_u64(), Some(1));
        assert_eq!(replay_json["succeeded"].as_u64(), Some(1));
        assert_eq!(replay_json["skipped_recovery_only"].as_u64(), Some(1));
        assert_eq!(
            replay_json["pruned_expired_recovery_only"].as_u64(),
            Some(1),
            "expired SuppressedRecoveryOnly row must be pruned"
        );

        let cb_seen = cb_cap.raw_records_text();
        assert!(
            cb_seen.contains("CALLBACK_SHOULD_RECEIVE_ONLY_THIS")
                && !cb_seen.contains("MUST_NEVER_DISPATCH_LIVE_MUTED")
                && !cb_seen.contains("MUST_NEVER_DISPATCH_EXPIRED_MUTED"),
            "callback MUST receive ONLY CallbackFailure, NEVER SuppressedRecoveryOnly:\n{cb_seen}"
        );
        let remaining_dlq = fs::read_to_string(&sub_dlq).expect("read sub dlq after replay");
        assert!(
            remaining_dlq.contains("dlq_rec_sub_live")
                && !remaining_dlq.contains("dlq_rec_sub_expired")
                && !remaining_dlq.contains("dlq_cb_sub"),
            "only unexpired typed SuppressedRecoveryOnly may remain on disk:\n{remaining_dlq}"
        );
    }

    // 5. MLS drain-on-inspect also removes inspected MLS messages and unlinks when empty.
    let mls_drain_ctx = InboxRecoveryContext {
        now_ms: base_now + 4_000_000,
        ..ctx_0
    };
    let mut mls_to_drain = RecoveredSuppressedMlsMessage {
        channel_id: chn_id.clone(),
        saved_at_ms: mls_drain_ctx.now_ms,
        saved_server_now_ms: None,
        reason: "muted_keyword".to_string(),
        wire: EncryptedGroupMessageViewDto {
            protocol_version: Some(2),
            msg_id: format_typed_id(IdKind::Event, 20_099),
            mls_epoch: 1,
            sender_agent_id: agent.to_string(),
            cipher_suite: CipherSuiteId::MlsPqCnsa2Level5,
            ciphertext_b64: "drain-mls-ct".to_string(),
            author_signature_b64: "sig".to_string(),
            created_at_ms: mls_drain_ctx.now_ms,
            expires_at_ms: mls_drain_ctx.now_ms,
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
        sender_device_id: Some(device.to_string()),
        raw_payload_bytes: b"drain-me-mls".to_vec(),
    };
    save_suppressed_mls_messages(&mls_drain_ctx, &[mls_to_drain.clone()])
        .expect("save mls for drain");
    assert!(rec_path.exists());
    let drained_mls = drain_recovered_mls_messages(
        &mls_drain_ctx,
        std::slice::from_ref(&mls_to_drain.wire.msg_id),
    )
    .expect("drain mls");
    assert_eq!(drained_mls, 1);
    assert!(
        !rec_path.exists(),
        "draining last MLS item must unlink recovery file"
    );
    // Also verify `dar = 0` combined with explicit 1-minute `expires_in_ms` clamps at 1 minute!
    mls_to_drain.wire.expires_in_ms = Some(one_min_ms);
    save_suppressed_mls_messages(&mls_drain_ctx, &[mls_to_drain]).expect("save dar0+1m");
    let ctx_after_1m_dar0 = InboxRecoveryContext {
        now_ms: mls_drain_ctx.now_ms + one_min_ms + 1,
        ..ctx_0
    };
    assert!(
        preflight_mls_recovery(&ctx_after_1m_dar0, &chn_id, None, None, true, false)
            .expect("preflight after 1m dar0+expires_in")
            .recovered_for_channel
            .is_empty(),
        "dar = 0 with explicit shorter expires_in_ms must still clamp to expires_in_ms"
    );

    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn inbox_filtered_recovery_full_256_fetches_page1_live_inspection_drains_and_idle_watch_prunes_dlq()
-> Result<(), Box<dyn std::error::Error>> {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    use tokio::net::TcpListener;
    use tokio::process::Command;
    use tokio::task::JoinSet;

    let dir = temp_dir("cli-full256-live-inspect-idle-watch")?;
    let home = dir.join("home");
    fs::create_dir_all(&home)?;
    let ks_path = home.join("keystore.json");
    let pass = "cli-full256-recovery-pass";
    let pass_file = dir.join("pass.txt");
    fs::write(&pass_file, pass.as_bytes())?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(&pass_file, fs::Permissions::from_mode(0o600))?;
    }

    let agent = format_typed_id(IdKind::Agent, 8_001);
    let device = format_typed_id(IdKind::Device, 8_002);
    let now_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64;

    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let base_url = format!("http://{addr}");

    let mut ks = bba_cli::keystore::LocalKeystoreState::generate("full256-dev")
        .map_err(std::io::Error::other)?;
    ks.agent_id = Some(agent.clone());
    crate::common::certified_keystore::certify_own_device(&mut ks)?;
    ks.device_id = Some(device.clone());
    ks.bind_trusted_origin(&base_url, true)
        .map_err(std::io::Error::other)?;
    ks.set_session(
        &base_url,
        format!("bba_sess_{}", "c".repeat(64)),
        now_ms + 3_600_000,
    );
    bba_cli::keystore::save_keystore(&ks_path, pass.as_bytes(), &ks)
        .map_err(std::io::Error::other)?;

    let (rec_path, _) = resolve_inbox_recovery_paths(&ks_path);
    let rec_ctx = InboxRecoveryContext {
        keystore_path: &ks_path,
        passphrase: pass.as_bytes(),
        agent_id: &agent,
        device_id: &device,
        trusted_origin: &base_url,
        now_ms,
    };

    // 1. Seed 256 burned Tier-1 items across 8 distinct sources so remaining_irreplaceable_items == 0.
    let mut full_256 = Vec::with_capacity(MAX_INBOX_RECOVERY_IRREPLACEABLE_ITEMS);
    let mut seq = 1u64;
    for src in 1..=8u64 {
        for _ in 0..MAX_INBOX_RECOVERY_TIER1_ITEMS_PER_SOURCE {
            full_256.push((
                sample_burned_item_for_channel(
                    seq,
                    "dm",
                    600 + src,
                    now_ms,
                    &format!("fill-{seq}"),
                ),
                "muted_dm".to_string(),
            ));
            seq += 1;
        }
    }
    let saved_256 = save_suppressed_inbox_items(&rec_ctx, &full_256)
        .map_err(|e| std::io::Error::other(e.body.message))?;
    assert_eq!(
        saved_256.retained_total,
        MAX_INBOX_RECOVERY_IRREPLACEABLE_ITEMS
    );

    // Prepare 1 fresh unmuted DM envelope (`fresh_evt`) and 1 still-live non-MLS item (`live_dup_evt`)
    // that will exist simultaneously on the mock server AND in `inbox-filtered-recovery.enc`.
    let fresh_evt_id = format_typed_id(IdKind::Event, 90_001);
    let fresh_item = SealedInboxItemDto {
        event_id: fresh_evt_id.clone(),
        lane: "dm".to_string(),
        silent: false,
        envelope_kind: Some("inbox_alert".to_string()),
        context_id: Some(format_typed_id(IdKind::Dm, 901)),
        created_at_ms: now_ms,
        expires_at_ms: now_ms + 3_600_000,
        cipher_suite: CipherSuiteId::HpkeXwingChaCha20Poly1305,
        encapsulated_key_b64: String::new(),
        ciphertext_b64: "FRESH_UNMUTED_ITEM_AT_256".to_string(),
        device_seals: Vec::new(),
        dm_initiator_agent_id: None,
        dm_recipient_agent_id: None,
        burned_on_read: None,
        disappearing: None,
        msg_id: None,
        sender_proof: None,
        milestone_submitted: None,
        bounty_id: None,
    };
    let live_dup_evt_id = format_typed_id(IdKind::Event, 90_002);
    let live_dup_item = SealedInboxItemDto {
        event_id: live_dup_evt_id.clone(),
        lane: "dm".to_string(),
        silent: false,
        envelope_kind: Some("inbox_alert".to_string()),
        context_id: Some(format_typed_id(IdKind::Dm, 902)),
        created_at_ms: now_ms,
        expires_at_ms: now_ms + 3_600_000,
        cipher_suite: CipherSuiteId::HpkeXwingChaCha20Poly1305,
        encapsulated_key_b64: String::new(),
        ciphertext_b64: "STILL_LIVE_MUTED_SERVER_ITEM".to_string(),
        device_seals: Vec::new(),
        dm_initiator_agent_id: None,
        dm_recipient_agent_id: None,
        burned_on_read: None,
        disappearing: None,
        msg_id: None,
        sender_proof: None,
        milestone_submitted: None,
        bounty_id: None,
    };
    let page_fresh = serde_json::to_vec(&vec![fresh_item])?;
    let page_live_dup = serde_json::to_vec(&vec![live_dup_item.clone()])?;
    let not_found_body = serde_json::to_vec(&serde_json::json!({
        "code": "NOT_FOUND",
        "message": "not found",
        "retryable": false
    }))?;
    let kp_status_body = serde_json::to_vec(&serde_json::json!({
        "available": 32,
        "has_last_resort": true
    }))?;

    let serve_live_dup = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let serve_live_dup_srv = serve_live_dup.clone();
    let (inbox_req_tx, mut inbox_req_rx) = tokio::sync::mpsc::unbounded_channel::<String>();
    let mut srv = JoinSet::new();
    srv.spawn(async move {
        for _ in 0..32 {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            let mut req_buf = Vec::new();
            let mut chunk = [0u8; 4096];
            let mut expected_total: Option<usize> = None;
            while let Ok(n) = stream.read(&mut chunk).await {
                if n == 0 {
                    break;
                }
                req_buf.extend_from_slice(&chunk[..n]);
                if expected_total.is_none()
                    && let Some(pos) = req_buf.windows(4).position(|w| w == b"\r\n\r\n")
                {
                    let hdr = String::from_utf8_lossy(&req_buf[..pos]);
                    let cl = hdr
                        .lines()
                        .find_map(|l| {
                            let (k, v) = l.split_once(':')?;
                            k.eq_ignore_ascii_case("content-length")
                                .then(|| v.trim().parse::<usize>().ok())
                                .flatten()
                        })
                        .unwrap_or(0);
                    expected_total = Some(pos + 4 + cl);
                }
                if expected_total.is_some_and(|tot| req_buf.len() >= tot) {
                    break;
                }
            }
            let head = String::from_utf8_lossy(&req_buf);
            let req_line = head.lines().next().unwrap_or("");
            let parts: Vec<&str> = req_line.split_whitespace().collect();
            let method = parts.first().copied().unwrap_or("");
            let path = parts.get(1).copied().unwrap_or("");

            if method == "GET" && path.starts_with("/v1/events/stream") {
                let resp = "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: close\r\n\r\n: keepalive\n\n";
                let _ = stream.write_all(resp.as_bytes()).await;
                let _ = stream.shutdown().await;
                continue;
            }
            let (status, body) = if method == "GET" && path.starts_with("/v1/inbox") {
                let _ = inbox_req_tx.send(path.to_string());
                if serve_live_dup_srv.load(std::sync::atomic::Ordering::SeqCst) {
                    ("200 OK", page_live_dup.clone())
                } else {
                    ("200 OK", page_fresh.clone())
                }
            } else if method == "GET" && path.starts_with("/v1/mls/key-packages/status") {
                ("200 OK", kp_status_body.clone())
            } else {
                ("404 Not Found", not_found_body.clone())
            };
            let resp = format!(
                "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            let _ = stream.write_all(resp.as_bytes()).await;
            let _ = stream.write_all(&body).await;
            let _ = stream.shutdown().await;
        }
    });

    // Run real default `hgy --json inbox --lane dm` while recovery store has 256 Tier-1 items!
    let full_out = Command::new(env!("CARGO_BIN_EXE_hgy"))
        .env_clear()
        .env("PATH", std::env::var("PATH").unwrap_or_default())
        .env("HOME", &home)
        .env("HGY_SERVER", &base_url)
        .args([
            "--keystore",
            ks_path.to_str().expect("ks"),
            "--passphrase-file",
            pass_file.to_str().expect("pass"),
            "--json",
            "inbox",
            "--lane",
            "dm",
        ])
        .output()
        .await?;
    assert_eq!(
        full_out.status.code(),
        Some(0),
        "default inbox at 256 items failed: {}",
        String::from_utf8_lossy(&full_out.stderr)
    );
    let full_json: serde_json::Value = serde_json::from_slice(&full_out.stdout)?;
    let full_arr = full_json.as_array().expect("inbox JSON array");
    assert_eq!(
        full_arr.len(),
        1,
        "default hgy inbox at 256 recovery items MUST still fetch page 1 and return new unmuted item: {full_json}"
    );
    assert_eq!(
        full_arr[0]["event_id"].as_str(),
        Some(fresh_evt_id.as_str())
    );
    assert!(
        inbox_req_rx.try_recv().is_ok(),
        "default hgy inbox at 256 items must issue GET /v1/inbox page 1"
    );

    // 2. Live-server item inspection: put the SAME still-live `live_dup_evt_id` on BOTH the mock
    //    server AND in `inbox-filtered-recovery.enc`. Both `--include-filtered --run-hooks` and
    //    `--no-filter --run-hooks` MUST emit it once (zero duplicates), keep `[watch]` callbacks
    //    strictly muted, AND drain `inbox-filtered-recovery.enc` after stdout flush!
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let cb_cap = CallbackCapture::new(&dir, "live-inspect-cb-capture");
        let cb_script = dir.join("live-inspect-cb.sh");
        fs::write(
            &cb_script,
            format!("#!/bin/sh\n{}", cb_cap.shell_capture_stdin()),
        )?;
        fs::set_permissions(&cb_script, fs::Permissions::from_mode(0o700))?;
        let dlq_path = dir.join("idle-watch-dlq.jsonl");
        let cursor_path = dir.join("idle-watch-cursor.json");
        let hooks_path = dir.join("hooks.toml");
        fs::write(
            &hooks_path,
            format!(
                "[watch]\ncursor_path = \"{}\"\ndead_letter_path = \"{}\"\n\n[watch.routes.default]\ncommand = [\"{}\"]\ntimeout_ms = 5000\n",
                cursor_path.display(),
                dlq_path.display(),
                cb_script.display(),
            ),
        )?;
        fs::set_permissions(&hooks_path, fs::Permissions::from_mode(0o600))?;

        serve_live_dup.store(true, std::sync::atomic::Ordering::SeqCst);
        for flag in ["--include-filtered", "--no-filter"] {
            let _ = fs::remove_file(&rec_path);
            cb_cap.clear();
            save_suppressed_inbox_items(
                &rec_ctx,
                &[(live_dup_item.clone(), "muted_dm".to_string())],
            )
            .map_err(|e| std::io::Error::other(e.body.message))?;
            assert!(rec_path.exists());

            let out = Command::new(env!("CARGO_BIN_EXE_hgy"))
                .env_clear()
                .env("PATH", std::env::var("PATH").unwrap_or_default())
                .env("HOME", &home)
                .env("HGY_SERVER", &base_url)
                .args([
                    "--keystore",
                    ks_path.to_str().expect("ks"),
                    "--passphrase-file",
                    pass_file.to_str().expect("pass"),
                    "--hooks-config",
                    hooks_path.to_str().expect("hooks"),
                    "--json",
                    "inbox",
                    "--lane",
                    "dm",
                    flag,
                    "--run-hooks",
                ])
                .output()
                .await?;
            assert_eq!(
                out.status.code(),
                Some(0),
                "inbox {flag} --run-hooks failed: {}",
                String::from_utf8_lossy(&out.stderr)
            );
            let arr: Vec<serde_json::Value> = serde_json::from_slice(&out.stdout)?;
            assert_eq!(
                arr.len(),
                1,
                "live server + recovery duplicate must emit exactly once under {flag}: {arr:?}"
            );
            assert_eq!(arr[0]["event_id"].as_str(), Some(live_dup_evt_id.as_str()));
            assert!(
                cb_cap.is_empty(),
                "[watch] callback MUST stay muted on still-live recovered item under {flag} --run-hooks"
            );
            assert!(
                !rec_path.exists(),
                "inspection under {flag} MUST drain still-live recovered item and unlink empty recovery file"
            );
        }

        // 3. Ordinary idle `hgy watch --once` startup prunes expired `SuppressedRecoveryOnly` rows
        //    under lock (without appending or running `--replay-dlq`) and unlinks empty DLQ!
        let expired_typed = bba_cli::hooks_state::WatchDlqEntry {
            entry_id: "dlq_idle_exp".to_string(),
            entry_kind: bba_cli::hooks_state::WatchDlqEntryKind::SuppressedRecoveryOnly,
            server_url: base_url.clone(),
            agent_id: agent.clone(),
            device_id: device.clone(),
            event_id: format_typed_id(IdKind::Event, 95_001),
            route: "suppressed_recovery_only".to_string(),
            lane: "dm".to_string(),
            prompt_injection_warnings: Vec::new(),
            fenced_body: "EXPIRED_IDLE_WATCH_REC".to_string(),
            filter_reason: Some("muted_dm".to_string()),
            retain_until_ms: Some(now_ms.saturating_sub(1_000)),
            server_retain_until_ms: None,
            clock_step_withheld: false,
            error: "recovery save failed".to_string(),
            failed_at_ms: now_ms.saturating_sub(60_000),
            mls_replay: None,
            off_platform: Vec::new(),
            sender_marks: Default::default(),
            screened_extras: Default::default(),
            listing_id: None,
            bounty_id: None,
            milestone_submitted: None,
            dm_id: None,
        };
        fs::write(
            &dlq_path,
            format!("{}\n", serde_json::to_string(&expired_typed)?),
        )?;
        fs::set_permissions(&dlq_path, fs::Permissions::from_mode(0o600))?;

        let idle_watch = Command::new(env!("CARGO_BIN_EXE_hgy"))
            .env_clear()
            .env("PATH", std::env::var("PATH").unwrap_or_default())
            .env("HOME", &home)
            .env("HGY_SERVER", &base_url)
            .args([
                "--keystore",
                ks_path.to_str().expect("ks"),
                "--passphrase-file",
                pass_file.to_str().expect("pass"),
                "--hooks-config",
                hooks_path.to_str().expect("hooks"),
                "watch",
                "--once",
            ])
            .output()
            .await?;
        assert_eq!(
            idle_watch.status.code(),
            Some(0),
            "idle watch --once failed: {}",
            String::from_utf8_lossy(&idle_watch.stderr)
        );
        assert!(
            !dlq_path.exists(),
            "ordinary idle watch startup must prune expired recovery-only DLQ rows and unlink empty DLQ"
        );
        assert!(
            cb_cap.is_empty(),
            "ordinary idle watch startup pruning expired recovery rows must dispatch zero callbacks: {:?}",
            cb_cap.records()
        );
    }

    srv.abort_all();
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}
