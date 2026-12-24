//! Integration and mock-HTTP CLI tests for encrypted inbox-recovery Argon2id key caching
//! (`InboxRecoveryKeyCache`) and HTTP `Date` server-clock tiering + local deadline translation:
//! - Reusing one `InboxRecoveryKeyCache` across `save`, `preflight`, `tighten`, and `drain`
//!   (both inbox envelopes and direct-read MLS entries) performs strictly 1 Argon2id derivation
//!   while remaining 100% wire-interoperable with uncached opens.
//! - Extreme negative client clock skew (`-2 hours` behind server): Tier-1 protection under
//!   Tier-0 floods, short `3 s` `Some(false)` local expiry (never stretched to 15 min), and
//!   legacy `burned_on_read == None` classification.
//! - Extreme positive client clock skew (`+2 hours` ahead of server): Tier-0 refetchable items
//!   remain Tier 0 across reload/merge (no false Tier-1 promotion), `10-minute` `Some(false)`
//!   items remain recoverable locally (never immediately pruned on save), and deadline tightening
//!   tracks translated local time accurately.
//! - Sub-second IMF-fixdate truncation neutrality on NTP-synced hosts (`local_now ∈ [S, S + 999]`)
//!   plus `+999 ms` keep-side boundary for Tier-1 classification.
//! - Hostile far-past and far-future `Date` headers can never extend local retention past
//!   `saved_at_ms + INBOX_RECOVERY_TTL_MS`.
//! - MLS `mls_entry_retain_until_ms`, `is_irreplaceable_suppressed_mls_message_at_server_time`,
//!   and `callback_failure_retain_until_ms_at_server_time` under `+/- 2 hour` skew.
//! - End-to-end mock-HTTP CLI tests for `hgy inbox` (multi-page + follow-up `--include-filtered`)
//!   and `hgy watch --once` (SSE) with skewed `Date` response headers verifying the one-time
//!   large-clock-skew stderr warning and accurate local retention under `+2 hour` skew.

use bba_cli::client::HTTP_DATE_TRUNCATION_SLACK_MS;
use bba_cli::hooks_state::callback_failure_retain_deadlines_for_item_at_server_time;
use bba_cli::inbox_recovery::{
    INBOX_RECOVERY_TTL_MS, InboxRecoveryContext, RecoveredSuppressedInboxItem,
    RecoveredSuppressedMlsMessage, drain_recovered_inbox_items_cached,
    drain_recovered_mls_messages_cached, inbox_entry_retain_until_ms,
    is_irreplaceable_suppressed_item_at_server_time,
    is_irreplaceable_suppressed_mls_message_at_server_time, mls_entry_retain_until_ms,
    preflight_inbox_recovery, preflight_inbox_recovery_cached, preflight_mls_recovery_cached,
    resolve_inbox_recovery_paths, save_suppressed_inbox_items_with_cursors_cached,
    save_suppressed_mls_messages_with_fingerprints_cached,
    tighten_existing_recovered_inbox_deadlines_cached,
    tighten_existing_recovered_mls_deadlines_cached, translate_server_deadline_to_local,
};
use bba_cli::keystore::{LocalKeystoreState, save_keystore};
use bba_cli::mls_state::{acquire_mls_state_lock, load_or_init_mls_state};
use bba_crypto::{
    ExpectedMlsDeviceIdentity, HpkePublicKey, InboxRecoveryKeyCache, MlsAgentClient,
    PersonalStateDeviceKey, PqHpkeBox, RootIdentity, WelcomeJoinOutcome,
    seal_multi_device_personal_state,
};
use bba_proto::{
    ApiErrorBody, CipherSuiteId, DmListResponseDto, DmStatus, DmViewDto,
    EncryptedGroupMessageViewDto, ErrorCode, IdKind, MlsAppPayloadV2, MutedAccountEntry,
    MutedKeywordEntry, PersonalMutesStateV1, PersonalStateViewDto, SealedInboxItemDto,
    WIRE_PROTOCOL_VERSION_V2, b64_encode, encode_mls_app_payload_v2, format_typed_id,
};
use serde_json::Value;
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncBufReadExt as _, AsyncWriteExt as _, BufReader};
use tokio::net::TcpListener;
use tokio::process::Command;
use tokio::sync::oneshot;
use tokio::task::JoinSet;

fn temp_dir(label: &str) -> std::io::Result<PathBuf> {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "hgy-rec-cache-skew-{label}-{}-{nanos}",
        std::process::id()
    ));
    fs::create_dir_all(&dir)?;
    fs::canonicalize(&dir)
}

fn write_mode(path: &Path, contents: &[u8], mode: u32) -> std::io::Result<()> {
    fs::write(path, contents)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(path, fs::Permissions::from_mode(mode))?;
    }
    Ok(())
}

fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

fn hgy_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_hgy"))
}

/// Format a Unix epoch millisecond timestamp as RFC 9110 IMF-fixdate (whole-second GMT).
fn format_imf_fixdate(unix_ms: u64) -> String {
    let secs = unix_ms / 1_000;
    let days = (secs / 86_400) as i64;
    let rem = secs % 86_400;
    let hour = rem / 3_600;
    let min = (rem % 3_600) / 60;
    let sec = rem % 60;
    // Howard Hinnant's civil_from_days algorithm (inverse of days_from_civil).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + i64::from(month <= 2);
    // 1970-01-01 was Thursday (index 4 where Sun=0..Sat=6).
    let dow_idx = (days + 4).rem_euclid(7) as usize;
    const DOW: [&str; 7] = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"];
    const MON: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    format!(
        "{}, {:02} {} {:04} {:02}:{:02}:{:02} GMT",
        DOW[dow_idx],
        day,
        MON[(month - 1) as usize],
        year,
        hour,
        min,
        sec
    )
}

fn make_inbox_item(
    seq: u64,
    sender_seq: u64,
    created_at_ms: u64,
    expires_at_ms: u64,
    burned_on_read: Option<bool>,
) -> SealedInboxItemDto {
    SealedInboxItemDto {
        event_id: format_typed_id(IdKind::Event, seq),
        lane: "dm".to_string(),
        silent: false,
        created_at_ms,
        expires_at_ms,
        cipher_suite: CipherSuiteId::HpkeMlKem1024P384Aes256Gcm,
        encapsulated_key_b64: "enc".to_string(),
        ciphertext_b64: format!("ct-{seq}"),
        device_seals: Vec::new(),
        envelope_kind: Some("dm_request".to_string()),
        context_id: Some(format_typed_id(IdKind::Dm, sender_seq)),
        dm_initiator_agent_id: Some(format_typed_id(IdKind::Agent, sender_seq)),
        dm_recipient_agent_id: Some(format_typed_id(IdKind::Agent, 9_000)),
        burned_on_read,
        disappearing: None,
        msg_id: None,
    }
}

fn make_mls_wire(
    seq: u64,
    sender_id: &str,
    created_at_ms: u64,
    expires_at_ms: u64,
    expires_in_ms: Option<u64>,
    delete_after_read_ms: Option<u64>,
) -> EncryptedGroupMessageViewDto {
    EncryptedGroupMessageViewDto {
        protocol_version: Some(2),
        msg_id: format_typed_id(IdKind::Event, seq),
        mls_epoch: 1,
        sender_agent_id: sender_id.to_string(),
        cipher_suite: CipherSuiteId::MlsPqCnsa2Level5,
        ciphertext_b64: format!("mls-ct-{seq}"),
        author_signature_b64: "sig".to_string(),
        created_at_ms,
        expires_at_ms,
        silent: false,
        expires_in_ms,
        delete_after_read_ms,
        signing_domain: None,
        scheduled_id: None,
        deliver_at_ms: None,
        signed_at_ms: None,
        client_nonce_b64: None,
        topic: None,
    }
}

#[allow(
    clippy::too_many_arguments,
    reason = "test helper building a sealed dm_request inbox envelope with explicit expiry and burned_on_read"
)]
fn seal_dm_request_item(
    event_id: &str,
    dm_id: &str,
    sender_agent_id: &str,
    recipient_agent_id: &str,
    recipient_ks: &LocalKeystoreState,
    created_at_ms: u64,
    expires_at_ms: u64,
    burned_on_read: Option<bool>,
    plaintext_body: &str,
) -> Result<SealedInboxItemDto, Box<dyn std::error::Error>> {
    let mut hpke = PqHpkeBox::for_suite(recipient_ks.device.hpke_suite)?;
    let aad = format!("dmreq:{sender_agent_id}:{recipient_agent_id}");
    let recip_pk = HpkePublicKey::new(recipient_ks.device.hpke_public_key.clone());
    let (enc, ct) = hpke.seal_oneshot(
        &recip_pk,
        b"bba-dm-request-v1",
        aad.as_bytes(),
        plaintext_body.as_bytes(),
    )?;
    Ok(SealedInboxItemDto {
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
    })
}

fn seal_mutes_view(
    bob_ks: &LocalKeystoreState,
    bob_agent_id: &str,
    bob_device_id: &str,
    mutes: &PersonalMutesStateV1,
) -> Result<PersonalStateViewDto, Box<dyn std::error::Error>> {
    let plain = serde_json::to_vec(mutes)?;
    let dev_key = PersonalStateDeviceKey {
        device_id: bob_device_id,
        cipher_suite: bob_ks.device.hpke_suite,
        hpke_pubkey: &bob_ks.device.hpke_public_key,
    };
    let sealed = seal_multi_device_personal_state(
        bob_agent_id,
        "mutes",
        1,
        bob_device_id,
        &[dev_key],
        &plain,
    )?;
    Ok(PersonalStateViewDto {
        protocol_version: WIRE_PROTOCOL_VERSION_V2,
        signature_suite: CipherSuiteId::MlDsa87,
        cipher_suite: sealed.cipher_suite,
        encapsulated_key_b64: b64_encode(&sealed.encapsulated_key),
        ciphertext_b64: b64_encode(&sealed.ciphertext),
        version: 1,
        expected_version: 1,
    })
}

#[test]
fn inbox_recovery_key_cache_reuses_single_kdf_across_preflight_save_tighten_and_drain() {
    let dir = temp_dir("key-cache-reuse").expect("temp dir");
    let ks_path = dir.join("keystore.json");
    let pass = b"recovery-cache-reuse-pass-42";
    let agent = format_typed_id(IdKind::Agent, 9_000);
    let device = format_typed_id(IdKind::Device, 9_100);
    let origin = "http://127.0.0.1:9111";
    let base_now = 1_780_000_000_000u64;

    let ctx = InboxRecoveryContext {
        keystore_path: &ks_path,
        passphrase: pass,
        agent_id: &agent,
        device_id: &device,
        trusted_origin: origin,
        now_ms: base_now,
    };

    let mut cache = InboxRecoveryKeyCache::default();
    let item1 = make_inbox_item(1001, 11, base_now, base_now + 600_000, Some(false));
    let item2 = make_inbox_item(1002, 12, base_now, base_now + 600_000, Some(false));

    // 1. Cold save derives Argon2id once.
    save_suppressed_inbox_items_with_cursors_cached(
        &ctx,
        &[(item1.clone(), "muted_account".to_string(), Vec::new())],
        Some(base_now),
        Some(&mut cache),
    )
    .expect("cold save");
    assert_eq!(
        cache.kdf_derivations(),
        1,
        "cold save must perform exactly 1 Argon2id derivation"
    );

    // 2. Subsequent preflight, second save, tighten, and drain reuse the cached key (0 extra KDFs).
    let pf = preflight_inbox_recovery_cached(&ctx, "dm", None, true, true, Some(&mut cache))
        .expect("warm preflight");
    assert_eq!(pf.recovered_for_lane.len(), 1);
    assert_eq!(cache.kdf_derivations(), 1);

    save_suppressed_inbox_items_with_cursors_cached(
        &ctx,
        &[(item2.clone(), "muted_account".to_string(), Vec::new())],
        Some(base_now),
        Some(&mut cache),
    )
    .expect("warm second save");
    assert_eq!(cache.kdf_derivations(), 1);

    let tightened = tighten_existing_recovered_inbox_deadlines_cached(
        &ctx,
        &[(item2.event_id.clone(), Some(false), base_now + 120_000)],
        Some(base_now),
        Some(&mut cache),
    )
    .expect("warm tighten");
    assert_eq!(tightened, 1);
    assert_eq!(cache.kdf_derivations(), 1);

    let drained = drain_recovered_inbox_items_cached(
        &ctx,
        std::slice::from_ref(&item1.event_id),
        Some(base_now),
        Some(&mut cache),
    )
    .expect("warm drain");
    assert_eq!(drained, 1);
    assert_eq!(cache.kdf_derivations(), 1);

    // 3. MLS save/preflight/tighten/drain on the exact same store ALSO reuse the same warm key.
    let chn_id = format_typed_id(IdKind::Channel, 9_200);
    let mls_entry = RecoveredSuppressedMlsMessage {
        channel_id: chn_id.clone(),
        saved_at_ms: base_now,
        saved_server_now_ms: Some(base_now),
        reason: "muted_keyword".to_string(),
        wire: make_mls_wire(
            2001,
            &format_typed_id(IdKind::Agent, 13),
            base_now,
            base_now + 600_000,
            Some(600_000),
            Some(600_000),
        ),
        sender_device_id: Some(format_typed_id(IdKind::Device, 13)),
        raw_payload_bytes: b"mls-secret".to_vec(),
    };
    save_suppressed_mls_messages_with_fingerprints_cached(
        &ctx,
        std::slice::from_ref(&mls_entry),
        &[],
        Some(base_now),
        Some(&mut cache),
    )
    .expect("warm mls save");
    let pf_mls =
        preflight_mls_recovery_cached(&ctx, &chn_id, None, None, true, true, Some(&mut cache))
            .expect("warm mls preflight");
    assert_eq!(pf_mls.recovered_for_channel.len(), 1);
    let tightened_mls = tighten_existing_recovered_mls_deadlines_cached(
        &ctx,
        &[(
            mls_entry.wire.msg_id.clone(),
            base_now + 90_000,
            Some(90_000),
            Some(90_000),
        )],
        Some(base_now),
        Some(&mut cache),
    )
    .expect("warm mls tighten");
    assert_eq!(tightened_mls, 1);
    let drained_mls = drain_recovered_mls_messages_cached(
        &ctx,
        std::slice::from_ref(&mls_entry.wire.msg_id),
        Some(base_now),
        Some(&mut cache),
    )
    .expect("warm mls drain");
    assert_eq!(drained_mls, 1);
    assert_eq!(
        cache.kdf_derivations(),
        1,
        "all 9 inbox + MLS recovery operations must reuse the single warm Argon2id key"
    );

    // 4. Uncached open (passing no cache) must decrypt the exact remaining entry cleanly.
    let uncached_pf =
        preflight_inbox_recovery(&ctx, "dm", None, true, false).expect("uncached interop open");
    assert_eq!(uncached_pf.recovered_for_lane.len(), 1);
    assert_eq!(
        uncached_pf.recovered_for_lane[0].item.event_id,
        item2.event_id
    );
    assert_eq!(
        uncached_pf.recovered_for_lane[0].item.expires_at_ms,
        base_now + 120_000
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn http_date_server_clock_skew_tiering_translation_truncation_and_hostile_bounds() {
    let dir = temp_dir("skew-math").expect("temp dir");
    let ks_path = dir.join("keystore.json");
    let pass = b"skew-math-pass-42";
    let agent = format_typed_id(IdKind::Agent, 9_000);
    let device = format_typed_id(IdKind::Device, 9_101);
    let origin = "http://127.0.0.1:9112";
    let server_now = 1_780_000_000_000u64;
    let two_hours_ms = 2 * 3_600_000u64;

    // 1. NTP-synced sub-second HTTP Date truncation neutrality (`local_now ∈ [S, S + 999]`):
    //    no artificial +850 ms drift on synchronized hosts!
    let synced_local = server_now + 850;
    let short_exp = synced_local + 2_200;
    assert_eq!(
        translate_server_deadline_to_local(short_exp, server_now, synced_local),
        short_exp,
        "NTP-synced host inside [server_date, server_date + 999] must have zero truncation drift"
    );
    assert_eq!(
        translate_server_deadline_to_local(server_now + 3_000, server_now, server_now),
        server_now + 3_000,
        "exact whole-second equality must return raw server deadline unchanged"
    );

    // 2. `+999 ms` IMF-fixdate keep-side boundary for Tier-1 classification:
    let near_boundary_item = make_inbox_item(
        1,
        1,
        server_now,
        server_now + INBOX_RECOVERY_TTL_MS + 500,
        Some(false),
    );
    assert!(
        is_irreplaceable_suppressed_item_at_server_time(
            &near_boundary_item,
            server_now - two_hours_ms,
            Some(server_now)
        ),
        "item expiring at server_date + 15m + 500ms must stay protected in Tier 1 under +999ms slack"
    );
    let just_outside_item = make_inbox_item(
        2,
        1,
        server_now,
        server_now + INBOX_RECOVERY_TTL_MS + HTTP_DATE_TRUNCATION_SLACK_MS + 1,
        Some(false),
    );
    assert!(
        !is_irreplaceable_suppressed_item_at_server_time(
            &just_outside_item,
            server_now + two_hours_ms,
            Some(server_now)
        ),
        "item expiring past server_date + 15m + 999ms must classify as Tier 0 even under +2h local skew"
    );

    // 3. Extreme NEGATIVE client clock skew (`-2 hours` behind server):
    let local_neg = server_now - two_hours_ms;
    let ctx_neg = InboxRecoveryContext {
        keystore_path: &ks_path,
        passphrase: pass,
        agent_id: &agent,
        device_id: &device,
        trusted_origin: origin,
        now_ms: local_neg,
    };
    let mut cache = InboxRecoveryKeyCache::default();
    let tier1_10m = make_inbox_item(10, 10, server_now, server_now + 600_000, Some(false));
    let timed_3s = make_inbox_item(11, 11, server_now, server_now + 3_000, Some(false));
    let explicit_burned = make_inbox_item(12, 12, server_now, server_now - 50, Some(true));
    let absent_expired = make_inbox_item(14, 14, server_now, server_now - 50, None);
    let legacy_10m = make_inbox_item(13, 13, server_now, server_now + 600_000, None);
    let mut neg_batch = vec![
        (tier1_10m.clone(), "muted_account".to_string(), Vec::new()),
        (timed_3s.clone(), "muted_account".to_string(), Vec::new()),
        (
            explicit_burned.clone(),
            "muted_account".to_string(),
            Vec::new(),
        ),
        (
            absent_expired.clone(),
            "muted_account".to_string(),
            Vec::new(),
        ),
        (legacy_10m.clone(), "muted_account".to_string(), Vec::new()),
    ];
    // Flood with 80 Tier-0 refetchable items (`server_now + 1h`) — must NOT evict `tier1_10m`.
    for i in 0..80u64 {
        neg_batch.push((
            make_inbox_item(
                100 + i,
                500 + i,
                server_now,
                server_now + 3_600_000,
                Some(false),
            ),
            "muted_account".to_string(),
            Vec::new(),
        ));
    }
    save_suppressed_inbox_items_with_cursors_cached(
        &ctx_neg,
        &neg_batch,
        Some(server_now),
        Some(&mut cache),
    )
    .expect("save under -2h skew");

    // At local_neg + 2.5s: all four special items are live; `tier1_10m` is marked Tier 1.
    let pf_neg_2500 = preflight_inbox_recovery_cached(
        &InboxRecoveryContext {
            now_ms: local_neg + 2_500,
            ..ctx_neg
        },
        "dm",
        None,
        true,
        false,
        Some(&mut cache),
    )
    .expect("preflight -2h at +2.5s");
    let e_tier1 = pf_neg_2500
        .recovered_for_lane
        .iter()
        .find(|e| e.item.event_id == tier1_10m.event_id)
        .expect("10-min item must survive Tier-0 flood under -2h skew");
    assert!(
        e_tier1.irreplaceable,
        "10-min item must be Tier 1 under -2h skew"
    );
    assert_eq!(e_tier1.saved_server_now_ms, Some(server_now));
    assert!(
        pf_neg_2500
            .recovered_for_lane
            .iter()
            .any(|e| e.item.event_id == timed_3s.event_id),
        "3s timed item must still be live at +2.5s local"
    );

    // At local_neg + 3.5s: `timed_3s` MUST be expired & pruned (NOT held for 15 min!).
    let pf_neg_3500 = preflight_inbox_recovery_cached(
        &InboxRecoveryContext {
            now_ms: local_neg + 3_500,
            ..ctx_neg
        },
        "dm",
        None,
        true,
        false,
        Some(&mut cache),
    )
    .expect("preflight -2h at +3.5s");
    assert!(
        !pf_neg_3500
            .recovered_for_lane
            .iter()
            .any(|e| e.item.event_id == timed_3s.event_id),
        "3s Some(false) item must expire in 3s local time even under -2h client skew"
    );
    // At local_neg + 12 min: `explicit_burned` (`Some(true)`, 15m) still lives, while
    // `absent_expired` (`None`, `server_now - 50`) and `legacy_10m` (`None`, 10m) are expired.
    let pf_neg_12m = preflight_inbox_recovery_cached(
        &InboxRecoveryContext {
            now_ms: local_neg + 12 * 60_000,
            ..ctx_neg
        },
        "dm",
        None,
        true,
        false,
        Some(&mut cache),
    )
    .expect("preflight -2h at +12m");
    assert!(
        pf_neg_12m
            .recovered_for_lane
            .iter()
            .any(|e| e.item.event_id == explicit_burned.event_id),
        "explicit burned_on_read=Some(true) item must retain 15 min under -2h skew"
    );
    assert!(
        !pf_neg_12m
            .recovered_for_lane
            .iter()
            .any(|e| e.item.event_id == absent_expired.event_id),
        "absent burned_on_read=None item past expires_at_ms must NOT get legacy 15 min retention"
    );
    assert!(
        !pf_neg_12m
            .recovered_for_lane
            .iter()
            .any(|e| e.item.event_id == legacy_10m.event_id),
        "absent burned_on_read=None 10-min item must expire at 10 min under -2h skew"
    );

    // 4. Extreme POSITIVE client clock skew (`+2 hours` ahead of server):
    let dir_pos = temp_dir("skew-pos").expect("temp dir pos");
    let ks_pos = dir_pos.join("keystore.json");
    let local_pos = server_now + two_hours_ms;
    let ctx_pos = InboxRecoveryContext {
        keystore_path: &ks_pos,
        passphrase: pass,
        agent_id: &agent,
        device_id: &device,
        trusted_origin: origin,
        now_ms: local_pos,
    };
    let mut cache_pos = InboxRecoveryKeyCache::default();
    let tier0_1h = make_inbox_item(201, 20, server_now, server_now + 3_600_000, Some(false));
    let timed_10m = make_inbox_item(202, 21, server_now, server_now + 600_000, Some(false));
    save_suppressed_inbox_items_with_cursors_cached(
        &ctx_pos,
        &[
            (tier0_1h.clone(), "muted_account".to_string(), Vec::new()),
            (timed_10m.clone(), "muted_account".to_string(), Vec::new()),
        ],
        Some(server_now),
        Some(&mut cache_pos),
    )
    .expect("save under +2h skew");

    // Reloading from disk MUST keep `tier0_1h` in Tier 0 (no false Tier-1 promotion!) AND keep
    // `timed_10m` alive (not immediately pruned despite `expires_at_ms < local_pos`!).
    let pf_pos = preflight_inbox_recovery_cached(
        &InboxRecoveryContext {
            now_ms: local_pos + 1_000,
            ..ctx_pos
        },
        "dm",
        None,
        true,
        false,
        Some(&mut cache_pos),
    )
    .expect("preflight +2h after reload");
    let e_tier0 = pf_pos
        .recovered_for_lane
        .iter()
        .find(|e| e.item.event_id == tier0_1h.event_id)
        .expect("1h item retained under +2h skew");
    assert!(
        !e_tier0.irreplaceable,
        "1h refetchable item must NOT be falsely promoted to Tier 1 on reload under +2h skew"
    );
    let e_10m = pf_pos
        .recovered_for_lane
        .iter()
        .find(|e| e.item.event_id == timed_10m.event_id)
        .expect("10-min Some(false) item must NOT be immediately pruned under +2h skew");
    assert!(e_10m.irreplaceable);
    // Under +2h skew (`local_pos > server_now + 999`), server_ref_ms = server_now + 999 (never late!).
    assert_eq!(
        inbox_entry_retain_until_ms(e_10m),
        local_pos + 600_000 - HTTP_DATE_TRUNCATION_SLACK_MS
    );

    // Tightening `timed_10m` to `server_now + 30s` must keep it live at +28s and expire it at +30s!
    let tightened = tighten_existing_recovered_inbox_deadlines_cached(
        &InboxRecoveryContext {
            now_ms: local_pos + 5_000,
            ..ctx_pos
        },
        &[(timed_10m.event_id.clone(), Some(false), server_now + 30_000)],
        Some(server_now + 5_000),
        Some(&mut cache_pos),
    )
    .expect("tighten under +2h skew");
    assert_eq!(tightened, 1);
    let pf_pos_28s = preflight_inbox_recovery_cached(
        &InboxRecoveryContext {
            now_ms: local_pos + 28_000,
            ..ctx_pos
        },
        "dm",
        None,
        true,
        false,
        Some(&mut cache_pos),
    )
    .expect("preflight +2h at +28s");
    assert!(
        pf_pos_28s
            .recovered_for_lane
            .iter()
            .any(|e| e.item.event_id == timed_10m.event_id),
        "tightened 30s item must still be live at +28s local under +2h skew"
    );
    let pf_pos_30s = preflight_inbox_recovery_cached(
        &InboxRecoveryContext {
            now_ms: local_pos + 30_000,
            ..ctx_pos
        },
        "dm",
        None,
        true,
        false,
        Some(&mut cache_pos),
    )
    .expect("preflight +2h at +30s");
    assert!(
        !pf_pos_30s
            .recovered_for_lane
            .iter()
            .any(|e| e.item.event_id == timed_10m.event_id),
        "tightened 30s item must expire by +30s local under +2h skew"
    );

    // 5. Hostile far-past and far-future `Date` headers NEVER extend retention past `saved_at + 15m`.
    let hostile_past_entry = RecoveredSuppressedInboxItem {
        saved_at_ms: server_now,
        saved_server_now_ms: Some(1_000_000),
        reason: "muted_account".to_string(),
        irreplaceable: true,
        source_cursors: Vec::new(),
        item: make_inbox_item(301, 30, server_now, server_now + 60_000, Some(false)),
    };
    assert_eq!(
        inbox_entry_retain_until_ms(&hostile_past_entry),
        server_now + INBOX_RECOVERY_TTL_MS,
        "hostile far-past Date must NEVER extend retention past local saved_at_ms + 15 min"
    );
    let hostile_future_burned = RecoveredSuppressedInboxItem {
        saved_at_ms: server_now,
        saved_server_now_ms: Some(server_now + 365 * 86_400_000),
        reason: "muted_account".to_string(),
        irreplaceable: true,
        source_cursors: Vec::new(),
        item: make_inbox_item(302, 30, server_now, server_now, Some(true)),
    };
    assert_eq!(
        inbox_entry_retain_until_ms(&hostile_future_burned),
        server_now + INBOX_RECOVERY_TTL_MS,
        "burned Some(true) item must always keep local saved_at_ms + 15 min even under hostile future Date"
    );

    // 6. MLS `mls_entry_retain_until_ms`, `is_irreplaceable_suppressed_mls_message_at_server_time`,
    //    and `callback_failure_retain_deadlines_for_item_at_server_time` under +/- 2h skew:
    let chn = format_typed_id(IdKind::Channel, 9_300);
    let sender = format_typed_id(IdKind::Agent, 40);
    let mls_1h_wire = make_mls_wire(401, &sender, server_now, server_now + 3_600_000, None, None);
    let mls_10m_wire = make_mls_wire(
        402,
        &sender,
        server_now,
        server_now + 600_000,
        Some(600_000),
        None,
    );
    let mls_dar0_5m_wire =
        make_mls_wire(403, &sender, server_now, server_now, Some(300_000), Some(0));
    assert!(
        !is_irreplaceable_suppressed_mls_message_at_server_time(
            &mls_1h_wire,
            local_pos,
            Some(server_now)
        ),
        "1h MLS message must stay Tier 0 under +2h skew"
    );
    assert!(
        is_irreplaceable_suppressed_mls_message_at_server_time(
            &mls_10m_wire,
            local_neg,
            Some(server_now)
        ),
        "10m MLS message must classify irreplaceable under -2h skew"
    );
    let mls_10m_pos_entry = RecoveredSuppressedMlsMessage {
        channel_id: chn.clone(),
        saved_at_ms: local_pos,
        saved_server_now_ms: Some(server_now),
        reason: "muted_keyword".to_string(),
        wire: mls_10m_wire,
        sender_device_id: None,
        raw_payload_bytes: b"p".to_vec(),
    };
    assert_eq!(
        mls_entry_retain_until_ms(&mls_10m_pos_entry),
        local_pos + 600_000 - HTTP_DATE_TRUNCATION_SLACK_MS
    );
    let mls_dar0_5m_pos_entry = RecoveredSuppressedMlsMessage {
        channel_id: chn,
        saved_at_ms: local_pos,
        saved_server_now_ms: Some(server_now),
        reason: "muted_keyword".to_string(),
        wire: mls_dar0_5m_wire,
        sender_device_id: None,
        raw_payload_bytes: b"p".to_vec(),
    };
    assert_eq!(
        mls_entry_retain_until_ms(&mls_dar0_5m_pos_entry),
        local_pos + 300_000 - HTTP_DATE_TRUNCATION_SLACK_MS,
        "dar=0 MLS message with 5m expires_in_ms must translate hard expiry cleanly under +2h skew"
    );

    assert_eq!(
        callback_failure_retain_deadlines_for_item_at_server_time(
            server_now,
            server_now + 86_400_000,
            Some(false),
            None,
            local_pos,
            Some(server_now),
        )
        .0,
        None,
        "24h non-disappearing item must remain unbounded in callback DLQ even under +2h local skew"
    );
    assert_eq!(
        callback_failure_retain_deadlines_for_item_at_server_time(
            server_now,
            server_now + 600_000,
            Some(false),
            Some(true),
            local_pos,
            Some(server_now),
        )
        .0,
        Some(local_pos + 600_000 - HTTP_DATE_TRUNCATION_SLACK_MS),
        "10m disappearing item in callback DLQ must translate cleanly under +2h local skew"
    );
    assert_eq!(
        callback_failure_retain_deadlines_for_item_at_server_time(
            server_now,
            server_now + 3_000,
            Some(false),
            Some(true),
            local_neg,
            Some(server_now),
        )
        .0,
        Some(local_neg + 3_000),
        "3s disappearing item in callback DLQ must expire in 3s under -2h local skew"
    );

    let _ = fs::remove_dir_all(&dir);
    let _ = fs::remove_dir_all(&dir_pos);
}

#[tokio::test]
async fn cli_inbox_and_watch_warn_once_and_retain_suppressed_items_under_skewed_http_date()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = temp_dir("mock-http-skew")?;
    let pass = "skew-cli-e2e-pass-42";
    let ks_path = dir.join("keystore.json");
    let mls_path = dir.join("mls-state.enc");
    let hooks_path = dir.join("hooks.toml");

    let alice_id = format_typed_id(IdKind::Agent, 88_101);
    let bob_id = format_typed_id(IdKind::Agent, 88_102);
    let bob_dev = format_typed_id(IdKind::Device, 88_202);
    let dm_id = format_typed_id(IdKind::Dm, 88_301);

    let mut bob_ks = LocalKeystoreState::generate("bob-skew-dev").map_err(std::io::Error::other)?;
    bob_ks.agent_id = Some(bob_id.clone());
    bob_ks.device_id = Some(bob_dev.clone());

    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let base_url = format!("http://{}", listener.local_addr()?);
    let local_now = now_unix_ms();
    bob_ks
        .bind_trusted_origin(&base_url, true)
        .map_err(std::io::Error::other)?;
    bob_ks.set_session(
        &base_url,
        format!("bba_sess_{}", "b".repeat(64)),
        local_now + 3_600_000,
    );
    save_keystore(&ks_path, pass.as_bytes(), &bob_ks).map_err(std::io::Error::other)?;

    // Mute Alice so her DM requests are suppressed locally by both `hgy inbox` and `hgy watch`.
    let mutes_state = PersonalMutesStateV1 {
        muted_accounts: vec![MutedAccountEntry {
            agent_id: alice_id.clone(),
            created_at_ms: local_now,
            expires_at_ms: None,
        }],
        ..PersonalMutesStateV1::default()
    };
    let mutes_body =
        serde_json::to_vec(&seal_mutes_view(&bob_ks, &bob_id, &bob_dev, &mutes_state)?)?;

    // Simulate a server whose clock is 2 hours BEHIND the client (`local_now` is +2h ahead!).
    // A 10-minute `Some(false)` disappearing item has `expires_at_ms = server_now + 10 min`,
    // which is 1h 50m IN THE PAST relative to `local_now`! Without HTTP `Date` anchoring it
    // would be pruned immediately on save and lost forever.
    let two_hours_ms = 2 * 3_600_000u64;
    let server_now = ((local_now - two_hours_ms) / 1_000) * 1_000;
    let skewed_date_hdr = format_imf_fixdate(server_now);

    let evt_page1_id = format_typed_id(IdKind::Event, 88_901);
    let evt_page2_id = format_typed_id(IdKind::Event, 88_902);
    let evt_sse_id = format_typed_id(IdKind::Event, 88_903);

    let page1_item = seal_dm_request_item(
        &evt_page1_id,
        &dm_id,
        &alice_id,
        &bob_id,
        &bob_ks,
        server_now,
        server_now + 600_000,
        Some(false),
        "SKEWED_INBOX_PAGE1_TEN_MIN_BODY",
    )?;
    let page2_item = seal_dm_request_item(
        &evt_page2_id,
        &dm_id,
        &alice_id,
        &bob_id,
        &bob_ks,
        server_now,
        server_now + 3_600_000,
        Some(false),
        "SKEWED_INBOX_PAGE2_ONE_HOUR_BODY",
    )?;
    let sse_item = seal_dm_request_item(
        &evt_sse_id,
        &dm_id,
        &alice_id,
        &bob_id,
        &bob_ks,
        server_now,
        server_now + 600_000,
        Some(false),
        "SKEWED_WATCH_SSE_TEN_MIN_BODY",
    )?;

    let page1_body = serde_json::to_vec(&vec![page1_item])?;
    let page2_body = serde_json::to_vec(&vec![page2_item])?;
    let sse_json = serde_json::to_string(&sse_item)?;
    let inbox_empty = Arc::new(AtomicBool::new(false));
    let inbox_empty_srv = Arc::clone(&inbox_empty);
    let skewed_date_srv = skewed_date_hdr.clone();
    let evt_sse_id_srv = evt_sse_id.clone();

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
                    if path_no_query == "/v1/events/stream" {
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nDate: {skewed_date_srv}\r\nContent-Type: text/event-stream\r\nConnection: close\r\n\r\nid: {evt_sse_id_srv}\ndata: {sse_json}\n\n"
                        );
                        let _ = stream.write_all(resp.as_bytes()).await;
                        let _ = stream.flush().await;
                        continue;
                    }
                    let (status, extra_headers, body) = if path_no_query == "/v1/state/mutes" {
                        (200, String::new(), mutes_body.clone())
                    } else if path_no_query == "/v1/inbox" {
                        if inbox_empty_srv.load(Ordering::SeqCst) {
                            (200, String::new(), b"[]".to_vec())
                        } else if path.contains("since=cur_page_2") {
                            (200, String::new(), page2_body.clone())
                        } else {
                            (
                                200,
                                "X-BBA-Has-More: true\r\nX-BBA-Next-Cursor: cur_page_2\r\n"
                                    .to_string(),
                                page1_body.clone(),
                            )
                        }
                    } else {
                        let err = ApiErrorBody::new(ErrorCode::NotFound, "mock route not found");
                        (404, String::new(), serde_json::to_vec(&err).unwrap_or_default())
                    };
                    let reason = if status == 200 { "OK" } else { "Not Found" };
                    let resp_head = format!(
                        "HTTP/1.1 {status} {reason}\r\nDate: {skewed_date_srv}\r\n{extra_headers}Content-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        body.len()
                    );
                    let _ = stream.write_all(resp_head.as_bytes()).await;
                    let _ = stream.write_all(&body).await;
                    let _ = stream.flush().await;
                }
            }
        }
    });

    // 1. Default `hgy inbox --lane dm` fetches TWO pages with the +2h skewed Date header:
    //    - Must emit the large-clock-skew warning EXACTLY ONCE across the 2 pages.
    //    - Must retain BOTH suppressed items locally (`evt_page1_id` Tier 1, `evt_page2_id` Tier 0)
    //      with `saved_server_now_ms` populated (never pruning `evt_page1_id` despite `expires_at_ms < local_now`).
    let inbox_default = Command::new(hgy_bin())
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
            "--limit",
            "50",
        ])
        .output()
        .await?;
    assert_eq!(
        inbox_default.status.code(),
        Some(0),
        "default skewed hgy inbox failed: {}",
        String::from_utf8_lossy(&inbox_default.stderr)
    );
    let inbox_stderr = String::from_utf8_lossy(&inbox_default.stderr);
    let skew_warn_count = inbox_stderr
        .matches("hgy inbox: warning: local clock is ~")
        .count();
    assert_eq!(
        skew_warn_count, 1,
        "expected exactly one large-clock-skew warning across 2 inbox pages, got {skew_warn_count}: {inbox_stderr}"
    );
    assert!(
        inbox_stderr.contains("ahead of server HTTP Date"),
        "expected direction 'ahead of server HTTP Date' in stderr: {inbox_stderr}"
    );

    let rec_ctx = InboxRecoveryContext {
        keystore_path: &ks_path,
        passphrase: pass.as_bytes(),
        agent_id: &bob_id,
        device_id: &bob_dev,
        trusted_origin: &base_url,
        now_ms: now_unix_ms(),
    };
    let pf_after_inbox = preflight_inbox_recovery(&rec_ctx, "dm", None, true, false)?;
    assert_eq!(
        pf_after_inbox.recovered_for_lane.len(),
        2,
        "both suppressed items (10m Tier 1 + 1h Tier 0) must be retained under +2h skew"
    );
    let saved_p1 = pf_after_inbox
        .recovered_for_lane
        .iter()
        .find(|e| e.item.event_id == evt_page1_id)
        .expect("10-min page-1 item retained");
    let saved_p2 = pf_after_inbox
        .recovered_for_lane
        .iter()
        .find(|e| e.item.event_id == evt_page2_id)
        .expect("1h page-2 item retained");
    assert!(saved_p1.irreplaceable, "10-min item must be Tier 1");
    assert!(
        !saved_p2.irreplaceable,
        "1h item must stay Tier 0 even under +2h skew"
    );
    assert!(saved_p1.saved_server_now_ms.is_some());
    assert!(saved_p2.saved_server_now_ms.is_some());

    // 2. Server drops inbox (`[]`), follow-up `hgy inbox --lane dm --include-filtered --json`
    //    MUST recover and return both muted items intact (and drain them cleanly).
    inbox_empty.store(true, Ordering::SeqCst);
    let inbox_recover = Command::new(hgy_bin())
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
        inbox_recover.status.code(),
        Some(0),
        "skewed --include-filtered recovery failed: {}",
        String::from_utf8_lossy(&inbox_recover.stderr)
    );
    let recovered_json: Value = serde_json::from_slice(&inbox_recover.stdout)?;
    let arr = recovered_json
        .as_array()
        .expect("inbox --json must output JSON array");
    assert_eq!(
        arr.len(),
        2,
        "both muted skewed items must be recovered intact: {recovered_json}"
    );
    let recovered_ids: Vec<&str> = arr.iter().filter_map(|v| v["event_id"].as_str()).collect();
    assert!(recovered_ids.contains(&evt_page1_id.as_str()));
    assert!(recovered_ids.contains(&evt_page2_id.as_str()));

    // 3. `hgy watch --once` against SSE endpoint emitting the same +2h skewed `Date` header:
    //    - Emits `hgy watch: warning: local clock is ~... ahead of server HTTP Date` once.
    //    - Retains the muted 10-min SSE item in encrypted local recovery as Tier 1 with
    //      `saved_server_now_ms.is_some()`.
    let dlq_path = dir.join("watch-dlq.jsonl");
    let cursor_path = dir.join("watch-cursor.json");
    let hooks_toml = format!(
        "[watch]\nlanes = [\"dm\"]\ndead_letter_path = \"{}\"\ncursor_path = \"{}\"\n",
        dlq_path.display(),
        cursor_path.display(),
    );
    write_mode(&hooks_path, hooks_toml.as_bytes(), 0o600)?;
    let watch_out = Command::new(hgy_bin())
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
            "watch",
            "--once",
        ])
        .output()
        .await?;
    assert_eq!(
        watch_out.status.code(),
        Some(0),
        "skewed hgy watch --once failed: {}",
        String::from_utf8_lossy(&watch_out.stderr)
    );
    let watch_stderr = String::from_utf8_lossy(&watch_out.stderr);
    assert!(
        watch_stderr.contains("hgy watch: warning: local clock is ~")
            && watch_stderr.contains("ahead of server HTTP Date"),
        "expected watch skew warning in stderr: {watch_stderr}"
    );
    let pf_after_watch = preflight_inbox_recovery(&rec_ctx, "dm", None, true, false)?;
    let saved_sse = pf_after_watch
        .recovered_for_lane
        .iter()
        .find(|e| e.item.event_id == evt_sse_id)
        .expect("muted 10-min SSE item must be retained under +2h skew");
    assert!(saved_sse.irreplaceable);
    assert!(saved_sse.saved_server_now_ms.is_some());

    let _ = stop_tx.send(());
    while tasks.join_next().await.is_some() {}
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

/// Real 2-party PQ-MLS direct-read E2E test under `+2 hour` positive client clock skew:
/// - Default `hgy dm read` decrypts and mutes both a 30-minute Tier-0 refetchable DM (saved into
///   `mls-state.enc`'s `cached_messages`) and a 10-minute Tier-1 disappearing DM (saved into
///   `inbox-filtered-recovery.enc`'s `mls_entries`), advancing the OpenMLS receive ratchet while
///   emitting zero plaintext on stdout.
/// - Immediate follow-up `hgy dm read --include-filtered --json` (after the server drops the
///   10-minute DM and serves only the 30-minute DM) recovers **both** messages cleanly with exact
///   untouched wire `created_at_ms` / `expires_at_ms` timestamps.
/// - Also verifies `pending_undecrypted` retains 30-minute timed rows under `+2h` skew and drops
///   them once the server clock passes `dto.expires_at_ms`.
#[tokio::test]
async fn cli_dm_read_skewed_http_date_preserves_cached_and_recovered_mls_messages_and_pending()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = temp_dir("dm-read-skew-mls")?;
    let pass = "dm-read-skew-pass-42";
    let ks_path = dir.join("keystore.json");
    let mls_path = dir.join("mls-state.enc");

    let alice_raw = 91_101u64;
    let alice_dev_raw = 91_201u64;
    let bob_raw = 91_102u64;
    let bob_dev_raw = 91_202u64;
    let dm_raw = 91_301u64;
    let chn_raw = 91_401u64;
    let alice_id = format_typed_id(IdKind::Agent, alice_raw);
    let bob_id = format_typed_id(IdKind::Agent, bob_raw);
    let bob_dev_id = format_typed_id(IdKind::Device, bob_dev_raw);
    let dm_id = format_typed_id(IdKind::Dm, dm_raw);
    let chn_id = format_typed_id(IdKind::Channel, chn_raw);

    let mut bob_ks =
        LocalKeystoreState::generate("bob-dm-skew-dev").map_err(std::io::Error::other)?;
    bob_ks.agent_id = Some(bob_id.clone());
    bob_ks.device_id = Some(bob_dev_id.clone());
    let bob_signer = bob_ks.device_signer().map_err(std::io::Error::other)?;
    let bob_sig_pk = bob_signer.public_key_bytes().to_vec();

    let alice_signer = RootIdentity::generate()?;
    let alice_sig_pk = alice_signer.public_key_bytes().to_vec();
    let mut alice_mls = MlsAgentClient::new_bound(alice_raw, alice_dev_raw, &alice_signer)?;
    let mut bob_mls = MlsAgentClient::new_bound(bob_raw, bob_dev_raw, &bob_signer)?;
    let bob_kp = bob_mls.create_key_package_bytes(false)?;
    let mut alice_grp = alice_mls.create_group_for_ds()?;
    let bob_expected = ExpectedMlsDeviceIdentity {
        agent_id: bob_raw,
        device_id: bob_dev_raw,
        device_signing_pubkey: bob_sig_pk.clone(),
    };
    let staged = alice_mls.stage_add_members_from_key_package_bytes(
        &mut alice_grp,
        &[(bob_kp.as_slice(), &bob_expected)],
    )?;
    alice_mls.merge_pending_commit(&mut alice_grp)?;
    let joined_gid = match bob_mls.join_from_welcome_bytes(
        &staged.welcome_bytes,
        Some(&staged.ratchet_tree_bytes),
        |aid, did| {
            if aid == alice_raw && did == alice_dev_raw {
                Some(alice_sig_pk.clone())
            } else if aid == bob_raw && did == bob_dev_raw {
                Some(bob_sig_pk.clone())
            } else {
                None
            }
        },
    )? {
        WelcomeJoinOutcome::Joined(grp) => grp.group_id().as_slice().to_vec(),
        WelcomeJoinOutcome::AlreadyJoined { group_id, .. } => group_id,
    };

    let p30 = encode_mls_app_payload_v2(&MlsAppPayloadV2::Message {
        body: "SKEWED_30M_CACHED_SECRET_PHRASE_BODY".to_string(),
        reply_to: None,
        quote: None,
    })?;
    let p10 = encode_mls_app_payload_v2(&MlsAppPayloadV2::Message {
        body: "SKEWED_10M_RECOVERED_SECRET_PHRASE_BODY".to_string(),
        reply_to: None,
        quote: None,
    })?;
    let ct_30 = alice_mls.encrypt_application_bytes(&mut alice_grp, &p30)?;
    let ct_10 = alice_mls.encrypt_application_bytes(&mut alice_grp, &p10)?;
    let cur_epoch = alice_grp.epoch().as_u64();

    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let base_url = format!("http://{}", listener.local_addr()?);
    let local_now = now_unix_ms();
    let two_hours_ms = 2 * 3_600_000u64;
    let server_now = ((local_now - two_hours_ms) / 1_000) * 1_000;
    let skewed_date_hdr = format_imf_fixdate(server_now);

    bob_ks
        .bind_trusted_origin(&base_url, true)
        .map_err(std::io::Error::other)?;
    bob_ks.set_session(
        &base_url,
        format!("bba_sess_{}", "c".repeat(64)),
        local_now + 3_600_000,
    );
    save_keystore(&ks_path, pass.as_bytes(), &bob_ks).map_err(std::io::Error::other)?;

    let lock = acquire_mls_state_lock(&mls_path).map_err(std::io::Error::other)?;
    let mut loaded = load_or_init_mls_state(
        &mls_path,
        pass.as_bytes(),
        &bob_id,
        &bob_dev_id,
        &base_url,
        &bob_signer,
        local_now,
        &lock,
    )
    .map_err(std::io::Error::other)?;
    loaded.state.key_packages_uploaded = true;
    let mut gmap = BTreeMap::new();
    gmap.insert(chn_id.clone(), joined_gid);
    loaded
        .persist_groups_with_client_locked(&bob_mls, &gmap, pass.as_bytes(), local_now, &lock)
        .map_err(std::io::Error::other)?;
    drop(lock);

    let msg_30_id = format_typed_id(IdKind::Event, 91_901);
    let msg_10_id = format_typed_id(IdKind::Event, 91_902);
    let msg_30 = EncryptedGroupMessageViewDto {
        protocol_version: Some(2),
        msg_id: msg_30_id.clone(),
        mls_epoch: cur_epoch,
        sender_agent_id: alice_id.clone(),
        cipher_suite: CipherSuiteId::MlsPqCnsa2Level5,
        ciphertext_b64: b64_encode(&ct_30),
        author_signature_b64: "sig30".to_string(),
        created_at_ms: server_now,
        expires_at_ms: server_now + 30 * 60_000,
        silent: false,
        expires_in_ms: Some(30 * 60_000),
        delete_after_read_ms: None,
        signing_domain: None,
        scheduled_id: None,
        deliver_at_ms: None,
        signed_at_ms: None,
        client_nonce_b64: None,
        topic: None,
    };
    let msg_10 = EncryptedGroupMessageViewDto {
        protocol_version: Some(2),
        msg_id: msg_10_id.clone(),
        mls_epoch: cur_epoch,
        sender_agent_id: alice_id.clone(),
        cipher_suite: CipherSuiteId::MlsPqCnsa2Level5,
        ciphertext_b64: b64_encode(&ct_10),
        author_signature_b64: "sig10".to_string(),
        created_at_ms: server_now + 100,
        expires_at_ms: server_now + 10 * 60_000,
        silent: false,
        expires_in_ms: Some(10 * 60_000),
        delete_after_read_ms: Some(10 * 60_000),
        signing_domain: None,
        scheduled_id: None,
        deliver_at_ms: None,
        signed_at_ms: None,
        client_nonce_b64: None,
        topic: None,
    };

    // Unit-check `pending_undecrypted` under +2h skew using `msg_30`:
    {
        let mut pending_state = loaded.state.clone();
        pending_state.record_pending_undecrypted_message_with_headroom_at_server_time(
            &chn_id,
            &msg_30,
            local_now,
            Some(server_now),
            0,
            0,
        );
        let pre =
            pending_state.pending_undecrypted_for_channel_by_local_deadline(&chn_id, local_now);
        assert_eq!(
            pre.len(),
            1,
            "30-min pending row must survive +2h positive client skew"
        );
        assert_eq!(
            pre[0].expires_at_ms, msg_30.expires_at_ms,
            "wire DTO expires_at_ms inside pending_undecrypted must remain untouched"
        );
        let live_srv = pending_state.pending_undecrypted_for_channel_at_server_time(
            &chn_id,
            local_now + 60_000,
            Some(server_now + 60_000),
        );
        assert_eq!(live_srv.len(), 1);
        let expired_srv = pending_state.pending_undecrypted_for_channel_at_server_time(
            &chn_id,
            local_now + 60_000,
            Some(server_now + 31 * 60_000),
        );
        assert!(
            expired_srv.is_empty(),
            "pending row must drop once server clock advances past dto.expires_at_ms"
        );
    }

    let mut mutes_state = PersonalMutesStateV1::default();
    mutes_state.muted_keywords.push(MutedKeywordEntry {
        phrase: "secret_phrase".to_string(),
        case_sensitive: false,
        created_at_ms: server_now,
        expires_at_ms: None,
    });
    let mutes_body = serde_json::to_vec(&seal_mutes_view(
        &bob_ks,
        &bob_id,
        &bob_dev_id,
        &mutes_state,
    )?)?;
    let dms_list_body = serde_json::to_vec(&DmListResponseDto {
        dms: vec![DmViewDto {
            dm_id: dm_id.clone(),
            initiator_agent_id: alice_id.clone(),
            recipient_agent_id: bob_id.clone(),
            status: DmStatus::Active,
            group_id: Some(chn_id.clone()),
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
            created_at_ms: server_now,
            updated_at_ms: server_now,
            expires_at_ms: server_now + 86_400_000,
            receipt_only: false,
            terminal_receipt_reason: None,
            receipt_sha384_hex: None,
            reply_by_ms: None,
            reply_state: None,
            reply_price_cents: None,
            silent: false,
            initiator_verified_identity: None,
        }],
        next_cursor: None,
    })?;
    let both_msgs_body = serde_json::to_vec(&vec![msg_30.clone(), msg_10.clone()])?;
    let only_30m_body = serde_json::to_vec(&vec![msg_30.clone()])?;
    let drop_10m_on_server = Arc::new(AtomicBool::new(false));
    let drop_10m_srv = Arc::clone(&drop_10m_on_server);
    let skewed_date_srv = skewed_date_hdr.clone();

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
                    let path = req_line.split_whitespace().nth(1).unwrap_or("/").to_string();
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
                    let (status, body): (u16, Vec<u8>) = if path_no_query == "/v1/state/mutes" {
                        (200, mutes_body.clone())
                    } else if path_no_query == "/v1/dms" {
                        (200, dms_list_body.clone())
                    } else if path_no_query.starts_with("/v1/dms/")
                        && path_no_query.ends_with("/messages")
                    {
                        if drop_10m_srv.load(Ordering::SeqCst) {
                            (200, only_30m_body.clone())
                        } else {
                            (200, both_msgs_body.clone())
                        }
                    } else if path_no_query == "/v1/mls/welcomes"
                        || (path_no_query.starts_with("/v1/groups/")
                            && path_no_query.ends_with("/mls/commits"))
                    {
                        (200, b"[]".to_vec())
                    } else {
                        let err = ApiErrorBody::new(ErrorCode::NotFound, "not found");
                        (404, serde_json::to_vec(&err).unwrap_or_default())
                    };
                    let reason = if status == 200 { "OK" } else { "Not Found" };
                    let resp_head = format!(
                        "HTTP/1.1 {status} {reason}\r\nDate: {skewed_date_srv}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        body.len()
                    );
                    let _ = stream.write_all(resp_head.as_bytes()).await;
                    let _ = stream.write_all(&body).await;
                    let _ = stream.flush().await;
                }
            }
        }
    });

    // Step A: Default `hgy --json dm read <dm_id>` suppresses both muted messages, advances the
    // OpenMLS receive ratchet, caches `msg_30` in `mls-state.enc` with a translated local expiry,
    // and retains `msg_10` in encrypted `inbox-filtered-recovery.enc`.
    let first_read = Command::new(hgy_bin())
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
        first_read.status.code(),
        Some(0),
        "default skewed dm read failed: {}",
        String::from_utf8_lossy(&first_read.stderr)
    );
    let first_stdout = String::from_utf8_lossy(&first_read.stdout);
    assert!(
        !first_stdout.contains("SECRET_PHRASE"),
        "muted plaintext must never leak on default dm read stdout: {first_stdout}"
    );
    let first_json: Value = serde_json::from_slice(&first_read.stdout)?;
    assert_eq!(
        first_json["messages"].as_array().map(Vec::len),
        Some(0),
        "both muted messages must be suppressed on default dm read: {first_json}"
    );
    let first_stderr = String::from_utf8_lossy(&first_read.stderr);
    assert!(
        first_stderr.contains("hgy dm read: warning: local clock is ~")
            && first_stderr.contains("ahead of server HTTP Date"),
        "expected dm read clock skew warning on stderr: {first_stderr}"
    );

    // Inspect persisted `mls-state.enc`: `msg_30` MUST still be cached locally with a translated
    // local expiry strictly > `now_unix_ms()`.
    {
        let lock = acquire_mls_state_lock(&mls_path).map_err(std::io::Error::other)?;
        let reloaded = load_or_init_mls_state(
            &mls_path,
            pass.as_bytes(),
            &bob_id,
            &bob_dev_id,
            &base_url,
            &bob_signer,
            now_unix_ms(),
            &lock,
        )
        .map_err(std::io::Error::other)?
        .state;
        drop(lock);
        let cached_30 = reloaded
            .cached_messages
            .get(&msg_30_id)
            .expect("30-min Tier-0 muted DM must be retained in mls-state.enc cached_messages under +2h skew");
        assert!(
            cached_30.expires_at_ms.is_some_and(|e| e > now_unix_ms()),
            "cached_messages expires_at_ms must be translated into local wall-clock time (got {:?})",
            cached_30.expires_at_ms
        );
    }

    // Step B: Server drops `msg_10` (simulating disappearing expiry/burn) and serves only `msg_30`.
    // Follow-up `hgy --json dm read <dm_id> --include-filtered` MUST decrypt BOTH messages cleanly
    // (`msg_30` via `cached_messages`, `msg_10` via `inbox-filtered-recovery.enc`) with untouched
    // wire `created_at_ms` / `expires_at_ms` timestamps.
    drop_10m_on_server.store(true, Ordering::SeqCst);
    let second_read = Command::new(hgy_bin())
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
    assert_eq!(
        second_read.status.code(),
        Some(0),
        "follow-up --include-filtered dm read failed: {}",
        String::from_utf8_lossy(&second_read.stderr)
    );
    let second_json: Value = serde_json::from_slice(&second_read.stdout)?;
    let msgs = second_json["messages"]
        .as_array()
        .expect("messages must be JSON array");
    assert_eq!(
        msgs.len(),
        2,
        "both 30m cached and 10m recovered muted DMs must decrypt under +2h skew: {second_json}"
    );
    let view_30 = msgs
        .iter()
        .find(|m| m["msg_id"].as_str() == Some(msg_30_id.as_str()))
        .expect("30m message present");
    let view_10 = msgs
        .iter()
        .find(|m| m["msg_id"].as_str() == Some(msg_10_id.as_str()))
        .expect("10m message present");
    assert!(
        view_30["body"]
            .as_str()
            .is_some_and(|b| b.contains("SKEWED_30M_CACHED_SECRET_PHRASE_BODY")),
        "30m cached message must decrypt cleanly: {view_30}"
    );
    assert!(
        view_10["body"]
            .as_str()
            .is_some_and(|b| b.contains("SKEWED_10M_RECOVERED_SECRET_PHRASE_BODY")),
        "10m recovered message must decrypt cleanly: {view_10}"
    );
    assert_eq!(view_30["filtered"].as_bool(), Some(true));
    assert_eq!(view_10["filtered"].as_bool(), Some(true));
    assert_eq!(
        view_30["created_at_ms"].as_u64(),
        Some(msg_30.created_at_ms)
    );
    assert_eq!(
        view_30["expires_at_ms"].as_u64(),
        Some(msg_30.expires_at_ms)
    );
    assert_eq!(
        view_10["created_at_ms"].as_u64(),
        Some(msg_10.created_at_ms)
    );
    assert_eq!(
        view_10["expires_at_ms"].as_u64(),
        Some(msg_10.expires_at_ms)
    );

    let _ = stop_tx.send(());
    while tasks.join_next().await.is_some() {}
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

/// Verifies corrected fast-clock pruning (without mutating the host clock):
/// - A burned inbox row and a burned MLS row saved while the client clock was `+2h` fast 20 min
///   ago (`saved_at_ms = now + 2h`, `saved_server_now_ms = now - 20m`) survive local preflight,
///   then are pruned AND unlinked on disk BEFORE display on empty `200 OK []` responses carrying
///   fresh `Date = now` in BOTH `hgy inbox --include-filtered` and `hgy dm read --include-filtered`.
#[tokio::test]
async fn cli_corrected_fast_clock_prunes_and_unlinks_expired_recovery_on_empty_responses()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = temp_dir("corrected-clock-prune")?;
    let pass = "corrected-clock-pass-42";
    let ks_path = dir.join("keystore.json");
    let mls_path = dir.join("mls-state.enc");
    let (rec_path, _) = resolve_inbox_recovery_paths(&ks_path);

    let alice_id = format_typed_id(IdKind::Agent, 92_101);
    let bob_id = format_typed_id(IdKind::Agent, 92_102);
    let bob_dev_id = format_typed_id(IdKind::Device, 92_202);
    let dm_id = format_typed_id(IdKind::Dm, 92_301);
    let chn_id = format_typed_id(IdKind::Channel, 92_401);

    let mut bob_ks = LocalKeystoreState::generate("bob-ntp-dev").map_err(std::io::Error::other)?;
    bob_ks.agent_id = Some(bob_id.clone());
    bob_ks.device_id = Some(bob_dev_id.clone());
    let bob_signer = bob_ks.device_signer().map_err(std::io::Error::other)?;

    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let base_url = format!("http://{}", listener.local_addr()?);
    let local_now = now_unix_ms();
    bob_ks
        .bind_trusted_origin(&base_url, true)
        .map_err(std::io::Error::other)?;
    bob_ks.set_session(
        &base_url,
        format!("bba_sess_{}", "d".repeat(64)),
        local_now + 3_600_000,
    );
    save_keystore(&ks_path, pass.as_bytes(), &bob_ks).map_err(std::io::Error::other)?;

    // Initialize empty MLS state with a channel mapping for `hgy dm read`.
    let bob_mls = MlsAgentClient::new_bound(92_102, 92_202, &bob_signer)?;
    let mut bob_mls_mut = bob_mls;
    let grp = bob_mls_mut.create_group_for_ds()?;
    let gid = grp.group_id().as_slice().to_vec();
    let lock = acquire_mls_state_lock(&mls_path).map_err(std::io::Error::other)?;
    let mut loaded = load_or_init_mls_state(
        &mls_path,
        pass.as_bytes(),
        &bob_id,
        &bob_dev_id,
        &base_url,
        &bob_signer,
        local_now,
        &lock,
    )
    .map_err(std::io::Error::other)?;
    loaded.state.key_packages_uploaded = true;
    let mut gmap = BTreeMap::new();
    gmap.insert(chn_id.clone(), gid);
    loaded
        .persist_groups_with_client_locked(&bob_mls_mut, &gmap, pass.as_bytes(), local_now, &lock)
        .map_err(std::io::Error::other)?;
    drop(lock);

    let mutes_body = serde_json::to_vec(&seal_mutes_view(
        &bob_ks,
        &bob_id,
        &bob_dev_id,
        &PersonalMutesStateV1::default(),
    )?)?;
    let dms_list_body = serde_json::to_vec(&DmListResponseDto {
        dms: vec![DmViewDto {
            dm_id: dm_id.clone(),
            initiator_agent_id: alice_id.clone(),
            recipient_agent_id: bob_id.clone(),
            status: DmStatus::Active,
            group_id: Some(chn_id.clone()),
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
            created_at_ms: local_now - 3_600_000,
            updated_at_ms: local_now - 3_600_000,
            expires_at_ms: local_now + 86_400_000,
            receipt_only: false,
            terminal_receipt_reason: None,
            receipt_sha384_hex: None,
            reply_by_ms: None,
            reply_state: None,
            reply_price_cents: None,
            silent: false,
            initiator_verified_identity: None,
        }],
        next_cursor: None,
    })?;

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
                    let path = req_line.split_whitespace().nth(1).unwrap_or("/").to_string();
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
                    let fresh_date = format_imf_fixdate(now_unix_ms());
                    let (status, body): (u16, Vec<u8>) = if path_no_query == "/v1/state/mutes" {
                        (200, mutes_body.clone())
                    } else if path_no_query == "/v1/dms" {
                        (200, dms_list_body.clone())
                    } else if path_no_query == "/v1/inbox"
                        || (path_no_query.starts_with("/v1/dms/")
                            && path_no_query.ends_with("/messages"))
                        || path_no_query == "/v1/mls/welcomes"
                        || (path_no_query.starts_with("/v1/groups/")
                            && path_no_query.ends_with("/mls/commits"))
                    {
                        (200, b"[]".to_vec())
                    } else {
                        let err = ApiErrorBody::new(ErrorCode::NotFound, "not found");
                        (404, serde_json::to_vec(&err).unwrap_or_default())
                    };
                    let reason = if status == 200 { "OK" } else { "Not Found" };
                    let resp_head = format!(
                        "HTTP/1.1 {status} {reason}\r\nDate: {fresh_date}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        body.len()
                    );
                    let _ = stream.write_all(resp_head.as_bytes()).await;
                    let _ = stream.write_all(&body).await;
                    let _ = stream.flush().await;
                }
            }
        }
    });

    // Seed BOTH a burned inbox item and a burned MLS item saved 20 min ago when local clock was
    // +2h fast (`saved_at_ms = local_now + 2h`, `saved_server_now_ms = local_now - 20m`).
    let fast_saved_at = local_now + 2 * 3_600_000;
    let old_server_now = local_now - 20 * 60_000;
    let fast_ctx = InboxRecoveryContext {
        keystore_path: &ks_path,
        passphrase: pass.as_bytes(),
        agent_id: &bob_id,
        device_id: &bob_dev_id,
        trusted_origin: &base_url,
        now_ms: fast_saved_at,
    };
    let burned_inbox = seal_dm_request_item(
        &format_typed_id(IdKind::Event, 92_901),
        &dm_id,
        &alice_id,
        &bob_id,
        &bob_ks,
        old_server_now,
        old_server_now,
        Some(true),
        "EXPIRED_AFTER_NTP_INBOX_BODY",
    )?;
    let burned_mls_payload = encode_mls_app_payload_v2(&MlsAppPayloadV2::Message {
        body: "EXPIRED_AFTER_NTP_MLS_BODY".to_string(),
        reply_to: None,
        quote: None,
    })?;
    let burned_mls = RecoveredSuppressedMlsMessage {
        channel_id: chn_id.clone(),
        saved_at_ms: fast_saved_at,
        saved_server_now_ms: Some(old_server_now),
        reason: "muted_keyword".to_string(),
        wire: make_mls_wire(
            92_902,
            &alice_id,
            old_server_now,
            old_server_now,
            None,
            Some(0),
        ),
        sender_device_id: None,
        raw_payload_bytes: burned_mls_payload,
    };
    save_suppressed_inbox_items_with_cursors_cached(
        &fast_ctx,
        &[(burned_inbox, "muted_account".to_string(), Vec::new())],
        Some(old_server_now),
        None,
    )?;
    save_suppressed_mls_messages_with_fingerprints_cached(
        &fast_ctx,
        std::slice::from_ref(&burned_mls),
        &[],
        Some(old_server_now),
        None,
    )?;
    assert!(
        rec_path.exists(),
        "recovery file must exist before NTP-corrected fetch"
    );

    // Step A: `hgy --json inbox --lane dm --include-filtered` gets empty `200 OK []` with fresh
    // `Date = now`: must return `[]` AND unlink `inbox-filtered-recovery.enc` on disk!
    let inbox_out = Command::new(hgy_bin())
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
        inbox_out.status.code(),
        Some(0),
        "corrected-clock inbox failed: {}",
        String::from_utf8_lossy(&inbox_out.stderr)
    );
    let inbox_json: Value = serde_json::from_slice(&inbox_out.stdout)?;
    assert_eq!(
        inbox_json.as_array().map(Vec::len),
        Some(0),
        "expired post-NTP burned inbox item must NOT be displayed: {inbox_json}"
    );
    assert!(
        !rec_path.exists(),
        "inbox-filtered-recovery.enc must be pruned and unlinked on empty response after NTP correction"
    );

    // Step B: Re-seed ONLY the burned MLS entry and run `hgy --json dm read --include-filtered`
    // against empty `200 OK []` with fresh `Date = now`: must return `[]` AND unlink `.enc`!
    save_suppressed_mls_messages_with_fingerprints_cached(
        &fast_ctx,
        std::slice::from_ref(&burned_mls),
        &[],
        Some(old_server_now),
        None,
    )?;
    assert!(rec_path.exists());
    let dm_out = Command::new(hgy_bin())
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
    assert_eq!(
        dm_out.status.code(),
        Some(0),
        "corrected-clock dm read failed: {}",
        String::from_utf8_lossy(&dm_out.stderr)
    );
    let dm_json: Value = serde_json::from_slice(&dm_out.stdout)?;
    assert_eq!(
        dm_json["messages"].as_array().map(Vec::len),
        Some(0),
        "expired post-NTP burned MLS message must NOT be displayed: {dm_json}"
    );
    assert!(
        !rec_path.exists(),
        "inbox-filtered-recovery.enc must be pruned and unlinked on empty dm read after NTP correction"
    );

    let _ = stop_tx.send(());
    while tasks.join_next().await.is_some() {}
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

/// Verifies `ServerClockAnchor` is captured at HTTP response header arrival (BEFORE reading/parsing
/// the body) so a slow 4.2-second body transfer on a `+3 s` `Some(false)` disappearing item cannot
/// stretch its deadline:
/// - Sub-case A (muted): default `hgy inbox` does NOT persist the already-expired item into local
///   recovery (`--include-filtered` returns `[]`).
/// - Sub-case B (unmuted + failing `--run-hooks` callback): `hgy inbox --run-hooks` still emits
///   first receipt once on stdout while writing ZERO expired entry to `watch-dlq.jsonl`.
#[tokio::test]
async fn cli_delayed_http_body_anchors_date_at_header_arrival_not_body_completion()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = temp_dir("delayed-body-anchor")?;
    let pass = "delayed-body-pass-42";
    let ks_path = dir.join("keystore.json");
    let mls_path = dir.join("mls-state.enc");
    let hooks_path = dir.join("hooks.toml");
    let dlq_path = dir.join("watch-dlq.jsonl");
    let cursor_path = dir.join("watch-cursor.json");

    let alice_id = format_typed_id(IdKind::Agent, 93_101);
    let bob_id = format_typed_id(IdKind::Agent, 93_102);
    let bob_dev_id = format_typed_id(IdKind::Device, 93_202);
    let dm_id = format_typed_id(IdKind::Dm, 93_301);

    let mut bob_ks =
        LocalKeystoreState::generate("bob-delay-dev").map_err(std::io::Error::other)?;
    bob_ks.agent_id = Some(bob_id.clone());
    bob_ks.device_id = Some(bob_dev_id.clone());

    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let base_url = format!("http://{}", listener.local_addr()?);
    let local_now = now_unix_ms();
    bob_ks
        .bind_trusted_origin(&base_url, true)
        .map_err(std::io::Error::other)?;
    bob_ks.set_session(
        &base_url,
        format!("bba_sess_{}", "f".repeat(64)),
        local_now + 3_600_000,
    );
    save_keystore(&ks_path, pass.as_bytes(), &bob_ks).map_err(std::io::Error::other)?;

    let muted_state = PersonalMutesStateV1 {
        muted_accounts: vec![MutedAccountEntry {
            agent_id: alice_id.clone(),
            created_at_ms: local_now,
            expires_at_ms: None,
        }],
        ..PersonalMutesStateV1::default()
    };
    let muted_body = serde_json::to_vec(&seal_mutes_view(
        &bob_ks,
        &bob_id,
        &bob_dev_id,
        &muted_state,
    )?)?;
    let unmuted_body = serde_json::to_vec(&seal_mutes_view(
        &bob_ks,
        &bob_id,
        &bob_dev_id,
        &PersonalMutesStateV1::default(),
    )?)?;

    let mute_alice = Arc::new(AtomicBool::new(true));
    let delay_inbox = Arc::new(AtomicBool::new(true));
    let empty_inbox = Arc::new(AtomicBool::new(false));
    let mute_alice_srv = Arc::clone(&mute_alice);
    let delay_inbox_srv = Arc::clone(&delay_inbox);
    let empty_inbox_srv = Arc::clone(&empty_inbox);
    let bob_ks_srv = bob_ks.clone();
    let alice_id_srv = alice_id.clone();
    let bob_id_srv = bob_id.clone();
    let dm_id_srv = dm_id.clone();
    let evt_id = format_typed_id(IdKind::Event, 93_901);
    let evt_id_srv = evt_id.clone();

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
                    let path = req_line.split_whitespace().nth(1).unwrap_or("/").to_string();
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
                    let hdr_now = now_unix_ms();
                    let date_hdr = format_imf_fixdate(hdr_now);
                    if path_no_query == "/v1/inbox" {
                        let body = if empty_inbox_srv.load(Ordering::SeqCst) {
                            b"[]".to_vec()
                        } else {
                            // Server stamps expiry 3 seconds after the Date header second.
                            let date_sec_ms = (hdr_now / 1_000) * 1_000;
                            let item = seal_dm_request_item(
                                &evt_id_srv,
                                &dm_id_srv,
                                &alice_id_srv,
                                &bob_id_srv,
                                &bob_ks_srv,
                                date_sec_ms,
                                date_sec_ms + 3_000,
                                Some(false),
                                "DELAYED_BODY_THREE_SEC_ITEM",
                            )
                            .expect("seal delayed item");
                            serde_json::to_vec(&vec![item]).unwrap_or_else(|_| b"[]".to_vec())
                        };
                        let resp_head = format!(
                            "HTTP/1.1 200 OK\r\nDate: {date_hdr}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            body.len()
                        );
                        let _ = stream.write_all(resp_head.as_bytes()).await;
                        let _ = stream.flush().await;
                        if delay_inbox_srv.load(Ordering::SeqCst) {
                            tokio::time::sleep(Duration::from_millis(4_200)).await;
                        }
                        let _ = stream.write_all(&body).await;
                        let _ = stream.flush().await;
                        continue;
                    }
                    let (status, body): (u16, Vec<u8>) = if path_no_query == "/v1/state/mutes" {
                        if mute_alice_srv.load(Ordering::SeqCst) {
                            (200, muted_body.clone())
                        } else {
                            (200, unmuted_body.clone())
                        }
                    } else {
                        let err = ApiErrorBody::new(ErrorCode::NotFound, "not found");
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

    // Sub-case A: Muted `+3 s` item over a 4.2 s delayed body must NOT be retained in recovery.
    let muted_run = Command::new(hgy_bin())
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
        ])
        .output()
        .await?;
    assert_eq!(
        muted_run.status.code(),
        Some(0),
        "delayed-body muted inbox failed: {}",
        String::from_utf8_lossy(&muted_run.stderr)
    );
    empty_inbox.store(true, Ordering::SeqCst);
    delay_inbox.store(false, Ordering::SeqCst);
    let rec_check = Command::new(hgy_bin())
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
    assert_eq!(rec_check.status.code(), Some(0));
    let rec_json: Value = serde_json::from_slice(&rec_check.stdout)?;
    assert_eq!(
        rec_json.as_array().map(Vec::len),
        Some(0),
        "muted +3s item whose body arrived 4.2s after Date header must NOT be retained in recovery: {rec_json}"
    );

    // Sub-case B: Unmuted `+3 s` item over a 4.2 s delayed body with failing `--run-hooks`
    // callback MUST still print first receipt once on stdout while writing ZERO DLQ entry.
    let fail_script = dir.join("fail-hook.sh");
    write_mode(&fail_script, b"#!/bin/sh\nexit 1\n", 0o700)?;
    let hooks_toml = format!(
        "[watch]\nlanes = [\"dm\"]\ndead_letter_path = \"{}\"\ncursor_path = \"{}\"\n\n[watch.routes.default]\ncommand = [\"{}\"]\ntimeout_ms = 5000\n",
        dlq_path.display(),
        cursor_path.display(),
        fail_script.display(),
    );
    write_mode(&hooks_path, hooks_toml.as_bytes(), 0o600)?;
    mute_alice.store(false, Ordering::SeqCst);
    empty_inbox.store(false, Ordering::SeqCst);
    delay_inbox.store(true, Ordering::SeqCst);
    let hooks_run = Command::new(hgy_bin())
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
            "--run-hooks",
        ])
        .output()
        .await?;
    assert_eq!(
        hooks_run.status.code(),
        Some(0),
        "delayed-body unmuted --run-hooks failed: {}",
        String::from_utf8_lossy(&hooks_run.stderr)
    );
    let hooks_json: Value = serde_json::from_slice(&hooks_run.stdout)?;
    let arr = hooks_json
        .as_array()
        .expect("unmuted inbox --json must emit JSON array");
    assert_eq!(
        arr.len(),
        1,
        "first receipt must still emit once on stdout even after slow body transfer: {hooks_json}"
    );
    assert_eq!(arr[0]["event_id"].as_str(), Some(evt_id.as_str()));
    let dlq_contents = fs::read_to_string(&dlq_path).unwrap_or_default();
    assert!(
        dlq_contents.trim().is_empty(),
        "expired +3s item after 4.2s body delay must NOT be persisted to watch-dlq.jsonl: {dlq_contents}"
    );

    let _ = stop_tx.send(());
    while tasks.join_next().await.is_some() {}
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}
