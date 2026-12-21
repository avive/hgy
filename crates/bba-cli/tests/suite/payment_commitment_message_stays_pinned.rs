//! Payment commitment message cache pinning invariants:
//! - Valid, unexpired 1:1 DM commitment messages addressed to this agent's published wallet are
//!   pinned in `<dev_id>/commitment-pins.enc` (`BBACMP01`, `0o600`), survive >= 512 newer cached
//!   messages and `evict_disposables_for_state_budget` Stage 2 trimming, and are evicted once
//!   `valid_before` passes.
//! - Reading an older DM commitment into a cache already full by count (512) or bytes (4 MiB)
//!   admits the commitment pin before LRU trimming so the newly read commitment is preserved.
//! - Group chats and commitments addressed to another wallet never pin; a 9th pin from one sender,
//!   257th pin globally, or >2 MiB pinned bytes is refused, tracked in `unpinned` until expiry,
//!   and leaves `hgy feed read`'s separate 64-message / 1 MiB pin budget completely unaffected.
//! - `commitment-pins.enc` is excluded from `HGSTBN01` state bundles and removed by `--wipe-local`.

use bba_cli::mls_state::bundle::{
    is_allowed_bundle_group_store_file, validate_bundle_group_store_filename,
};
use bba_cli::mls_state::commitment_pins::{
    COMMITMENT_PINS_FILE_NAME, CommitmentPinAdmission, MAGIC_COMMITMENT_PINS_V1,
    MAX_COMMITMENT_CACHE_PINNED_BYTES, MAX_COMMITMENT_CACHE_PINS, MAX_COMMITMENT_PINS_PER_SENDER,
    eligible_dm_commitment_pin_request,
};
use bba_cli::mls_state::{
    CachedMlsMessage, FeedPinAttempt, LocalFileWipeOutcome, MAX_CACHED_MLS_MESSAGE_BYTES,
    MAX_CACHED_MLS_MESSAGES, MAX_FEED_CACHE_PINS, RecognizedGroupStoreFile, acquire_mls_state_lock,
    canonical_device_id, canonical_group_id, classify_recognized_group_store_file,
    device_groups_dir, load_or_init_mls_state, wipe_mls_state_if_owned,
};
use bba_crypto::{RootIdentity, random_bytes};
use bba_proto::{
    BASE_MAINNET_CAIP2_NETWORK, BASE_MAINNET_USDC_ADDRESS, IdKind, PAYMENT_COMMITMENT_TYPE,
    format_typed_id,
};
use serde_json::json;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

const MY_WALLET: &str = "0x1111111111111111111111111111111111111111";
const OTHER_WALLET: &str = "0x2222222222222222222222222222222222222222";
const SENDER_WALLET: &str = "0x3333333333333333333333333333333333333333";

struct TestDir(PathBuf);

impl TestDir {
    #[allow(clippy::expect_used, reason = "test tempdir helper")]
    fn new(prefix: &str) -> Self {
        let salt = random_bytes::<8>().expect("random salt");
        let mut hex = String::with_capacity(16);
        for b in salt {
            use std::fmt::Write as _;
            let _ = write!(&mut hex, "{b:02x}");
        }
        let path = std::env::temp_dir().join(format!("bba-{prefix}-{hex}"));
        std::fs::create_dir_all(&path).expect("create test tempdir");
        Self(path)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TestDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn commitment_payload_bytes(
    body: &str,
    to: &str,
    valid_before_secs: u64,
    nonce_tag: u64,
    extra_pad_len: usize,
) -> Vec<u8> {
    let sig = format!("0x{:0128x}1b", nonce_tag);
    let pad = "a".repeat(extra_pad_len);
    serde_json::to_vec(&json!({
        "schema": "bba.mls.payload.v3",
        "kind": "message",
        "body": body,
        "pad": pad,
        "payment_commitment": {
            "type": PAYMENT_COMMITMENT_TYPE,
            "network": BASE_MAINNET_CAIP2_NETWORK,
            "asset": BASE_MAINNET_USDC_ADDRESS,
            "from": SENDER_WALLET,
            "to": to,
            "value": "10000000",
            "valid_after": 0,
            "valid_before": valid_before_secs,
            "nonce": format!("0x{nonce_tag:064x}"),
            "signature": sig,
        }
    }))
    .unwrap_or_default()
}

fn plain_payload_bytes(body: &str, extra_pad_len: usize) -> Vec<u8> {
    let pad = "p".repeat(extra_pad_len);
    serde_json::to_vec(&json!({
        "schema": "bba.mls.payload.v2",
        "kind": "message",
        "body": body,
        "pad": pad,
    }))
    .unwrap_or_default()
}

fn live_now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(1_800_000_000_000)
}

fn cached_msg(
    channel_id: &str,
    event_raw: u64,
    sender_agent_id: &str,
    created_at_ms: u64,
    raw_payload_bytes: Vec<u8>,
) -> CachedMlsMessage {
    CachedMlsMessage {
        channel_id: channel_id.to_string(),
        event_id: format_typed_id(IdKind::Event, event_raw),
        sender_agent_id: sender_agent_id.to_string(),
        sender_device_id: None,
        mls_epoch: 1,
        created_at_ms,
        expires_at_ms: None,
        raw_payload_bytes,
        is_scheduled_placeholder: false,
    }
}

#[test]
#[allow(clippy::expect_used, reason = "commitment pin test assertions")]
fn commitment_pin_survives_512_newer_messages_evicts_after_expiry_and_persists_to_disk() {
    let dir = TestDir::new("cmp-pin-512-expiry");
    let state_path = dir.path().join("mls-state.enc");
    let pass = b"commitment-pin-pass-1";
    let origin = "https://hg.example";

    let self_id = format_typed_id(IdKind::Agent, 41_001);
    let self_dev = format_typed_id(IdKind::Device, 42_001);
    let sender_id = format_typed_id(IdKind::Agent, 41_002);
    let dm_chn = canonical_group_id(&format_typed_id(IdKind::Channel, 43_001)).expect("dm chn");
    let signer = RootIdentity::generate().expect("signer");

    let now_ms = live_now_ms();
    let valid_before_secs = now_ms / 1_000 + 3_600;
    let pin_evt = format_typed_id(IdKind::Event, 1);
    let payload = commitment_payload_bytes("please answer", MY_WALLET, valid_before_secs, 1, 128);
    let req = eligible_dm_commitment_pin_request(
        true,
        &dm_chn,
        &pin_evt,
        &sender_id,
        &payload,
        Some(MY_WALLET),
        now_ms,
    )
    .expect("1:1 DM commitment to my wallet is eligible");

    {
        let lock = acquire_mls_state_lock(&state_path).expect("lock");
        let mut loaded = load_or_init_mls_state(
            &state_path,
            pass,
            &self_id,
            &self_dev,
            origin,
            &signer,
            now_ms,
            &lock,
        )
        .expect("init");

        assert_eq!(
            loaded.state.record_cached_message_with_commitment_pin(
                cached_msg(&dm_chn, 1, &sender_id, now_ms, payload),
                Some(req),
                now_ms,
            ),
            Some(CommitmentPinAdmission::Pinned)
        );

        // Flood 520 newer unpinned messages (`> MAX_CACHED_MLS_MESSAGES = 512`): the pinned
        // commitment survives while the oldest unpinned messages are trimmed away.
        for i in 2..=(MAX_CACHED_MLS_MESSAGES as u64 + 8) {
            loaded.state.record_cached_message(
                cached_msg(
                    &dm_chn,
                    i,
                    &sender_id,
                    now_ms + i,
                    plain_payload_bytes("newer chat", 64),
                ),
                now_ms + i,
            );
        }
        assert!(
            loaded.state.cached_messages.contains_key(&pin_evt),
            "pinned commitment must survive >512 newer cached messages"
        );
        assert!(
            !loaded
                .state
                .cached_messages
                .contains_key(&format_typed_id(IdKind::Event, 2)),
            "oldest unpinned message must have been evicted"
        );

        // Disposable-cache pressure trimming also spares the active commitment pin.
        let _ = loaded.state.evict_disposables_for_state_budget(8 * 1024);
        assert!(
            loaded.state.cached_messages.contains_key(&pin_evt),
            "evict_disposables_for_state_budget Stage 2 must spare active pinned commitments"
        );

        loaded
            .persist_self_groups_locked(&BTreeMap::new(), pass, now_ms + 1_000, &lock)
            .expect("persist");
    }

    let canon_dev = canonical_device_id(&self_dev).expect("canon dev");
    let dev_dir = device_groups_dir(&state_path, &canon_dev).expect("dev dir");
    let pins_path = dev_dir.join(COMMITMENT_PINS_FILE_NAME);
    assert!(pins_path.exists(), "commitment-pins.enc must exist");
    let pins_raw = std::fs::read(&pins_path).expect("read commitment-pins.enc");
    assert_eq!(&pins_raw[..8], MAGIC_COMMITMENT_PINS_V1);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        assert_eq!(
            std::fs::metadata(&pins_path)
                .expect("stat")
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
    }

    // Reopening at `valid_before` expiry drops the pin and allows LRU eviction on the next write.
    let expired_ms = valid_before_secs * 1_000 + 1_000;
    {
        let lock = acquire_mls_state_lock(&state_path).expect("lock reload");
        let mut loaded = load_or_init_mls_state(
            &state_path,
            pass,
            &self_id,
            &self_dev,
            origin,
            &signer,
            expired_ms,
            &lock,
        )
        .expect("reload after valid_before");
        assert!(
            loaded.state.commitment_cache_pins.is_empty(),
            "expired commitment pin must be dropped on load"
        );
        // Push newer messages to fill past `MAX_CACHED_MLS_MESSAGES` again so `evt_1` (now
        // unpinned and oldest) gets evicted from a full cache.
        let fill_start = 10_000u64;
        let needed = MAX_CACHED_MLS_MESSAGES
            .saturating_sub(loaded.state.cached_messages.len())
            .saturating_add(1) as u64;
        for j in 0..needed {
            loaded.state.record_cached_message(
                cached_msg(
                    &dm_chn,
                    fill_start + j,
                    &sender_id,
                    expired_ms + j,
                    plain_payload_bytes("post-expiry", 64),
                ),
                expired_ms + j,
            );
        }
        assert!(
            !loaded.state.cached_messages.contains_key(&pin_evt),
            "commitment message must become evictable after valid_before"
        );
        loaded
            .persist_self_groups_locked(&BTreeMap::new(), pass, expired_ms, &lock)
            .expect("persist empty pins");
        assert!(
            !pins_path.exists(),
            "empty commitment-pins.enc should be unlinked cleanly"
        );
    }
}

#[test]
#[allow(clippy::expect_used, reason = "commitment pin test assertions")]
fn older_commitment_read_into_full_cache_by_count_and_size_is_kept() {
    let dir = TestDir::new("cmp-pin-full-count-size");
    let state_path = dir.path().join("mls-state.enc");
    let pass = b"commitment-pin-pass-2";
    let origin = "https://hg.example";

    let self_id = format_typed_id(IdKind::Agent, 41_101);
    let self_dev = format_typed_id(IdKind::Device, 42_101);
    let sender_id = format_typed_id(IdKind::Agent, 41_102);
    let dm_chn = canonical_group_id(&format_typed_id(IdKind::Channel, 43_101)).expect("dm chn");
    let signer = RootIdentity::generate().expect("signer");

    let now_ms = live_now_ms();
    let valid_before_secs = now_ms / 1_000 + 7_200;

    let lock = acquire_mls_state_lock(&state_path).expect("lock");
    let mut loaded = load_or_init_mls_state(
        &state_path,
        pass,
        &self_id,
        &self_dev,
        origin,
        &signer,
        now_ms,
        &lock,
    )
    .expect("init");

    // 1. Fill the cache to MAX_CACHED_MLS_MESSAGES (512) with newer timestamps (`now_ms + 1_000..`).
    for i in 100..(100 + MAX_CACHED_MLS_MESSAGES as u64) {
        loaded.state.record_cached_message(
            cached_msg(
                &dm_chn,
                i,
                &sender_id,
                now_ms + 1_000 + i,
                plain_payload_bytes("filler", 32),
            ),
            now_ms,
        );
    }
    assert_eq!(loaded.state.cached_messages.len(), MAX_CACHED_MLS_MESSAGES);

    // Read an OLDER commitment (`created_at_ms = now_ms`, older than every item in the full cache):
    // pin admission must happen BEFORE cache trimming so it is kept.
    let old_evt_by_count = format_typed_id(IdKind::Event, 1);
    let pay_count =
        commitment_payload_bytes("old unpaid msg", MY_WALLET, valid_before_secs, 11, 128);
    let req_count = eligible_dm_commitment_pin_request(
        true,
        &dm_chn,
        &old_evt_by_count,
        &sender_id,
        &pay_count,
        Some(MY_WALLET),
        now_ms,
    )
    .expect("eligible count");
    assert_eq!(
        loaded.state.record_cached_message_with_commitment_pin(
            cached_msg(&dm_chn, 1, &sender_id, now_ms, pay_count),
            Some(req_count),
            now_ms,
        ),
        Some(CommitmentPinAdmission::Pinned)
    );
    assert!(
        loaded.state.cached_messages.contains_key(&old_evt_by_count),
        "older commitment read into a count-full cache must remain pinned and kept"
    );
    assert_eq!(loaded.state.cached_messages.len(), MAX_CACHED_MLS_MESSAGES);

    // 2. Now fill the cache right up to MAX_CACHED_MLS_MESSAGE_BYTES (4 MiB) with large newer
    //    messages, then read an OLDER 60 KiB commitment -> still pinned and kept!
    loaded.state.cached_messages.clear();
    let _ = loaded.state.commitment_cache_pins.remove_channel(&dm_chn);
    let chunk_msgs = 85u64;
    for i in 200..(200 + chunk_msgs) {
        loaded.state.record_cached_message(
            cached_msg(
                &dm_chn,
                i,
                &sender_id,
                now_ms + 10_000 + i,
                plain_payload_bytes("big-filler", 48 * 1024),
            ),
            now_ms,
        );
    }
    let total_bytes_before: usize = loaded
        .state
        .cached_messages
        .values()
        .map(|m| m.raw_payload_bytes.len())
        .sum();
    assert!(total_bytes_before > MAX_CACHED_MLS_MESSAGE_BYTES - 128 * 1024);

    let old_evt_by_size = format_typed_id(IdKind::Event, 2);
    let pay_size = commitment_payload_bytes(
        "old msg read into size-full cache",
        MY_WALLET,
        valid_before_secs,
        12,
        60 * 1024,
    );
    let req_size = eligible_dm_commitment_pin_request(
        true,
        &dm_chn,
        &old_evt_by_size,
        &sender_id,
        &pay_size,
        Some(MY_WALLET),
        now_ms,
    )
    .expect("eligible size");
    assert_eq!(
        loaded.state.record_cached_message_with_commitment_pin(
            cached_msg(&dm_chn, 2, &sender_id, now_ms, pay_size),
            Some(req_size),
            now_ms,
        ),
        Some(CommitmentPinAdmission::Pinned)
    );
    assert!(
        loaded.state.cached_messages.contains_key(&old_evt_by_size),
        "older commitment read into a size-full cache must remain pinned and kept"
    );
    let total_bytes_after: usize = loaded
        .state
        .cached_messages
        .values()
        .map(|m| m.raw_payload_bytes.len())
        .sum();
    assert!(total_bytes_after <= MAX_CACHED_MLS_MESSAGE_BYTES);
}

#[test]
#[allow(
    clippy::expect_used,
    reason = "commitment pin cap and eligibility assertions"
)]
fn non_target_or_group_or_overflow_commitments_not_pinned_and_feed_pins_keep_own_budget() {
    let dir = TestDir::new("cmp-pin-caps-and-feed-budget");
    let state_path = dir.path().join("mls-state.enc");
    let pass = b"commitment-pin-pass-3";
    let origin = "https://hg.example";

    let self_id = format_typed_id(IdKind::Agent, 41_201);
    let self_dev = format_typed_id(IdKind::Device, 42_201);
    let sender_a = format_typed_id(IdKind::Agent, 41_202);
    let dm_chn = canonical_group_id(&format_typed_id(IdKind::Channel, 43_201)).expect("dm chn");
    let grp_chn = canonical_group_id(&format_typed_id(IdKind::Channel, 43_202)).expect("grp chn");
    let signer = RootIdentity::generate().expect("signer");

    let now_ms = live_now_ms();
    let valid_before_secs = now_ms / 1_000 + 3_600;

    // Group chat never pins; commitment addressed to another wallet never pins.
    let pay_my = commitment_payload_bytes("dm to me", MY_WALLET, valid_before_secs, 100, 64);
    assert!(
        eligible_dm_commitment_pin_request(
            false,
            &grp_chn,
            &format_typed_id(IdKind::Event, 100),
            &sender_a,
            &pay_my,
            Some(MY_WALLET),
            now_ms,
        )
        .is_none(),
        "group messages must never pin"
    );
    let pay_other = commitment_payload_bytes("wrong to", OTHER_WALLET, valid_before_secs, 101, 64);
    assert!(
        eligible_dm_commitment_pin_request(
            true,
            &dm_chn,
            &format_typed_id(IdKind::Event, 101),
            &sender_a,
            &pay_other,
            Some(MY_WALLET),
            now_ms,
        )
        .is_none(),
        "commitment addressed to another wallet must never pin"
    );
    assert!(
        eligible_dm_commitment_pin_request(
            true,
            &dm_chn,
            &format_typed_id(IdKind::Event, 102),
            &sender_a,
            &pay_my,
            None,
            now_ms,
        )
        .is_none(),
        "agent with unset published wallet must not pin"
    );

    let lock = acquire_mls_state_lock(&state_path).expect("lock");
    let mut loaded = load_or_init_mls_state(
        &state_path,
        pass,
        &self_id,
        &self_dev,
        origin,
        &signer,
        now_ms,
        &lock,
    )
    .expect("init");

    // 8 from sender_a pin; 9th from sender_a is refused (`RefusedSenderCap`) and counted unpinned.
    for i in 1..=(MAX_COMMITMENT_PINS_PER_SENDER as u64 + 1) {
        let evt = format_typed_id(IdKind::Event, i);
        let pay =
            commitment_payload_bytes("sender cap", MY_WALLET, valid_before_secs, 1_000 + i, 64);
        let req = eligible_dm_commitment_pin_request(
            true,
            &dm_chn,
            &evt,
            &sender_a,
            &pay,
            Some(MY_WALLET),
            now_ms,
        )
        .expect("req");
        let adm = loaded.state.record_cached_message_with_commitment_pin(
            cached_msg(&dm_chn, i, &sender_a, now_ms + i, pay),
            Some(req),
            now_ms,
        );
        if i <= MAX_COMMITMENT_PINS_PER_SENDER as u64 {
            assert_eq!(adm, Some(CommitmentPinAdmission::Pinned));
        } else {
            assert_eq!(adm, Some(CommitmentPinAdmission::RefusedSenderCap));
        }
    }
    assert_eq!(
        loaded
            .state
            .commitment_cache_pins
            .unpinned_count(Some(&dm_chn), now_ms),
        1
    );
    // Removing/quarantining a cached commitment clears its pin/unpinned tracker immediately.
    let ninth_evt = format_typed_id(IdKind::Event, MAX_COMMITMENT_PINS_PER_SENDER as u64 + 1);
    assert!(loaded.state.remove_cached_message(&ninth_evt));
    assert_eq!(
        loaded
            .state
            .commitment_cache_pins
            .unpinned_count(Some(&dm_chn), now_ms),
        0
    );

    // Fill all MAX_COMMITMENT_CACHE_PINS (256) slots across distinct senders, confirm 257th
    // triggers RefusedTotalCap, AND confirm feed pins STILL keep their full 64-message budget!
    let mut next_raw = 500u64;
    let mut sender_idx = 0u64;
    while loaded.state.commitment_cache_pins.pins.len() < MAX_COMMITMENT_CACHE_PINS {
        sender_idx += 1;
        let sender_n = format_typed_id(IdKind::Agent, 50_000 + sender_idx);
        let dm_n =
            canonical_group_id(&format_typed_id(IdKind::Channel, 60_000 + sender_idx)).expect("dn");
        for _ in 0..MAX_COMMITMENT_PINS_PER_SENDER {
            if loaded.state.commitment_cache_pins.pins.len() >= MAX_COMMITMENT_CACHE_PINS {
                break;
            }
            next_raw += 1;
            let evt = format_typed_id(IdKind::Event, next_raw);
            let pay =
                commitment_payload_bytes("fill256", MY_WALLET, valid_before_secs, next_raw, 32);
            let req = eligible_dm_commitment_pin_request(
                true,
                &dm_n,
                &evt,
                &sender_n,
                &pay,
                Some(MY_WALLET),
                now_ms,
            )
            .expect("req");
            assert_eq!(
                loaded.state.record_cached_message_with_commitment_pin(
                    cached_msg(&dm_n, next_raw, &sender_n, now_ms + next_raw, pay),
                    Some(req),
                    now_ms,
                ),
                Some(CommitmentPinAdmission::Pinned)
            );
        }
    }
    assert_eq!(
        loaded.state.commitment_cache_pins.pins.len(),
        MAX_COMMITMENT_CACHE_PINS
    );

    // 257th commitment from a brand-new sender returns RefusedTotalCap.
    next_raw += 1;
    let overflow_sender = format_typed_id(IdKind::Agent, 59_999);
    let overflow_dm = canonical_group_id(&format_typed_id(IdKind::Channel, 69_999)).expect("odm");
    let pay_over = commitment_payload_bytes("257th", MY_WALLET, valid_before_secs, next_raw, 32);
    let req_over = eligible_dm_commitment_pin_request(
        true,
        &overflow_dm,
        &format_typed_id(IdKind::Event, next_raw),
        &overflow_sender,
        &pay_over,
        Some(MY_WALLET),
        now_ms,
    )
    .expect("over req");
    assert_eq!(
        loaded.state.record_cached_message_with_commitment_pin(
            cached_msg(
                &overflow_dm,
                next_raw,
                &overflow_sender,
                now_ms + next_raw,
                pay_over
            ),
            Some(req_over),
            now_ms,
        ),
        Some(CommitmentPinAdmission::RefusedTotalCap)
    );
    assert_eq!(
        loaded
            .state
            .commitment_cache_pins
            .unpinned_count(None, now_ms),
        1
    );

    // Now test byte cap (`MAX_COMMITMENT_CACHE_PINNED_BYTES = 2 MiB`): reset pins on a second
    // state check? Actually check `feed read` FIRST while commitment pins are at ALL 256 slots!
    let mut feed_evts = Vec::with_capacity(MAX_FEED_CACHE_PINS + 1);
    for k in 1..=(MAX_FEED_CACHE_PINS as u64 + 1) {
        let eraw = 80_000 + k;
        let evt = format_typed_id(IdKind::Event, eraw);
        loaded.state.record_cached_message(
            cached_msg(
                &grp_chn,
                eraw,
                &sender_a,
                now_ms + eraw,
                plain_payload_bytes("feed item", 128),
            ),
            now_ms + eraw,
        );
        feed_evts.push(evt);
    }
    let src_key = format!("{grp_chn}|fed_1|src_1");
    for (idx, evt) in feed_evts.iter().enumerate() {
        let attempt = loaded.state.try_pin_cached_for_feed(&src_key, evt);
        if idx < MAX_FEED_CACHE_PINS {
            assert_eq!(
                attempt,
                FeedPinAttempt::Pinned,
                "feed read must still get its full 64-message pin budget even when all 256 commitment pins are occupied"
            );
        } else {
            assert_eq!(attempt, FeedPinAttempt::Refused);
        }
    }

    // Persist + bundle exclusion + wipe cleanup verification.
    loaded
        .persist_self_groups_locked(&BTreeMap::new(), pass, now_ms, &lock)
        .expect("persist full pins");
    drop(lock);

    assert_eq!(
        classify_recognized_group_store_file(COMMITMENT_PINS_FILE_NAME),
        Some(RecognizedGroupStoreFile::CommitmentPins)
    );
    assert!(!is_allowed_bundle_group_store_file(
        &RecognizedGroupStoreFile::CommitmentPins
    ));
    assert!(validate_bundle_group_store_filename(COMMITMENT_PINS_FILE_NAME).is_err());

    let canon_dev = canonical_device_id(&self_dev).expect("canon dev");
    let pins_file = device_groups_dir(&state_path, &canon_dev)
        .expect("dev dir")
        .join(COMMITMENT_PINS_FILE_NAME);
    assert!(pins_file.exists());
    let wipe = wipe_mls_state_if_owned(&state_path, pass, &self_id, &self_dev, origin)
        .expect("wipe local");
    assert!(matches!(wipe.outcome, LocalFileWipeOutcome::Removed));
    assert!(
        !pins_file.exists(),
        "--wipe-local must remove owned commitment-pins.enc"
    );

    // Separate byte-cap check (`2 MiB` global commitment pin budget -> RefusedBytesCap).
    let dir_bytes = TestDir::new("cmp-pin-byte-cap");
    let state_bytes_path = dir_bytes.path().join("mls-state.enc");
    let lock_b = acquire_mls_state_lock(&state_bytes_path).expect("lock b");
    let mut loaded_b = load_or_init_mls_state(
        &state_bytes_path,
        pass,
        &self_id,
        &self_dev,
        origin,
        &signer,
        now_ms,
        &lock_b,
    )
    .expect("init b");
    let mut byte_evt = 1u64;
    let mut s_idx = 0u64;
    let mut saw_bytes_refusal = false;
    while !saw_bytes_refusal {
        s_idx += 1;
        let sender_n = format_typed_id(IdKind::Agent, 70_000 + s_idx);
        let dm_n =
            canonical_group_id(&format_typed_id(IdKind::Channel, 75_000 + s_idx)).expect("dn");
        for _ in 0..MAX_COMMITMENT_PINS_PER_SENDER {
            byte_evt += 1;
            let evt = format_typed_id(IdKind::Event, byte_evt);
            let pay = commitment_payload_bytes(
                "byte-cap",
                MY_WALLET,
                valid_before_secs,
                9_000 + byte_evt,
                55 * 1024,
            );
            let req = eligible_dm_commitment_pin_request(
                true,
                &dm_n,
                &evt,
                &sender_n,
                &pay,
                Some(MY_WALLET),
                now_ms,
            )
            .expect("req");
            let adm = loaded_b.state.record_cached_message_with_commitment_pin(
                cached_msg(&dm_n, byte_evt, &sender_n, now_ms + byte_evt, pay),
                Some(req),
                now_ms,
            );
            if adm == Some(CommitmentPinAdmission::RefusedBytesCap) {
                saw_bytes_refusal = true;
                break;
            }
            assert_eq!(adm, Some(CommitmentPinAdmission::Pinned));
            assert!(
                loaded_b
                    .state
                    .commitment_cache_pins
                    .pins
                    .values()
                    .map(|p| p.payload_bytes)
                    .sum::<usize>()
                    <= MAX_COMMITMENT_CACHE_PINNED_BYTES
            );
        }
        assert!(
            byte_evt < 100,
            "2 MiB byte cap must trigger well under 100 msgs"
        );
    }
    assert!(saw_bytes_refusal);
}
