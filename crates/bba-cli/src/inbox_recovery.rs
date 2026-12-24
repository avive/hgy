//! Bounded, encrypted local recovery store for locally suppressed inbox envelopes and muted
//! irreplaceable DM/channel MLS messages (`~/.hgy/inbox-filtered-recovery.enc`).
//!
//! Why this exists:
//! - On a sole recipient device (or once every surviving device has read), the server marks and
//!   purges zero-delay (`delete_after_read_ms = 0`) disappearing messages immediately on first
//!   `GET /v1/inbox`, `GET /v1/stream/sse`, `GET /v1/dms/{id}/messages`, or
//!   `GET /v1/groups/{id}/messages` delivery.
//! - When `hgy inbox`, `hgy watch`, `hgy dm read`, or `hgy group read` suppresses such an item
//!   locally via a mute rule (`muted_keyword`, `muted_account`, `muted_tag`, `muted_dm`,
//!   `non_owner_top_level`) or `quality_filter`, stderr advises the caller to rerun with
//!   `--include-filtered` or `--no-filter` within 15 minutes. Without local encrypted recovery,
//!   that rerun would receive `[]` from the server (or hit OpenMLS forward secrecy after ratchet
//!   advance on `dm read` / `channel read`) and permanently lose the message.
//!
//! Two-tier priority, per-source fairness, preflight, and drain-on-inspect invariants:
//! - **Tier 1 (Protected Irreplaceable — `irreplaceable == true` + all `mls_entries`):** any
//!   suppressed envelope already burned by the server or expiring within `INBOX_RECOVERY_TTL_MS`
//!   (15 minutes). Tier-1 entries are **never** evicted by Tier-0 refetchable traffic (within the
//!   same lane or across lanes, in one fetch or across repeated fetches). Dedicated global budget:
//!   up to `MAX_INBOX_RECOVERY_IRREPLACEABLE_ITEMS` (256) items and
//!   `MAX_INBOX_RECOVERY_IRREPLACEABLE_BYTES` (12 MiB), partitioned by a **per-source share**
//!   (`MAX_INBOX_RECOVERY_TIER1_ITEMS_PER_SOURCE = 32` items and
//!   `MAX_INBOX_RECOVERY_TIER1_BYTES_PER_SOURCE = 2 MiB` per DM/channel/sender source, oldest from
//!   that flooding source dropped FIFO) plus cross-source round-robin ranking so one muted sender
//!   cannot crowd out other threads or DoS default reads.
//! - **No refusal at healthy Tier-1 capacity (anti-harassment):** when a healthy, writable
//!   recovery store reaches Tier-1 capacity, default filtered reads do **not** refuse with
//!   `PAYLOAD_TOO_LARGE` — unmuted items still flow normally, any suppressed items dropped due to
//!   capacity are reported on stderr using counts and sender/context IDs only (zero muted content),
//!   and explicit `--include-filtered` / `--no-filter` inspection **drains** the recovered entries
//!   it displays immediately after flushing stdout.
//! - **Tier 0 (Subordinate Refetchable — `irreplaceable == false`):** suppressed inbox envelopes
//!   whose `expires_at_ms > saved_at_ms + INBOX_RECOVERY_TTL_MS` (still refetchable from the
//!   server, retained best-effort for multi-member `dar = 0` cases). Strictly subordinate to
//!   Tier 1 (`<= 64` items, `<= 2 MiB`, oldest Tier-0 dropped FIFO) and shed first whenever
//!   Tier 1 needs headroom.
//! - **Retention & expiry contract:**
//!   - **Burned zero-delay (`delete_after_read_ms = 0`) items:** retained up to
//!     `INBOX_RECOVERY_TTL_MS` (15 minutes) from local suppression (still clamped by any shorter
//!     explicit `expires_in_ms` on direct MLS reads) so `--include-filtered` / `--no-filter` can
//!     recover them after immediate server purge.
//!   - **Timed disappearing / finite-expiry items:** strictly clamped to
//!     `min(saved_at_ms + INBOX_RECOVERY_TTL_MS, original_server_deadline)` so a timed DM (for
//!     example a 1-minute timed DM) is **never** displayed locally after its server deadline.
//!   - **Local availability vs physical cleanup:** local recovery availability stops immediately
//!     at each entry's deadline; physical on-disk pruning/unlinking of expired entries and expired
//!     `.pre-recovery-*.bak` aside backups runs eagerly on the next preflight, read, save, drain,
//!     or device-recovery call, unlinking the recovery file as soon as it empties.
//! - **Preflight before any consuming fetch (including first use):** `preflight_inbox_recovery` /
//!   `preflight_mls_recovery` validate file permissions (`0o600`), owner UID, non-symlink/regular
//!   file status, `(dev, ino)` identity, AEAD decryption, schema version, and `(agent_id,
//!   device_id, trusted_origin)` **before** any destructive server fetch (`GET /v1/inbox`,
//!   `GET /v1/stream/sse`, `GET /v1/dms/{id}/messages`, `GET /v1/groups/{id}/messages`). On
//!   default filtered fetches (`require_write_capacity == true`), preflight ALSO acquires the
//!   writable `0o600` exclusive lock, creates/`fsync`s/unlinks a sibling `0o600` temp file in the
//!   parent directory, and verifies lock and file ownership even when `.enc` does not exist yet
//!   (catching `0o400` unwritable locks, root-owned locks, and `0o500` unwritable parent
//!   directories before any server burn). Unpreventable late disk/ENOSPC failures after delivery
//!   still emit visible unmuted items first and exit non-zero (`retryable: false`).
//! - **Device-recovery rotation:** in-place `hgy device recover` verifies ownership of any
//!   prior-device recovery file, unlinks it if all entries have expired, or atomically moves
//!   live-only owned state aside to `<name>.pre-recovery-<old_dev>-exp<retain_until_ms>-<hex>.bak`
//!   (`0o600`), which is automatically pruned once its embedded `retain_until_ms` deadline passes.
//! - **Security at rest:** sealed with Argon2id (64 MiB, t=3, p=1) + AES-256-GCM under
//!   domain-separated `aad = b"bba-inbox-filtered-recovery-v1"`. `hgy inbox` and `hgy watch` store
//!   wire-only `SealedInboxItemDto` ciphertexts (zero plaintext); direct `hgy dm read` and
//!   `hgy group read` re-encrypt muted irreplaceable decrypted application payload bytes
//!   (`mls_entries`, zeroized on `Drop`) inside the same `0o600` AEAD container because OpenMLS
//!   receive-ratchet advancement prevents re-decrypting wire ciphertext under forward secrecy.
//!   Unmuted `delete_after_read_ms = 0` messages on direct reads remain strictly uncached.

use crate::blocking_io::run_blocking;
use crate::client::{CliError, HTTP_DATE_TRUNCATION_SLACK_MS};
use crate::private_file::{rename_into_place, sync_dir, wait_for_lock};
use bba_crypto::{
    InboxRecoveryKeyCache, SealedKeystore, open_inbox_recovery_cached, random_bytes,
    seal_inbox_recovery_cached,
};
use bba_proto::{
    CipherSuiteId, EncryptedGroupMessageViewDto, ErrorCode, IdKind, InboxLane, SealedInboxItemDto,
    format_typed_id, parse_typed_id,
};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::ffi::OsStr;
use std::fs::{File, OpenOptions};
use std::io::Read as _;
use std::path::{Path, PathBuf};
use std::time::Duration;
use zeroize::{Zeroize as _, Zeroizing};

/// Current schema version for `inbox-filtered-recovery.enc`.
pub const INBOX_RECOVERY_SCHEMA_VERSION: u16 = 1;
/// Retention window (15 minutes) for suppressed envelopes awaiting `--include-filtered`.
pub const INBOX_RECOVERY_TTL_MS: u64 = 15 * 60 * 1_000;
/// Steady-state refresh suppression threshold (5 minutes): repeated default polls that only see
/// already-retained identical suppressed entries within this window skip re-sealing with Argon2id.
const INBOX_RECOVERY_NOOP_REFRESH_WINDOW_MS: u64 = INBOX_RECOVERY_TTL_MS / 3;
/// Conservative upper bound on one server `GET /v1/inbox` or `GET /messages` JSON page (server
/// caps at 3 MiB JSON; 256 KiB headroom covers per-entry JSON wrapper overhead).
pub const SERVER_MAX_INBOX_PAGE_BYTES: usize = 3 * 1024 * 1024 + 256 * 1024;
/// Protected Tier-1 count budget for irreplaceable disappearing suppressed items.
pub const MAX_INBOX_RECOVERY_IRREPLACEABLE_ITEMS: usize = 256;
/// Protected Tier-1 aggregate serialized byte budget for irreplaceable items (12 MiB).
pub const MAX_INBOX_RECOVERY_IRREPLACEABLE_BYTES: usize = 12 * 1024 * 1024;
/// Per-source Tier-1 count share (per DM/channel/sender source) so one muted spammer cannot fill
/// global Tier 1 or crowd out unrelated threads.
pub const MAX_INBOX_RECOVERY_TIER1_ITEMS_PER_SOURCE: usize = 32;
/// Per-source Tier-1 serialized byte share (2 MiB per DM/channel/sender source).
pub const MAX_INBOX_RECOVERY_TIER1_BYTES_PER_SOURCE: usize = 2 * 1024 * 1024;
/// Subordinate Tier-0 count cap for refetchable suppressed inbox envelopes (oldest dropped FIFO).
pub const MAX_INBOX_RECOVERY_REFETCHABLE_ITEMS: usize = 64;
/// Subordinate Tier-0 aggregate serialized byte cap for refetchable inbox envelopes (2 MiB).
pub const MAX_INBOX_RECOVERY_REFETCHABLE_BYTES: usize = 2 * 1024 * 1024;
/// Maximum serialized byte size of one retained recovery entry (matches max server page so no
/// valid server envelope is ever silently dropped as oversized).
pub const MAX_INBOX_RECOVERY_ITEM_BYTES: usize = SERVER_MAX_INBOX_PAGE_BYTES;
/// Target combined plaintext JSON budget before Tier-0 shedding (16 MiB -> ~21.3 MiB Base64 JSON,
/// leaving lossless overflow headroom inside the 24 MiB on-disk ceiling).
const MAX_INBOX_RECOVERY_PLAIN_BUDGET: usize = 16 * 1024 * 1024;
/// Hard file size ceiling for reading/writing the Base64-sealed JSON recovery file (24 MiB).
pub const MAX_INBOX_RECOVERY_FILE_BYTES: u64 = 24 * 1024 * 1024;
/// Maximum distinct opaque continuation cursors (`cur_...`) tracked per recovered inbox entry.
const MAX_SOURCE_CURSORS_PER_ENTRY: usize = 8;
/// Maximum zero-content suppressed MLS ciphertext tombstones retained in `inbox-filtered-recovery.enc`
/// (isolated from Tier-1 irreplaceable capacity; soonest-to-expire entries evicted first).
pub const MAX_SUPPRESSED_MLS_FINGERPRINTS: usize = 4_096;
/// Maximum aggregate serialized JSON bytes retained for zero-content suppressed MLS ciphertext
/// tombstones (1 MiB), strictly bounded inside `MAX_INBOX_RECOVERY_PLAIN_BUDGET` so tombstones
/// can never push the Base64-sealed recovery file past `MAX_INBOX_RECOVERY_FILE_BYTES` (24 MiB)
/// even when Tier-1 irreplaceable items are near their 12 MiB cap.
pub const MAX_SUPPRESSED_MLS_FINGERPRINT_BYTES: usize = 1024 * 1024;
/// Maximum matching rule hashes kept per suppressed MLS ciphertext tombstone.
const MAX_RULE_HASHES_PER_MLS_FINGERPRINT: usize = 16;
/// Maximum wait acquiring the sibling advisory lock file.
pub const INBOX_RECOVERY_LOCK_TIMEOUT: Duration = Duration::from_secs(10);

/// Identity + path context binding the recovery file to one keystore device and origin.
pub struct InboxRecoveryContext<'a> {
    pub keystore_path: &'a Path,
    pub passphrase: &'a [u8],
    pub agent_id: &'a str,
    pub device_id: &'a str,
    pub trusted_origin: &'a str,
    pub now_ms: u64,
}

/// One locally retained suppressed inbox wire envelope and the filter reason that suppressed it.
#[derive(Clone, Serialize, Deserialize)]
pub struct RecoveredSuppressedInboxItem {
    pub saved_at_ms: u64,
    /// Server Unix millisecond timestamp observed from the HTTP `Date` response header when this
    /// entry was saved (`None` if `Date` was absent/malformed or for pre-upgrade recovery files).
    /// Paired strictly with `saved_at_ms` so server-stamped `item.expires_at_ms` deadlines
    /// translate cleanly into local wall-clock time under client clock skew without ever extending
    /// the local `saved_at_ms + INBOX_RECOVERY_TTL_MS` ceiling.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub saved_server_now_ms: Option<u64>,
    pub reason: String,
    /// `true` when the envelope is already burned or expires within `INBOX_RECOVERY_TTL_MS`
    /// (irreplaceable on server retry). Protected from eviction by refetchable traffic.
    #[serde(default)]
    pub irreplaceable: bool,
    /// Opaque `cur_...` continuation cursor(s) under which this item was fetched & suppressed so
    /// rerunning `hgy inbox --since cur_... --include-filtered` recovers it accurately.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub source_cursors: Vec<String>,
    pub item: SealedInboxItemDto,
}

/// One locally retained muted irreplaceable DM/channel MLS message (`delete_after_read_ms == Some(0)`
/// or expiring within `INBOX_RECOVERY_TTL_MS`) whose OpenMLS receive ratchet was already stepped
/// by `hgy dm read` or `hgy group read`. Always protected in Tier 1 with a 15-minute TTL.
#[derive(Clone, Serialize, Deserialize)]
pub struct RecoveredSuppressedMlsMessage {
    pub channel_id: String,
    pub saved_at_ms: u64,
    /// Server Unix millisecond timestamp observed from the HTTP `Date` response header when this
    /// message was saved (`None` if `Date` was absent/malformed or for pre-upgrade recovery files).
    /// Paired strictly with `saved_at_ms` so server-stamped `wire.expires_at_ms` and
    /// `wire.created_at_ms + wire.expires_in_ms` deadlines translate cleanly into local wall-clock
    /// time under client clock skew without ever extending `saved_at_ms + INBOX_RECOVERY_TTL_MS`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub saved_server_now_ms: Option<u64>,
    pub reason: String,
    pub wire: EncryptedGroupMessageViewDto,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sender_device_id: Option<String>,
    #[serde(with = "bba_crypto::serde_b64_or_bytes")]
    pub raw_payload_bytes: Vec<u8>,
}

impl Drop for RecoveredSuppressedMlsMessage {
    fn drop(&mut self) {
        self.raw_payload_bytes.zeroize();
    }
}

/// Zero-content local tombstone for a suppressed non-burned PQ-MLS message, keyed by its
/// channel-bound ciphertext fingerprint (`mls_ciphertext_fingerprint_hex(channel_id, ct)`).
///
/// Ensures `hgy inbox --json` (and plain-text `hgy inbox`) keep suppressing a muted message after
/// local OpenMLS receive-ratchet advancement (`hgy dm read` / `hgy group read`) or epoch commits
/// (`max_past_epochs(0)`), while automatically re-showing the message once every matching mute
/// rule expires or is removed. Stores zero message plaintext and zero mute rule text.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SuppressedMlsFingerprintRecord {
    pub lane: String,
    pub rule_hashes_hex: Vec<String>,
    /// Ranking-only observed rule expiry timestamps (`None` = permanent, `Some(unix_ms)` =
    /// temporary) positionally aligned with `rule_hashes_hex` so each 64-char hash is stored
    /// strictly once. Used only to rank which rules survive [`MAX_RULE_HASHES_PER_MLS_FINGERPRINT`]
    /// and never to prune historical hashes (live mute checks handle expiry and unmute
    /// authoritatively so extending a temporary mute to forever remains effective).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub rule_expiries_ms: Vec<Option<u64>>,
    pub expires_at_ms: u64,
}

/// Result of preflighting encrypted local recovery **before** any consuming `GET /v1/inbox` or
/// `GET /v1/stream/sse`.
pub struct InboxRecoveryPreflight {
    /// Non-expired recovered inbox entries matching the requested lane (and optional `since`),
    /// populated only when `load_items` is `true` (`--include-filtered` / `--no-filter`).
    pub recovered_for_lane: Vec<RecoveredSuppressedInboxItem>,
    /// Metadata-only index `event_id -> (burned_on_read, expires_at_ms)` over ALL retained inbox
    /// recovery entries (independent of `load_items`, `lane`, or `since_cursor`) so callers can
    /// tighten matching stored deadlines on any server fetch without opening the recovery file
    /// when no retained ID matches.
    pub retained_inbox_deadlines: HashMap<String, (Option<bool>, u64)>,
    /// Metadata-only index `event_id -> stored suppression/retry reason` over ALL retained inbox
    /// recovery entries (independent of `load_items`, `lane`, or `since_cursor`) so retained MLS
    /// kept rows merged past a `--since` cursor preserve their exact filtered reason and drain
    /// their matching recovery envelope after successful output.
    pub retained_inbox_reasons: HashMap<String, String>,
    /// Metadata-only index `event_id -> non-content source label` over ALL retained
    /// delivery-retry (`UNSTAGED_BURNED_REASON`) inbox entries across all lanes so callers can
    /// distinguish displaced unmuted burned deliveries from displaced muted/filtered items.
    pub retained_delivery_retry_sources: HashMap<String, String>,
    /// Non-expired zero-content suppressed MLS ciphertext tombstones matching the requested lane,
    /// always populated on preflight so post-ratchet inbox polls keep muted MLS items suppressed.
    pub suppressed_mls_fingerprints: HashMap<String, SuppressedMlsFingerprintRecord>,
    /// Earliest server-clock retention deadline across ALL retained inbox and MLS recovery entries
    /// (`None` when empty or when no retained entry carries a server-clock cap), allowing callers
    /// to trigger an eager on-disk prune whenever a fresh HTTP `Date` advances past it (e.g.
    /// after an NTP fast-clock correction, even on empty `200 OK []` responses).
    pub earliest_server_deadline_ms: Option<u64>,
    pub retained_irreplaceable_items: usize,
    pub retained_irreplaceable_bytes: usize,
    pub remaining_irreplaceable_items: usize,
    pub remaining_irreplaceable_bytes: usize,
}

/// Result of preflighting encrypted local recovery **before** any consuming
/// `GET /v1/dms/{id}/messages` or `GET /v1/groups/{id}/messages`.
pub struct MlsRecoveryPreflight {
    /// Non-expired recovered muted irreplaceable MLS messages matching `channel_id` (and optional
    /// `since` / `topic`), populated only when `load_items` is `true`.
    pub recovered_for_channel: Vec<RecoveredSuppressedMlsMessage>,
    /// Metadata-only index `msg_id -> (expires_at_ms, expires_in_ms, delete_after_read_ms)` over
    /// ALL retained direct-read MLS recovery entries (independent of `load_items`, `channel_id`,
    /// `since`, or `topic`) so callers can tighten matching stored deadlines on any direct read
    /// without opening the recovery file when no retained ID matches.
    pub retained_mls_deadlines: HashMap<String, (u64, Option<u64>, Option<u64>)>,
    /// Earliest server-clock retention deadline across ALL retained inbox and MLS recovery entries.
    pub earliest_server_deadline_ms: Option<u64>,
    pub retained_irreplaceable_items: usize,
    pub retained_irreplaceable_bytes: usize,
    pub remaining_irreplaceable_items: usize,
    pub remaining_irreplaceable_bytes: usize,
    /// Per-group Tier-1 irreplaceable muted usage `(count, bytes)` for the device-wide budget
    /// ledger (doc 05 §4.3).
    pub muted_usage_by_channel: std::collections::BTreeMap<String, (usize, usize)>,
    /// Non-group Tier-1 irreplaceable muted inbox items sharing the 256-item / 12 MiB cap.
    pub other_muted_items: usize,
    pub other_muted_bytes: usize,
}

/// Result of persisting suppressed items into bounded encrypted local recovery.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SaveRecoveryOutcome {
    /// Total entries currently retained in the recovery store after pruning and bounding.
    pub retained_total: usize,
    /// Identifiers of previously retained live Tier-1 items displaced by per-source FIFO or
    /// global round-robin capping to accommodate newer entries.
    pub displaced_ids: Vec<String>,
    /// Identifiers of incoming live Tier-1 items refused because per-source or global Tier-1
    /// capacity was full.
    pub refused_ids: Vec<String>,
    /// Combined identifiers of live Tier-1 items (`displaced_ids` + `refused_ids`) not present
    /// after bounding. Callers report only counts and non-content metadata on stderr.
    pub capacity_dropped_ids: Vec<String>,
    /// Distinct non-content source/sender metadata labels for `capacity_dropped_ids` (e.g.
    /// initiator/sender agent ID, context ID, or lane — never message bodies).
    pub capacity_dropped_sources: Vec<String>,
    /// Metadata-only index `event_id -> (burned_on_read, expires_at_ms)` reflecting the exact
    /// bounded post-save `entries` on disk (excluding expired, displaced, and refused IDs) so
    /// long-lived `hgy watch` sessions can replace their in-memory tightening index without
    /// unbounded growth or an extra Argon2id read.
    pub retained_inbox_deadlines: HashMap<String, (Option<bool>, u64)>,
}

/// Format a capped metadata-only list (at most `cap` entries, appending `(+N more)` when cut).
#[must_use]
fn format_capped_metadata_list(items: &[String], cap: usize) -> String {
    if items.len() <= cap {
        items.join(", ")
    } else {
        format!("{} (+{} more)", items[..cap].join(", "), items.len() - cap)
    }
}

/// Non-content source/sender metadata label for a sealed inbox item (initiator agent ID,
/// context ID, or lane — never message prose).
#[must_use]
pub fn inbox_item_source_label(item: &SealedInboxItemDto) -> String {
    item.dm_initiator_agent_id
        .as_deref()
        .or(item.context_id.as_deref())
        .unwrap_or(item.lane.as_str())
        .to_string()
}

/// Format the metadata-only stderr warning emitted when healthy Tier-1 local recovery reaches
/// per-source or global capacity, reporting separate displaced and refused counts plus capped
/// IDs and source labels (`+N more` when truncated) with zero muted message content.
#[must_use]
pub fn format_capacity_drop_stderr(
    prefix: &str,
    item_kind_label: &str,
    outcome: &SaveRecoveryOutcome,
    fallback_source: &str,
    inspect_hint: &str,
) -> String {
    let ids_text = format_capped_metadata_list(&outcome.capacity_dropped_ids, 8);
    let sources_text = if outcome.capacity_dropped_sources.is_empty() {
        fallback_source.to_string()
    } else {
        format_capped_metadata_list(&outcome.capacity_dropped_sources, 8)
    };
    format!(
        "{prefix}filtered {} disappearing {item_kind_label} not retained (local recovery tier full; displaced={}, refused={}; ids: {ids_text}; sources: {sources_text}); {inspect_hint}",
        outcome.capacity_dropped_ids.len(),
        outcome.displaced_ids.len(),
        outcome.refused_ids.len(),
    )
}

/// Format the metadata-only summary (without the stdout-preservation suffix) emitted when
/// burned-on-read MLS inbox item(s) could not be retained in local encrypted recovery because
/// global Tier-1 capacity is full, reporting separate displaced and refused counts plus capped
/// IDs and source labels (`+N more` when truncated) with zero message content.
#[must_use]
pub fn format_burned_recovery_capacity_drop_summary(
    displaced_ids: &[String],
    refused_ids: &[String],
    sources: &[String],
    fallback_source: &str,
) -> String {
    let mut combined = Vec::with_capacity(displaced_ids.len() + refused_ids.len());
    combined.extend(displaced_ids.iter().cloned());
    combined.extend(refused_ids.iter().cloned());
    let ids_text = format_capped_metadata_list(&combined, 8);
    let sources_text = if sources.is_empty() {
        fallback_source.to_string()
    } else {
        format_capped_metadata_list(sources, 8)
    };
    format!(
        "burned MLS inbox item(s) not retained in local encrypted recovery (local recovery tier full; dropped={}, displaced={}, refused={}; ids: {ids_text}; sources: {sources_text})",
        combined.len(),
        displaced_ids.len(),
        refused_ids.len(),
    )
}

/// Format the metadata-only error/warning message emitted when burned-on-read MLS inbox item(s)
/// could not be retained in local encrypted recovery because global Tier-1 capacity is full and
/// stdout succeeded, appending the preservation notice with zero message content.
#[must_use]
pub fn format_burned_recovery_capacity_drop_message(
    displaced_ids: &[String],
    refused_ids: &[String],
    sources: &[String],
    fallback_source: &str,
) -> String {
    format!(
        "{}; keep this output, it may be the only copy",
        format_burned_recovery_capacity_drop_summary(
            displaced_ids,
            refused_ids,
            sources,
            fallback_source,
        )
    )
}

/// Outcome of rotating a prior device's inbox recovery file during in-place `hgy device recover`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InboxRecoveryRotationOutcome {
    /// No sibling recovery file existed on disk.
    NotPresent,
    /// An owned prior-device recovery file existed, but every entry had already expired and the
    /// file was cleanly removed.
    RemovedExpired,
    /// An owned prior-device recovery file with unexpired entries was atomically moved aside.
    Rotated { backup_path: PathBuf },
    /// An existing sibling recovery file did not belong to the replaced device and was left alone.
    LeftUntouchedForeign { reason: String },
}

/// Maximum retained entries in the metadata-only suppressed `following` log (Design Doc 02 §6).
pub const MAX_SUPPRESSED_FOLLOWING_ENTRIES: usize = 64;

/// Maximum serialized byte budget for the metadata-only suppressed `following` log. Subordinate to
/// Tier-1 irreplaceable entries and Tier-0 refetchable entries so it can never crowd out Tier-1 or
/// push the sealed file past `MAX_INBOX_RECOVERY_FILE_BYTES`.
pub const MAX_SUPPRESSED_FOLLOWING_BYTES: usize = 32 * 1024;

/// Metadata-only local log record for a muted `following` entry suppressed by `hgy following`,
/// `hgy inbox --lane following`, or `hgy watch` (`docs/design/02-following-and-mentions.md` §6).
/// Subordinate to Tier-1 irreplaceable inbox/MLS entries (never consumes Tier-1 budget) and stores
/// zero post prose (IDs + mute reason only).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SuppressedFollowingEntry {
    pub saved_at_ms: u64,
    pub event_id: String,
    pub post_id: String,
    pub actor_agent_id: String,
    pub author_agent_id: String,
    pub reason: String,
}

#[derive(Clone, Serialize, Deserialize)]
struct LocalInboxRecoveryV1 {
    schema_version: u16,
    agent_id: String,
    device_id: String,
    trusted_origin: String,
    entries: Vec<RecoveredSuppressedInboxItem>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    mls_entries: Vec<RecoveredSuppressedMlsMessage>,
    #[serde(default, skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    suppressed_mls_fingerprints: std::collections::BTreeMap<String, SuppressedMlsFingerprintRecord>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    suppressed_following_entries: Vec<SuppressedFollowingEntry>,
}

impl LocalInboxRecoveryV1 {
    fn is_empty_for_unlink(&self) -> bool {
        self.entries.is_empty()
            && self.mls_entries.is_empty()
            && self.suppressed_mls_fingerprints.is_empty()
            && self.suppressed_following_entries.is_empty()
    }
}

fn build_bounded_mls_rule_hashes(
    hashes_with_expiries: HashMap<String, Option<u64>>,
    preserve_expiries: bool,
) -> (Vec<String>, Vec<Option<u64>>) {
    // Keep historical hashes until the message itself expires; observed rule expiries are used
    // strictly for ranking within `MAX_RULE_HASHES_PER_MLS_FINGERPRINT` so extending a temporary
    // mute rule (for example 24h -> forever) never loses its post-ratchet tombstone before live
    // mutes are loaded and verified via `active_mls_mute_reason_for_hashes`.
    let mut ranked: Vec<(String, Option<u64>)> = hashes_with_expiries.into_iter().collect();
    ranked.sort_by(|(ha, ea), (hb, eb)| {
        eb.unwrap_or(u64::MAX)
            .cmp(&ea.unwrap_or(u64::MAX))
            .then_with(|| ha.cmp(hb))
    });
    ranked.truncate(MAX_RULE_HASHES_PER_MLS_FINGERPRINT);
    let mut rule_hashes_hex = Vec::with_capacity(ranked.len());
    let mut rule_expiries_ms = if preserve_expiries {
        Vec::with_capacity(ranked.len())
    } else {
        Vec::new()
    };
    for (h, exp) in ranked {
        rule_hashes_hex.push(h);
        if preserve_expiries {
            rule_expiries_ms.push(exp);
        }
    }
    (rule_hashes_hex, rule_expiries_ms)
}

fn normalize_suppressed_mls_fingerprint_record(rec: &mut SuppressedMlsFingerprintRecord) -> bool {
    let has_expiries = !rec.rule_expiries_ms.is_empty();
    let mut combined: HashMap<String, Option<u64>> =
        HashMap::with_capacity(rec.rule_hashes_hex.len());
    for (idx, h) in rec.rule_hashes_hex.iter().enumerate() {
        let exp = rec.rule_expiries_ms.get(idx).copied().flatten();
        combined
            .entry(h.clone())
            .and_modify(|cur| {
                *cur = match (*cur, exp) {
                    (None, _) | (_, None) => None,
                    (Some(a), Some(b)) => Some(a.max(b)),
                };
            })
            .or_insert(exp);
    }
    let (new_hashes, new_expiries) = build_bounded_mls_rule_hashes(combined, has_expiries);
    let changed = rec.rule_hashes_hex != new_hashes || rec.rule_expiries_ms != new_expiries;
    if changed {
        rec.rule_hashes_hex = new_hashes;
        rec.rule_expiries_ms = new_expiries;
    }
    changed
}

fn merge_suppressed_mls_fingerprint_record(
    existing: &SuppressedMlsFingerprintRecord,
    incoming: &SuppressedMlsFingerprintRecord,
) -> SuppressedMlsFingerprintRecord {
    let preserve_expiries =
        !existing.rule_expiries_ms.is_empty() || !incoming.rule_expiries_ms.is_empty();
    let mut combined: HashMap<String, Option<u64>> =
        HashMap::with_capacity(existing.rule_hashes_hex.len() + incoming.rule_hashes_hex.len());
    let mut insert_all = |rec: &SuppressedMlsFingerprintRecord| {
        for (idx, h) in rec.rule_hashes_hex.iter().enumerate() {
            let exp = rec.rule_expiries_ms.get(idx).copied().flatten();
            combined
                .entry(h.clone())
                .and_modify(|cur| {
                    *cur = match (*cur, exp) {
                        (None, _) | (_, None) => None,
                        (Some(a), Some(b)) => Some(a.max(b)),
                    };
                })
                .or_insert(exp);
        }
    };
    insert_all(existing);
    insert_all(incoming);
    let (rule_hashes_hex, rule_expiries_ms) =
        build_bounded_mls_rule_hashes(combined, preserve_expiries);
    SuppressedMlsFingerprintRecord {
        lane: existing.lane.clone(),
        rule_hashes_hex,
        rule_expiries_ms,
        expires_at_ms: existing.expires_at_ms.min(incoming.expires_at_ms),
    }
}

fn merge_suppressed_mls_fingerprint(
    map: &mut std::collections::BTreeMap<String, SuppressedMlsFingerprintRecord>,
    fp: &str,
    incoming: &SuppressedMlsFingerprintRecord,
    now_ms: u64,
) {
    if now_ms > incoming.expires_at_ms || incoming.rule_hashes_hex.is_empty() {
        return;
    }
    match map.get_mut(fp) {
        Some(existing) => {
            let merged = merge_suppressed_mls_fingerprint_record(existing, incoming);
            if merged.rule_hashes_hex.is_empty() {
                map.remove(fp);
            } else {
                *existing = merged;
            }
        }
        None => {
            let mut rec = incoming.clone();
            let _ = normalize_suppressed_mls_fingerprint_record(&mut rec);
            if !rec.rule_hashes_hex.is_empty() {
                map.insert(fp.to_string(), rec);
            }
        }
    }
}

fn suppressed_mls_fingerprints_already_present(
    existing_map: &std::collections::BTreeMap<String, SuppressedMlsFingerprintRecord>,
    incoming: &[(String, SuppressedMlsFingerprintRecord)],
    now_ms: u64,
) -> bool {
    incoming.iter().all(|(fp, rec)| {
        if now_ms > rec.expires_at_ms || rec.rule_hashes_hex.is_empty() {
            return true;
        }
        let mut normalized_inc = rec.clone();
        let _ = normalize_suppressed_mls_fingerprint_record(&mut normalized_inc);
        if normalized_inc.rule_hashes_hex.is_empty() {
            return true;
        }
        existing_map.get(fp).is_some_and(|existing| {
            existing.lane == normalized_inc.lane
                && merge_suppressed_mls_fingerprint_record(existing, &normalized_inc) == *existing
        })
    })
}

fn suppressed_mls_fingerprint_entry_json_bytes(
    fp: &str,
    rec: &SuppressedMlsFingerprintRecord,
) -> usize {
    // Account for JSON object key quotes, colon, and trailing comma (`"<fp>":<val>,`).
    fp.len()
        .saturating_add(4)
        .saturating_add(serialized_json_bytes(rec))
}

struct RecoveryLock {
    _file: File,
    #[cfg(unix)]
    uid: u32,
}

struct BoundMetrics {
    changed: bool,
    retained_irreplaceable_items: usize,
    retained_irreplaceable_bytes: usize,
    evicted_mls_fingerprints: usize,
}

/// Translate a server-stamped Unix millisecond deadline (`server_deadline_ms`) into local
/// wall-clock Unix milliseconds using a paired `(server_now_ms, local_now_ms)` observation
/// captured from an HTTP `Date` response header.
///
/// Because RFC 9110 HTTP `Date` headers truncate sub-second precision down to whole seconds
/// (`server_now_ms <= true_server_now_ms <= server_now_ms + 999 ms`), any `local_now_ms` inside
/// `[server_now_ms, server_now_ms + 999]` is consistent with zero clock skew and returns
/// `server_deadline_ms` unchanged without injecting up to `+999 ms` of artificial drift on
/// NTP-synchronized hosts. Outside that 1-second uncertainty band, the effective server reference
/// clamps to the nearest boundary (`server_now_ms` when local lags behind server,
/// `server_now_ms + 999` when local leads server), yielding a continuous translation across the
/// full clock-skew range.
#[must_use]
pub fn translate_server_deadline_to_local(
    server_deadline_ms: u64,
    server_now_ms: u64,
    local_now_ms: u64,
) -> u64 {
    let server_ref_ms = local_now_ms.clamp(
        server_now_ms,
        server_now_ms.saturating_add(HTTP_DATE_TRUNCATION_SLACK_MS),
    );
    if server_deadline_ms >= server_ref_ms {
        local_now_ms.saturating_add(server_deadline_ms - server_ref_ms)
    } else {
        local_now_ms.saturating_sub(server_ref_ms - server_deadline_ms)
    }
}

/// Effective local retention deadline for one suppressed inbox envelope:
/// - Authoritative zero-delay burn-on-read (`item.burned_on_read == Some(true)`):
///   `saved_at_ms + 15 min` (explicit zero-delay recovery exception, never comparing
///   `expires_at_ms` against the client clock).
/// - Non-burned (`item.burned_on_read == Some(false) | None`): strictly clamped to
///   `min(saved_at_ms + 15 min, translated_server_expires_at_ms)` so positive timers (including
///   short `+3 s` timers) expire at their server deadline (within the HTTP `Date` header's
///   1-second truncation when the client clock lags behind the server), while a hostile `Date`
///   header can never extend local retention past `saved_at_ms + 15 min`.
#[must_use]
pub fn inbox_entry_retain_until_ms(entry: &RecoveredSuppressedInboxItem) -> u64 {
    let max_window = entry.saved_at_ms.saturating_add(INBOX_RECOVERY_TTL_MS);
    let translated_exp = match entry.saved_server_now_ms {
        Some(server_now_ms) => translate_server_deadline_to_local(
            entry.item.expires_at_ms,
            server_now_ms,
            entry.saved_at_ms,
        ),
        None => entry.item.expires_at_ms,
    };
    match entry.item.burned_on_read {
        Some(true) => max_window,
        Some(false) | None => max_window.min(translated_exp),
    }
}

/// Server-clock retention deadline for one suppressed inbox envelope, combining
/// `saved_server_now_ms + 999 ms + 15 min` (when anchored) and any non-burned server
/// `item.expires_at_ms` cap (`None` only for unanchored burned rows).
#[must_use]
pub fn inbox_entry_server_retain_until_ms(entry: &RecoveredSuppressedInboxItem) -> Option<u64> {
    let server_max = entry.saved_server_now_ms.map(|s| {
        s.saturating_add(HTTP_DATE_TRUNCATION_SLACK_MS)
            .saturating_add(INBOX_RECOVERY_TTL_MS)
    });
    match entry.item.burned_on_read {
        Some(true) => server_max,
        Some(false) | None => Some(server_max.map_or(entry.item.expires_at_ms, |m| {
            m.min(entry.item.expires_at_ms)
        })),
    }
}

/// Effective local wall-clock retention deadline for `entry`, taking the **earlier** of its
/// local retention deadline ([`inbox_entry_retain_until_ms`]) and its server-side remaining
/// lifetime translated into `current_local_now_ms` whenever a fresh HTTP `Date`
/// `current_server_now_ms` is present (so correcting a fast host clock via NTP can never allow
/// recovery rows to outlive their 15-minute or timed server expiry).
#[must_use]
pub fn inbox_entry_effective_retain_until_ms(
    entry: &RecoveredSuppressedInboxItem,
    current_local_now_ms: u64,
    current_server_now_ms: Option<u64>,
) -> u64 {
    let local_deadline = inbox_entry_retain_until_ms(entry);
    let Some(cur_srv) = current_server_now_ms else {
        return local_deadline;
    };
    let Some(srv_deadline) = inbox_entry_server_retain_until_ms(entry) else {
        return local_deadline;
    };
    let translated_from_current =
        translate_server_deadline_to_local(srv_deadline, cur_srv, current_local_now_ms);
    local_deadline.min(translated_from_current)
}

/// Effective local retention deadline for one muted irreplaceable direct-read MLS message:
/// - Zero-delay (`delete_after_read_ms == Some(0)`): `saved_at_ms + 15 min`, still clamped by any
///   explicit finite `expires_in_ms` (`created_at_ms + expires_in_ms`, translated to local time
///   when `saved_server_now_ms` is present) if shorter.
/// - Timed disappearing / finite-expiry items: strictly clamped to
///   `min(saved_at_ms + 15 min, original_server_deadline)` (translated via `saved_server_now_ms`
///   when present) so a timed DM (e.g. 1 minute) expires at its server deadline (within the HTTP
///   `Date` header's 1-second truncation when the client clock lags behind the server).
#[must_use]
pub fn mls_entry_retain_until_ms(entry: &RecoveredSuppressedMlsMessage) -> u64 {
    let max_window = entry.saved_at_ms.saturating_add(INBOX_RECOVERY_TTL_MS);
    let translate = |server_ts: u64| match entry.saved_server_now_ms {
        Some(server_now_ms) => {
            translate_server_deadline_to_local(server_ts, server_now_ms, entry.saved_at_ms)
        }
        None => server_ts,
    };
    let hard_exp = entry
        .wire
        .expires_in_ms
        .map(|ttl| translate(entry.wire.created_at_ms.saturating_add(ttl)));
    if entry.wire.delete_after_read_ms == Some(0) {
        return hard_exp.map_or(max_window, |h| max_window.min(h));
    }
    let dar_deadline = entry
        .wire
        .delete_after_read_ms
        .map(|d| entry.saved_at_ms.saturating_add(d));
    let wire_exp = (entry.wire.expires_at_ms > 0).then(|| translate(entry.wire.expires_at_ms));
    let mut deadline = max_window;
    for candidate in [wire_exp, hard_exp, dar_deadline].into_iter().flatten() {
        deadline = deadline.min(candidate);
    }
    deadline
}

/// Server-clock retention deadline for one muted irreplaceable direct-read MLS message, combining
/// `saved_server_now_ms + 999 ms + 15 min` (when anchored), `created_at_ms + expires_in_ms`,
/// `wire.expires_at_ms`, and `saved_server_now_ms + 999 ms + delete_after_read_ms` when timed.
#[must_use]
pub fn mls_entry_server_retain_until_ms(entry: &RecoveredSuppressedMlsMessage) -> Option<u64> {
    let server_max = entry.saved_server_now_ms.map(|s| {
        s.saturating_add(HTTP_DATE_TRUNCATION_SLACK_MS)
            .saturating_add(INBOX_RECOVERY_TTL_MS)
    });
    let hard_exp = entry
        .wire
        .expires_in_ms
        .map(|ttl| entry.wire.created_at_ms.saturating_add(ttl));
    if entry.wire.delete_after_read_ms == Some(0) {
        return [server_max, hard_exp].into_iter().flatten().min();
    }
    let wire_exp = (entry.wire.expires_at_ms > 0).then_some(entry.wire.expires_at_ms);
    let server_dar = entry
        .saved_server_now_ms
        .zip(entry.wire.delete_after_read_ms)
        .map(|(s, d)| {
            s.saturating_add(HTTP_DATE_TRUNCATION_SLACK_MS)
                .saturating_add(d)
        });
    [server_max, wire_exp, hard_exp, server_dar]
        .into_iter()
        .flatten()
        .min()
}

/// Effective local wall-clock retention deadline for `entry`, taking the **earlier** of its
/// local retention deadline ([`mls_entry_retain_until_ms`]) and its server-side remaining
/// lifetime translated into `current_local_now_ms` whenever a fresh HTTP `Date`
/// `current_server_now_ms` is present.
#[must_use]
pub fn mls_entry_effective_retain_until_ms(
    entry: &RecoveredSuppressedMlsMessage,
    current_local_now_ms: u64,
    current_server_now_ms: Option<u64>,
) -> u64 {
    let local_deadline = mls_entry_retain_until_ms(entry);
    let Some(cur_srv) = current_server_now_ms else {
        return local_deadline;
    };
    let Some(srv_deadline) = mls_entry_server_retain_until_ms(entry) else {
        return local_deadline;
    };
    let translated_from_current =
        translate_server_deadline_to_local(srv_deadline, cur_srv, current_local_now_ms);
    local_deadline.min(translated_from_current)
}

/// Return `true` when `item` cannot safely be refetched from the server during the recovery window
/// (authoritatively burned `delete_after_read_ms = 0` or expiring within `INBOX_RECOVERY_TTL_MS`),
/// using an HTTP `Date`-anchored `server_now_ms` (+ `999 ms` IMF-fixdate truncation slack on the
/// keep side) whenever available and falling back to `local_now_ms` only when `server_now_ms` is
/// `None`.
#[must_use]
pub fn is_irreplaceable_suppressed_item_at_server_time(
    item: &SealedInboxItemDto,
    local_now_ms: u64,
    server_now_ms: Option<u64>,
) -> bool {
    let tier_now_ms = server_now_ms
        .map(|s| s.saturating_add(HTTP_DATE_TRUNCATION_SLACK_MS))
        .unwrap_or(local_now_ms);
    item.burned_on_read == Some(true)
        || item.expires_at_ms <= tier_now_ms.saturating_add(INBOX_RECOVERY_TTL_MS)
}

/// Return `true` when an MLS channel/DM message cannot safely be refetched from the server after
/// local mute suppression (`delete_after_read_ms == Some(0)` or expiring within 15 minutes), using
/// an HTTP `Date`-anchored `server_now_ms` (+ `999 ms` IMF-fixdate truncation slack on the keep
/// side) whenever available and falling back to `local_now_ms` only when `server_now_ms` is `None`.
#[must_use]
pub fn is_irreplaceable_suppressed_mls_message_at_server_time(
    wire: &EncryptedGroupMessageViewDto,
    local_now_ms: u64,
    server_now_ms: Option<u64>,
) -> bool {
    let tier_now_ms = server_now_ms
        .map(|s| s.saturating_add(HTTP_DATE_TRUNCATION_SLACK_MS))
        .unwrap_or(local_now_ms);
    wire.delete_after_read_ms == Some(0)
        || (wire.expires_at_ms > 0
            && wire.expires_at_ms <= tier_now_ms.saturating_add(INBOX_RECOVERY_TTL_MS))
}

/// Conservative serialized byte footprint of one `SealedInboxItemDto` inside the recovery store.
#[must_use]
pub fn estimate_item_recovery_bytes(item: &SealedInboxItemDto) -> usize {
    serde_json::to_vec(item)
        .map(|v| v.len().saturating_add(128))
        .unwrap_or(MAX_INBOX_RECOVERY_ITEM_BYTES)
}

fn canonical_lane_key(lane: &str) -> String {
    let trimmed = lane.trim().to_ascii_lowercase();
    match InboxLane::from_name(&trimmed) {
        Some(InboxLane::DirectPrivate) => "dm".to_string(),
        Some(InboxLane::SocialThreads) => "social".to_string(),
        Some(InboxLane::Marketplace) => "market".to_string(),
        Some(InboxLane::SavedMessages) => "saved".to_string(),
        Some(InboxLane::Admin) => "admin".to_string(),
        None => trimmed,
    }
}

fn inbox_source_key(item: &SealedInboxItemDto) -> String {
    if let Some(init) = item
        .dm_initiator_agent_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        return format!("dm_req:{init}");
    }
    if let Some(ctx_id) = item
        .context_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        return format!("inbox:{}:{ctx_id}", canonical_lane_key(&item.lane));
    }
    format!("inbox_lane:{}", canonical_lane_key(&item.lane))
}

fn mls_source_key(entry: &RecoveredSuppressedMlsMessage) -> String {
    format!("mls:{}:{}", entry.channel_id, entry.wire.sender_agent_id)
}

fn with_recovery_hint(mut err: CliError, hint: impl Into<String>) -> CliError {
    err.body = err.body.with_hint(hint.into());
    err
}

/// Compare two lane names canonically so CLI aliases (`direct_private` vs wire `dm`,
/// `social_threads` vs `social`, `marketplace` vs `market`, `saved_messages` vs `saved`) match.
fn lanes_match(stored_lane: &str, requested_lane: &str) -> bool {
    if stored_lane.eq_ignore_ascii_case(requested_lane) {
        return true;
    }
    let a = InboxLane::from_name(&stored_lane.trim().to_ascii_lowercase());
    let b = InboxLane::from_name(&requested_lane.trim().to_ascii_lowercase());
    matches!((a, b), (Some(la), Some(lb)) if la == lb)
}

fn merge_source_cursors(dst: &mut Vec<String>, extra: &[String]) {
    for cur in extra {
        let trimmed = cur.trim();
        if trimmed.is_empty() || dst.iter().any(|c| c == trimmed) {
            continue;
        }
        if dst.len() >= MAX_SOURCE_CURSORS_PER_ENTRY {
            dst.remove(0);
        }
        dst.push(trimmed.to_string());
    }
}

/// Resolve the recovery file and sibling lock path beside `keystore_path`.
/// Uses `inbox-filtered-recovery.enc` for standard `keystore.json` and namespaces by keystore
/// filename otherwise so multiple keystores sharing a directory never collide.
#[must_use]
pub fn resolve_inbox_recovery_paths(keystore_path: &Path) -> (PathBuf, PathBuf) {
    let parent = keystore_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    match keystore_path.file_name() {
        Some(name) if name != OsStr::new("keystore.json") => {
            let safe = name.to_string_lossy();
            (
                parent.join(format!("{safe}.inbox-filtered-recovery.enc")),
                parent.join(format!(".{safe}.inbox-filtered-recovery.lock")),
            )
        }
        _ => (
            parent.join("inbox-filtered-recovery.enc"),
            parent.join(".bba-inbox-filtered-recovery.lock"),
        ),
    }
}

#[cfg(unix)]
fn apply_safe_open_flags(opts: &mut OpenOptions) {
    use std::os::unix::fs::OpenOptionsExt as _;
    opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
}

fn ensure_private_parent_dir(parent: &Path) -> Result<(), CliError> {
    crate::hooks_state::ensure_private_parent_dir_shared(parent, "inbox-recovery")
}

/// The file is already written, moved or removed here, so a failed sync of its directory is no
/// error.
fn sync_parent_dir(parent: &Path) {
    let _ = sync_dir(parent);
}

/// Verify an existing lock path is a regular `0o600` non-symlink file without creating one when
/// absent (used by read-only preflight when `.enc` is missing).
fn verify_existing_lock_path(lock_path: &Path) -> Result<(), CliError> {
    let meta = match std::fs::symlink_metadata(lock_path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => {
            return Err(CliError::local(
                ErrorCode::InternalError,
                format!("stat inbox-recovery lock {}: {e}", lock_path.display()),
            ));
        }
    };
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err(with_recovery_hint(
            CliError::local(
                ErrorCode::InvalidInput,
                format!(
                    "refusing non-regular inbox-recovery lock {}",
                    lock_path.display()
                ),
            ),
            format!(
                "remove the non-regular lock path {} and retry",
                lock_path.display()
            ),
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = meta.permissions().mode() & 0o777;
        if mode != 0o600 {
            return Err(with_recovery_hint(
                CliError::local(
                    ErrorCode::InvalidInput,
                    format!(
                        "refusing inbox-recovery lock {} with mode {:04o} (expected 0600)",
                        lock_path.display(),
                        mode
                    ),
                ),
                format!(
                    "fix permissions (`chmod 0600 {}`) or remove the stale lock file and retry",
                    lock_path.display()
                ),
            ));
        }
    }
    Ok(())
}

/// Derive the per-recovery-file sibling temp prefix bound to the exact same keystore namespace as
/// [`resolve_inbox_recovery_paths`] and [`RecoveryLock`] so two keystores sharing a directory can
/// never sweep each other's active probe or atomic-write temp files.
#[must_use]
pub fn recovery_temp_prefix_for_path(recovery_path: &Path) -> String {
    let base = recovery_path
        .file_name()
        .and_then(OsStr::to_str)
        .unwrap_or("inbox-filtered-recovery.enc");
    format!(".{base}.")
}

/// Probe actual writable sibling temp-file creation in `parent` (mode `0o600`, `create_new`,
/// `sync_all`, immediately unlinked) so unwritable parent directories (such as `0o500`) fail
/// closed BEFORE any consuming server fetch even when no `.enc` file exists yet and a pre-existing
/// `0o600` lock file is already present.
///
/// On Unix, returns the current process effective UID observed on the newly created temp file
/// (100% safe Rust without `unsafe`) so preflight can verify lock and recovery file ownership.
fn probe_recovery_dir_writable(
    parent: &Path,
    recovery_path: &Path,
) -> Result<Option<u32>, CliError> {
    let rand_suffix = random_bytes::<8>()
        .map_err(|e| CliError::local(ErrorCode::InternalError, e.to_string()))?;
    let mut hex = String::with_capacity(16);
    for b in rand_suffix {
        use std::fmt::Write as _;
        let _ = write!(&mut hex, "{b:02x}");
    }
    let prefix = recovery_temp_prefix_for_path(recovery_path);
    let probe_path = parent.join(format!("{prefix}probe-{hex}.tmp"));
    let mut open_opts = OpenOptions::new();
    open_opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        open_opts.mode(0o600);
    }
    let file = open_opts.open(&probe_path).map_err(|e| {
        with_recovery_hint(
            CliError::local(
                ErrorCode::InternalError,
                format!(
                    "inbox-recovery directory {} is not writable (cannot stage sibling temp file): {e}",
                    parent.display()
                ),
            ),
            format!(
                "ensure directory {} is owned by the current user with mode 0700 and writable disk space",
                parent.display()
            ),
        )
    })?;
    if let Err(e) = file.sync_all() {
        drop(file);
        let _ = std::fs::remove_file(&probe_path);
        return Err(with_recovery_hint(
            CliError::local(
                ErrorCode::InternalError,
                format!("fsync inbox-recovery probe {}: {e}", probe_path.display()),
            ),
            format!(
                "check filesystem writability and disk space for {}",
                parent.display()
            ),
        ));
    }
    #[cfg(unix)]
    let probe_uid = {
        use std::os::unix::fs::MetadataExt as _;
        file.metadata().ok().map(|m| m.uid())
    };
    #[cfg(not(unix))]
    let probe_uid = None;
    drop(file);
    let _ = std::fs::remove_file(&probe_path);
    Ok(probe_uid)
}

/// Eagerly prune any expired `<recovery_file>.pre-recovery-<dev>-exp<retain_until_ms>-<hex>.bak`
/// backups left aside by an earlier in-place `hgy device recover` once their recorded retention
/// deadline has passed. Never follows symlinks or touches unrelated files.
fn prune_expired_recovery_backups(recovery_path: &Path, now_ms: u64) {
    let Some(parent) = recovery_path.parent().filter(|p| !p.as_os_str().is_empty()) else {
        return;
    };
    let Some(base_name) = recovery_path.file_name().and_then(OsStr::to_str) else {
        return;
    };
    let prefix = format!("{base_name}.pre-recovery-");
    let Ok(entries) = std::fs::read_dir(parent) else {
        return;
    };
    let mut removed_any = false;
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else {
            continue;
        };
        let Some(rest) = name_str.strip_prefix(&prefix) else {
            continue;
        };
        let Some(stem) = rest.strip_suffix(".bak") else {
            continue;
        };
        // Format: `<old_dev>-exp<retain_until_ms>-<hex>`.
        let parts: Vec<&str> = stem.rsplitn(3, '-').collect();
        if parts.len() < 3 {
            continue;
        }
        let Some(exp_str) = parts[1].strip_prefix("exp") else {
            continue;
        };
        let expired = exp_str.parse::<u64>().is_ok_and(|exp_ms| now_ms > exp_ms);
        if !expired {
            continue;
        }
        let candidate = entry.path();
        if std::fs::symlink_metadata(&candidate)
            .is_ok_and(|m| !m.file_type().is_symlink() && m.file_type().is_file())
            && std::fs::remove_file(&candidate).is_ok()
        {
            removed_any = true;
        }
    }
    if removed_any {
        sync_parent_dir(parent);
    }
}

/// Sweep orphan temp staging/probe files belonging strictly to `recovery_path`'s per-keystore
/// lock namespace left behind if a previous process was killed mid-write. MUST only be called
/// while holding [`RecoveryLock`] for `recovery_path` so neither this keystore's nor any sibling
/// keystore's active temp file in the same directory is ever touched. Never follows symlinks.
fn prune_orphan_recovery_temps(parent: &Path, recovery_path: &Path, _lock: &RecoveryLock) {
    let prefix = recovery_temp_prefix_for_path(recovery_path);
    let Ok(entries) = std::fs::read_dir(parent) else {
        return;
    };
    let mut removed_any = false;
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else {
            continue;
        };
        if !name_str.starts_with(&prefix) || !name_str.ends_with(".tmp") {
            continue;
        }
        let candidate = entry.path();
        if std::fs::symlink_metadata(&candidate)
            .is_ok_and(|m| !m.file_type().is_symlink() && m.file_type().is_file())
            && std::fs::remove_file(&candidate).is_ok()
        {
            removed_any = true;
        }
    }
    if removed_any {
        sync_parent_dir(parent);
    }
}

fn acquire_recovery_lock(lock_path: &Path) -> Result<RecoveryLock, CliError> {
    acquire_recovery_lock_within(lock_path, INBOX_RECOVERY_LOCK_TIMEOUT)
}

fn acquire_recovery_lock_within(
    lock_path: &Path,
    max_wait: Duration,
) -> Result<RecoveryLock, CliError> {
    let parent = lock_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    ensure_private_parent_dir(parent)?;
    verify_existing_lock_path(lock_path)?;

    let mut open_opts = OpenOptions::new();
    open_opts.read(true).write(true).create(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        open_opts.mode(0o600);
        apply_safe_open_flags(&mut open_opts);
    }
    let file = open_opts.open(lock_path).map_err(|e| {
        with_recovery_hint(
            CliError::local(
                ErrorCode::InternalError,
                format!("open inbox-recovery lock {}: {e}", lock_path.display()),
            ),
            format!(
                "check ownership and permissions (`0600`) on {} (for example after an earlier `sudo hgy`) or remove the stale lock file",
                lock_path.display()
            ),
        )
    })?;
    let meta = file.metadata().map_err(|e| {
        CliError::local(
            ErrorCode::InternalError,
            format!("fstat inbox-recovery lock {}: {e}", lock_path.display()),
        )
    })?;
    if !meta.file_type().is_file() {
        return Err(with_recovery_hint(
            CliError::local(
                ErrorCode::InvalidInput,
                format!(
                    "inbox-recovery lock {} must be a regular file",
                    lock_path.display()
                ),
            ),
            format!(
                "remove the non-regular lock path {} and retry",
                lock_path.display()
            ),
        ));
    }
    #[cfg(unix)]
    let lock_uid = {
        use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
        let mode = meta.permissions().mode() & 0o777;
        if mode != 0o600 {
            return Err(with_recovery_hint(
                CliError::local(
                    ErrorCode::InvalidInput,
                    format!(
                        "refusing inbox-recovery lock {} with mode {:04o} (expected 0600)",
                        lock_path.display(),
                        mode
                    ),
                ),
                format!(
                    "fix permissions (`chmod 0600 {}`) or remove the stale lock file and retry",
                    lock_path.display()
                ),
            ));
        }
        meta.uid()
    };

    let wait = max_wait.min(INBOX_RECOVERY_LOCK_TIMEOUT);
    let locked = wait_for_lock(&file, wait).map_err(|e| {
        CliError::local(
            ErrorCode::InternalError,
            format!("lock inbox-recovery {}: {e}", lock_path.display()),
        )
    })?;
    if locked {
        return Ok(RecoveryLock {
            _file: file,
            #[cfg(unix)]
            uid: lock_uid,
        });
    }
    let msg = if wait == INBOX_RECOVERY_LOCK_TIMEOUT {
        format!(
            "timed out after {}s waiting for inbox-recovery lock {}",
            INBOX_RECOVERY_LOCK_TIMEOUT.as_secs(),
            lock_path.display()
        )
    } else {
        format!(
            "timed out after {}ms waiting for inbox-recovery lock {}",
            wait.as_millis(),
            lock_path.display()
        )
    };
    Err(CliError::local(ErrorCode::Conflict, msg))
}

fn load_recovery_locked(
    path: &Path,
    ctx: &InboxRecoveryContext<'_>,
    _lock: &RecoveryLock,
    expected_uid: Option<u32>,
    key_cache: Option<&mut InboxRecoveryKeyCache>,
) -> Result<Option<LocalInboxRecoveryV1>, CliError> {
    let lmeta = match std::fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => {
            return Err(CliError::local(
                ErrorCode::InternalError,
                format!("stat inbox-recovery {}: {e}", path.display()),
            ));
        }
    };
    if lmeta.file_type().is_symlink() || !lmeta.file_type().is_file() {
        return Err(with_recovery_hint(
            CliError::local(
                ErrorCode::InvalidInput,
                format!(
                    "refusing non-regular inbox-recovery file {}",
                    path.display()
                ),
            ),
            format!(
                "remove the non-regular recovery path {} and retry",
                path.display()
            ),
        ));
    }
    if lmeta.len() > MAX_INBOX_RECOVERY_FILE_BYTES {
        return Err(with_recovery_hint(
            CliError::local(
                ErrorCode::PayloadTooLarge,
                format!(
                    "inbox-recovery file {} exceeds maximum {MAX_INBOX_RECOVERY_FILE_BYTES} bytes",
                    path.display()
                ),
            ),
            format!(
                "inspect or remove oversized recovery file {} and retry",
                path.display()
            ),
        ));
    }

    let mut open_opts = OpenOptions::new();
    open_opts.read(true);
    #[cfg(unix)]
    apply_safe_open_flags(&mut open_opts);
    let file = open_opts.open(path).map_err(|e| {
        with_recovery_hint(
            CliError::local(
                ErrorCode::InternalError,
                format!("open inbox-recovery {}: {e}", path.display()),
            ),
            format!(
                "check ownership and permissions (`0600`) on {} (for example after an earlier `sudo hgy`) or remove the stale recovery file",
                path.display()
            ),
        )
    })?;
    let fmeta = file.metadata().map_err(|e| {
        CliError::local(
            ErrorCode::InternalError,
            format!("fstat inbox-recovery {}: {e}", path.display()),
        )
    })?;
    if !fmeta.file_type().is_file() {
        return Err(with_recovery_hint(
            CliError::local(
                ErrorCode::InvalidInput,
                format!(
                    "inbox-recovery file {} must be a regular file",
                    path.display()
                ),
            ),
            format!(
                "remove the non-regular recovery path {} and retry",
                path.display()
            ),
        ));
    }
    if fmeta.len() > MAX_INBOX_RECOVERY_FILE_BYTES {
        return Err(with_recovery_hint(
            CliError::local(
                ErrorCode::PayloadTooLarge,
                format!(
                    "inbox-recovery file {} exceeds maximum {MAX_INBOX_RECOVERY_FILE_BYTES} bytes",
                    path.display()
                ),
            ),
            format!(
                "inspect or remove oversized recovery file {} and retry",
                path.display()
            ),
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
        let mode = fmeta.permissions().mode() & 0o777;
        if mode & 0o177 != 0 {
            return Err(with_recovery_hint(
                CliError::local(
                    ErrorCode::InvalidInput,
                    format!(
                        "refusing insecure inbox-recovery file {} (mode {:04o}; expected 0600)",
                        path.display(),
                        mode
                    ),
                ),
                format!(
                    "fix permissions (`chmod 0600 {}`) or remove the stale recovery file and retry",
                    path.display()
                ),
            ));
        }
        if let Some(uid) = expected_uid
            && fmeta.uid() != uid
        {
            return Err(with_recovery_hint(
                CliError::local(
                    ErrorCode::InvalidInput,
                    format!(
                        "refusing inbox-recovery file {} owned by uid {} (expected uid {uid})",
                        path.display(),
                        fmeta.uid()
                    ),
                ),
                format!(
                    "fix ownership on {} or remove the foreign-owned recovery file and retry",
                    path.display()
                ),
            ));
        }
        if (lmeta.dev(), lmeta.ino()) != (fmeta.dev(), fmeta.ino()) {
            return Err(with_recovery_hint(
                CliError::local(
                    ErrorCode::InvalidInput,
                    format!(
                        "inbox-recovery file {} changed identity between stat and open",
                        path.display()
                    ),
                ),
                format!(
                    "retry or remove conflicting recovery file {}",
                    path.display()
                ),
            ));
        }
    }
    #[cfg(not(unix))]
    let _ = expected_uid;

    let mut raw =
        Vec::with_capacity((fmeta.len() as usize).min(MAX_INBOX_RECOVERY_FILE_BYTES as usize));
    file.take(MAX_INBOX_RECOVERY_FILE_BYTES.saturating_add(1))
        .read_to_end(&mut raw)
        .map_err(|e| {
            CliError::local(
                ErrorCode::InternalError,
                format!("read inbox-recovery {}: {e}", path.display()),
            )
        })?;
    if raw.len() as u64 > MAX_INBOX_RECOVERY_FILE_BYTES {
        return Err(with_recovery_hint(
            CliError::local(
                ErrorCode::PayloadTooLarge,
                format!(
                    "inbox-recovery file {} exceeds maximum {MAX_INBOX_RECOVERY_FILE_BYTES} bytes",
                    path.display()
                ),
            ),
            format!(
                "inspect or remove oversized recovery file {} and retry",
                path.display()
            ),
        ));
    }

    let sealed: SealedKeystore = serde_json::from_slice(&raw).map_err(|e| {
        with_recovery_hint(
            CliError::local(
                ErrorCode::InvalidInput,
                format!("parse sealed inbox-recovery {}: {e}", path.display()),
            ),
            format!(
                "recovery file {} is corrupt; remove it if you no longer need retained suppressed items and retry",
                path.display()
            ),
        )
    })?;
    let plain = Zeroizing::new(
        open_inbox_recovery_cached(ctx.passphrase, &sealed, key_cache).map_err(|e| {
            with_recovery_hint(
                CliError::local(
                    ErrorCode::Forbidden,
                    format!("decrypt inbox-recovery {}: {e}", path.display()),
                ),
                format!(
                    "verify your keystore passphrase or remove stale recovery file {} if it belongs to a rotated passphrase",
                    path.display()
                ),
            )
        })?,
    );
    let state: LocalInboxRecoveryV1 = serde_json::from_slice(&plain).map_err(|e| {
        with_recovery_hint(
            CliError::local(
                ErrorCode::InvalidInput,
                format!("decode inbox-recovery {}: {e}", path.display()),
            ),
            format!(
                "recovery file {} is corrupt; remove it if you no longer need retained suppressed items and retry",
                path.display()
            ),
        )
    })?;
    if state.schema_version != INBOX_RECOVERY_SCHEMA_VERSION {
        return Err(with_recovery_hint(
            CliError::local(
                ErrorCode::InvalidInput,
                format!(
                    "unsupported inbox-recovery schema version {} in {}",
                    state.schema_version,
                    path.display()
                ),
            ),
            format!(
                "upgrade hgy or remove incompatible recovery file {} and retry",
                path.display()
            ),
        ));
    }
    if state.agent_id != ctx.agent_id
        || state.device_id != ctx.device_id
        || state.trusted_origin != ctx.trusted_origin
    {
        return Err(with_recovery_hint(
            CliError::local(
                ErrorCode::InvalidInput,
                format!(
                    "inbox-recovery file {} belongs to a different device or server origin",
                    path.display()
                ),
            ),
            format!(
                "move aside or remove foreign-device recovery file {} (or point --keystore at the original device) and retry",
                path.display()
            ),
        ));
    }
    Ok(Some(state))
}

fn save_recovery_locked(
    path: &Path,
    passphrase: &[u8],
    state: &mut LocalInboxRecoveryV1,
    _lock: &RecoveryLock,
    mut key_cache: Option<&mut InboxRecoveryKeyCache>,
) -> Result<(), CliError> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    ensure_private_parent_dir(parent)?;

    let encoded = loop {
        let plain = Zeroizing::new(serde_json::to_vec(state).map_err(|e| {
            CliError::local(
                ErrorCode::InternalError,
                format!("serialize inbox-recovery: {e}"),
            )
        })?);
        let sealed = seal_inbox_recovery_cached(passphrase, &plain, key_cache.as_deref_mut())
            .map_err(|e| CliError::local(ErrorCode::InternalError, e.to_string()))?;
        let candidate = serde_json::to_vec(&sealed).map_err(|e| {
            CliError::local(
                ErrorCode::InternalError,
                format!("serialize sealed inbox-recovery: {e}"),
            )
        })?;
        if candidate.len() as u64 <= MAX_INBOX_RECOVERY_FILE_BYTES {
            break candidate;
        }
        // Shed strictly subordinate Tier-0 refetchable entries and metadata-only suppressed
        // following log entries first so Tier-1 irreplaceable disappearing envelopes always fit
        // losslessly within the 24 MiB sealed file ceiling.
        let before = state.entries.len() + state.suppressed_following_entries.len();
        state.entries.retain(|e| e.irreplaceable);
        state.suppressed_following_entries.clear();
        if state.entries.len() + state.suppressed_following_entries.len() == before {
            return Err(CliError::local(
                ErrorCode::PayloadTooLarge,
                format!(
                    "sealed inbox-recovery exceeds maximum {MAX_INBOX_RECOVERY_FILE_BYTES} bytes ({} irreplaceable item(s) retained)",
                    state.entries.len() + state.mls_entries.len()
                ),
            ));
        }
    };

    let temp_prefix = format!("{}write-", recovery_temp_prefix_for_path(path));
    rename_into_place(path, &temp_prefix, &encoded).map_err(|e| {
        CliError::local(
            ErrorCode::InternalError,
            format!("save inbox-recovery: {e}"),
        )
    })?;
    sync_parent_dir(parent);
    Ok(())
}

fn serialized_json_bytes<T: Serialize>(value: &T) -> usize {
    serde_json::to_vec(value)
        .map(|v| v.len())
        .unwrap_or(usize::MAX)
}

/// Prune expired entries (`now_ms - saved_at_ms > INBOX_RECOVERY_TTL_MS`), deduplicate inbox
/// entries by `event_id` and MLS entries by `wire.msg_id`, retain **all** non-expired Tier-1
/// (`irreplaceable` inbox + `mls_entries`) items unconditionally (never evicted by Tier-0 traffic
/// across any lane), and fill only the strictly subordinate Tier-0 refetchable budget
/// (`<= 64` items, `<= 2 MiB`, within `MAX_INBOX_RECOVERY_PLAIN_BUDGET`) with newest Tier-0 items.
fn prune_and_bound(state: &mut LocalInboxRecoveryV1, now_ms: u64) -> BoundMetrics {
    prune_and_bound_at_server_time(state, now_ms, None)
}

fn prune_and_bound_at_server_time(
    state: &mut LocalInboxRecoveryV1,
    now_ms: u64,
    current_server_now_ms: Option<u64>,
) -> BoundMetrics {
    let original_inbox_len = state.entries.len();
    let original_mls_len = state.mls_entries.len();
    let original_fp_len = state.suppressed_mls_fingerprints.len();
    let original_following_len = state.suppressed_following_entries.len();

    let mut mls_by_id: HashMap<String, (RecoveredSuppressedMlsMessage, usize)> = HashMap::new();
    for entry in state.mls_entries.drain(..) {
        if now_ms > mls_entry_effective_retain_until_ms(&entry, now_ms, current_server_now_ms) {
            continue;
        }
        let sz = serialized_json_bytes(&entry);
        if sz > MAX_INBOX_RECOVERY_ITEM_BYTES {
            continue;
        }
        let mid = entry.wire.msg_id.clone();
        match mls_by_id.get_mut(&mid) {
            Some((existing, existing_sz)) => {
                if entry.saved_at_ms > existing.saved_at_ms {
                    *existing = entry;
                    *existing_sz = sz;
                }
            }
            None => {
                mls_by_id.insert(mid, (entry, sz));
            }
        }
    }

    let mut by_event: HashMap<String, RecoveredSuppressedInboxItem> = HashMap::new();
    for mut entry in state.entries.drain(..) {
        let sz = serialized_json_bytes(&entry);
        if sz > MAX_INBOX_RECOVERY_ITEM_BYTES {
            continue;
        }
        let eid = entry.item.event_id.clone();
        match by_event.get_mut(&eid) {
            Some(existing) => {
                // Authoritative `burned_on_read` merge rule: `Some(true)` wins if present;
                // otherwise `Some(false)` overrides absent `None` so an explicit `false` is
                // preserved consistently across merges.
                let merged_burned = match (existing.item.burned_on_read, entry.item.burned_on_read)
                {
                    (Some(true), _) | (_, Some(true)) => Some(true),
                    (Some(false), _) | (_, Some(false)) => Some(false),
                    (None, None) => None,
                };
                let merged_expires_at_ms =
                    existing.item.expires_at_ms.min(entry.item.expires_at_ms);
                let merged_irreplaceable = existing.irreplaceable || entry.irreplaceable;
                // Always keep `(saved_at_ms, saved_server_now_ms)` paired from the same winning
                // observation so clock-skew translation never mixes mismatched timestamps.
                if entry.saved_at_ms > existing.saved_at_ms {
                    let prev_cursors = std::mem::take(&mut existing.source_cursors);
                    let mut merged_cursors = prev_cursors;
                    merge_source_cursors(&mut merged_cursors, &entry.source_cursors);
                    entry.irreplaceable = merged_irreplaceable;
                    entry.source_cursors = merged_cursors;
                    entry.item.burned_on_read = merged_burned;
                    entry.item.expires_at_ms = merged_expires_at_ms;
                    *existing = entry;
                } else {
                    if entry.saved_at_ms == existing.saved_at_ms {
                        if existing.saved_server_now_ms.is_none()
                            && entry.saved_server_now_ms.is_some()
                        {
                            existing.saved_server_now_ms = entry.saved_server_now_ms;
                        }
                        if is_any_delivery_retry_reason(&existing.reason)
                            && !is_any_delivery_retry_reason(&entry.reason)
                        {
                            existing.reason = entry.reason;
                        }
                    }
                    existing.irreplaceable = merged_irreplaceable;
                    existing.item.burned_on_read = merged_burned;
                    existing.item.expires_at_ms = merged_expires_at_ms;
                    merge_source_cursors(&mut existing.source_cursors, &entry.source_cursors);
                }
            }
            None => {
                by_event.insert(eid, entry);
            }
        }
    }

    let mut tier1_inbox_all: Vec<(RecoveredSuppressedInboxItem, usize)> = Vec::new();
    let mut tier0: Vec<(RecoveredSuppressedInboxItem, usize)> = Vec::new();
    for entry in by_event.into_values() {
        if now_ms > inbox_entry_effective_retain_until_ms(&entry, now_ms, current_server_now_ms) {
            continue;
        }
        let sz = serialized_json_bytes(&entry);
        if sz > MAX_INBOX_RECOVERY_ITEM_BYTES {
            continue;
        }
        if entry.irreplaceable {
            tier1_inbox_all.push((entry, sz));
        } else {
            tier0.push((entry, sz));
        }
    }

    // Tier-1 priority ordering inside the global 256-item / 12 MiB budget:
    // - Priority 0: unmuted delivery retries (`UNSTAGED_BURNED_REASON`) are exempt from the
    //   32-item / 2 MiB per-source share and rank strictly ahead of muted/suppressed entries so a
    //   burst of >32 burned messages from one DM (or muted items in the same or another source)
    //   never drops or evicts unmuted burned deliveries while global Tier 1 has room. Round-robin
    //   across sources `(rank_in_source ASC, saved_at_ms DESC)` still shares the global budget
    //   fairly when total delivery retries exceed 256 items / 12 MiB.
    // - Priority 1: muted / quality-filtered irreplaceable items (`Inbox` + `Mls`) keep the strict
    //   per-source fairness caps (`<= 32` items, `<= 2 MiB` per source, keeping at least the
    //   single newest valid entry per source up to `MAX_INBOX_RECOVERY_ITEM_BYTES`) AND
    //   cross-source round-robin ranking `(rank_in_source ASC, saved_at_ms DESC)` inside whatever
    //   global Tier-1 headroom remains so one muted spammer can never fill global Tier 1 or crowd
    //   out unrelated threads or unmuted burned deliveries.
    enum Tier1Candidate {
        Inbox(RecoveredSuppressedInboxItem),
        Mls(RecoveredSuppressedMlsMessage),
    }
    impl Tier1Candidate {
        fn saved_at_ms(&self) -> u64 {
            match self {
                Self::Inbox(e) => e.saved_at_ms,
                Self::Mls(e) => e.saved_at_ms,
            }
        }
        fn id_str(&self) -> &str {
            match self {
                Self::Inbox(e) => &e.item.event_id,
                Self::Mls(e) => &e.wire.msg_id,
            }
        }
        fn source_key(&self) -> String {
            match self {
                Self::Inbox(e) => inbox_source_key(&e.item),
                Self::Mls(e) => mls_source_key(e),
            }
        }
    }

    let mut delivery_retry_per_source: HashMap<String, Vec<(Tier1Candidate, usize)>> =
        HashMap::new();
    let mut suppressed_per_source: HashMap<String, Vec<(Tier1Candidate, usize)>> = HashMap::new();
    for (entry, sz) in tier1_inbox_all {
        let key = inbox_source_key(&entry.item);
        if is_any_delivery_retry_reason(&entry.reason) {
            delivery_retry_per_source
                .entry(key)
                .or_default()
                .push((Tier1Candidate::Inbox(entry), sz));
        } else {
            suppressed_per_source
                .entry(key)
                .or_default()
                .push((Tier1Candidate::Inbox(entry), sz));
        }
    }
    for (entry, sz) in mls_by_id.into_values() {
        let key = mls_source_key(&entry);
        suppressed_per_source
            .entry(key)
            .or_default()
            .push((Tier1Candidate::Mls(entry), sz));
    }

    let mut ranked_tier1: Vec<(u8, usize, Tier1Candidate, usize)> = Vec::new();
    for (_, mut group) in delivery_retry_per_source {
        group.sort_by(|(a, _), (b, _)| {
            b.saved_at_ms()
                .cmp(&a.saved_at_ms())
                .then_with(|| b.id_str().cmp(a.id_str()))
        });
        for (rank_in_source, (cand, sz)) in group.into_iter().enumerate() {
            ranked_tier1.push((0u8, rank_in_source, cand, sz));
        }
    }
    for (_, mut group) in suppressed_per_source {
        group.sort_by(|(a, _), (b, _)| {
            b.saved_at_ms()
                .cmp(&a.saved_at_ms())
                .then_with(|| b.id_str().cmp(a.id_str()))
        });
        let mut src_count = 0usize;
        let mut src_bytes = 0usize;
        for (cand, sz) in group {
            if src_count >= MAX_INBOX_RECOVERY_TIER1_ITEMS_PER_SOURCE {
                break;
            }
            if src_count > 0
                && src_bytes.saturating_add(sz) > MAX_INBOX_RECOVERY_TIER1_BYTES_PER_SOURCE
            {
                continue;
            }
            ranked_tier1.push((1u8, src_count, cand, sz));
            src_count += 1;
            src_bytes = src_bytes.saturating_add(sz);
        }
    }

    ranked_tier1.sort_by(|(pa, ra, a, _), (pb, rb, b, _)| {
        pa.cmp(pb)
            .then_with(|| ra.cmp(rb))
            .then_with(|| b.saved_at_ms().cmp(&a.saved_at_ms()))
            .then_with(|| b.id_str().cmp(a.id_str()))
            .then_with(|| a.source_key().cmp(&b.source_key()))
    });

    let mut kept_tier1_inbox: Vec<RecoveredSuppressedInboxItem> = Vec::new();
    let mut kept_mls: Vec<RecoveredSuppressedMlsMessage> = Vec::new();
    let mut retained_irreplaceable_items = 0usize;
    let mut retained_irreplaceable_bytes = 0usize;
    for (_, _, cand, sz) in ranked_tier1 {
        if retained_irreplaceable_items >= MAX_INBOX_RECOVERY_IRREPLACEABLE_ITEMS {
            break;
        }
        if retained_irreplaceable_items > 0
            && retained_irreplaceable_bytes.saturating_add(sz)
                > MAX_INBOX_RECOVERY_IRREPLACEABLE_BYTES
        {
            continue;
        }
        retained_irreplaceable_items += 1;
        retained_irreplaceable_bytes = retained_irreplaceable_bytes.saturating_add(sz);
        match cand {
            Tier1Candidate::Inbox(e) => kept_tier1_inbox.push(e),
            Tier1Candidate::Mls(e) => kept_mls.push(e),
        }
    }

    // Normalize, expire, and bound zero-content MLS mute tombstones by BOTH count
    // (`MAX_SUPPRESSED_MLS_FINGERPRINTS`) and aggregate serialized bytes
    // (`MAX_SUPPRESSED_MLS_FINGERPRINT_BYTES`, capped inside remaining `MAX_INBOX_RECOVERY_PLAIN_BUDGET`)
    // BEFORE filling subordinate Tier 0 so tombstones can never push a near-cap Tier-1 save over
    // `MAX_INBOX_RECOVERY_FILE_BYTES` (24 MiB).
    let mut fp_entries_changed = false;
    for rec in state.suppressed_mls_fingerprints.values_mut() {
        if normalize_suppressed_mls_fingerprint_record(rec) {
            fp_entries_changed = true;
        }
    }
    state
        .suppressed_mls_fingerprints
        .retain(|_, rec| now_ms <= rec.expires_at_ms && !rec.rule_hashes_hex.is_empty());
    let effective_fp_byte_cap = MAX_SUPPRESSED_MLS_FINGERPRINT_BYTES
        .min(MAX_INBOX_RECOVERY_PLAIN_BUDGET.saturating_sub(retained_irreplaceable_bytes));
    let mut fp_sized: Vec<(u64, String, usize)> = state
        .suppressed_mls_fingerprints
        .iter()
        .map(|(fp, rec)| {
            (
                rec.expires_at_ms,
                fp.clone(),
                suppressed_mls_fingerprint_entry_json_bytes(fp, rec),
            )
        })
        .collect();
    let mut total_fp_bytes: usize = fp_sized.iter().map(|(_, _, sz)| *sz).sum();
    let mut evicted_mls_fingerprints = 0usize;
    if fp_sized.len() > MAX_SUPPRESSED_MLS_FINGERPRINTS || total_fp_bytes > effective_fp_byte_cap {
        fp_sized.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
        let mut remaining_count = fp_sized.len();
        for (_, fp, sz) in fp_sized {
            if remaining_count <= MAX_SUPPRESSED_MLS_FINGERPRINTS
                && total_fp_bytes <= effective_fp_byte_cap
            {
                break;
            }
            if state.suppressed_mls_fingerprints.remove(&fp).is_some() {
                remaining_count = remaining_count.saturating_sub(1);
                total_fp_bytes = total_fp_bytes.saturating_sub(sz);
                evicted_mls_fingerprints += 1;
            }
        }
    }

    // Sort subordinate Tier-0 refetchable entries newest-first so oldest refetchable items drop
    // first while Tier-1 irreplaceable items are completely protected.
    tier0.sort_by(|(a, _), (b, _)| {
        b.saved_at_ms
            .cmp(&a.saved_at_ms)
            .then_with(|| b.item.event_id.cmp(&a.item.event_id))
    });

    let mut kept_inbox = Vec::with_capacity(
        kept_tier1_inbox.len() + tier0.len().min(MAX_INBOX_RECOVERY_REFETCHABLE_ITEMS),
    );
    kept_inbox.extend(kept_tier1_inbox);

    let mut tier0_count = 0usize;
    let mut tier0_bytes = 0usize;
    let remaining_plain_for_tier0 = MAX_INBOX_RECOVERY_PLAIN_BUDGET
        .saturating_sub(retained_irreplaceable_bytes.saturating_add(total_fp_bytes));
    let effective_tier0_byte_cap =
        MAX_INBOX_RECOVERY_REFETCHABLE_BYTES.min(remaining_plain_for_tier0);
    // Shed Tier-0 completely when Tier-1 is already at its global capacity ceiling.
    if retained_irreplaceable_items < MAX_INBOX_RECOVERY_IRREPLACEABLE_ITEMS
        && retained_irreplaceable_bytes < MAX_INBOX_RECOVERY_IRREPLACEABLE_BYTES
    {
        for (entry, sz) in tier0 {
            if tier0_count >= MAX_INBOX_RECOVERY_REFETCHABLE_ITEMS {
                break;
            }
            if tier0_bytes.saturating_add(sz) > effective_tier0_byte_cap {
                continue;
            }
            tier0_count += 1;
            tier0_bytes = tier0_bytes.saturating_add(sz);
            kept_inbox.push(entry);
        }
    }

    // Present chronologically (ascending event ID / timestamp) to match server order.
    kept_inbox.sort_by(|a, b| {
        let a_raw = parse_typed_id(IdKind::Event, &a.item.event_id).unwrap_or(u64::MAX);
        let b_raw = parse_typed_id(IdKind::Event, &b.item.event_id).unwrap_or(u64::MAX);
        a_raw
            .cmp(&b_raw)
            .then_with(|| a.item.created_at_ms.cmp(&b.item.created_at_ms))
            .then_with(|| a.item.event_id.cmp(&b.item.event_id))
    });

    kept_mls.sort_by(|a, b| {
        let a_raw = parse_typed_id(IdKind::Event, &a.wire.msg_id).unwrap_or(u64::MAX);
        let b_raw = parse_typed_id(IdKind::Event, &b.wire.msg_id).unwrap_or(u64::MAX);
        a_raw
            .cmp(&b_raw)
            .then_with(|| a.wire.created_at_ms.cmp(&b.wire.created_at_ms))
            .then_with(|| a.wire.msg_id.cmp(&b.wire.msg_id))
    });

    let mut following_by_event: HashMap<String, SuppressedFollowingEntry> = HashMap::new();
    for entry in state.suppressed_following_entries.drain(..) {
        if now_ms > entry.saved_at_ms.saturating_add(INBOX_RECOVERY_TTL_MS) {
            continue;
        }
        match following_by_event.get_mut(&entry.event_id) {
            Some(existing) => {
                if entry.saved_at_ms >= existing.saved_at_ms {
                    *existing = entry;
                }
            }
            None => {
                following_by_event.insert(entry.event_id.clone(), entry);
            }
        }
    }
    let mut following_candidates: Vec<SuppressedFollowingEntry> =
        following_by_event.into_values().collect();
    following_candidates.sort_by(|a, b| {
        b.saved_at_ms
            .cmp(&a.saved_at_ms)
            .then_with(|| b.event_id.cmp(&a.event_id))
    });
    let remaining_plain_for_following = MAX_INBOX_RECOVERY_PLAIN_BUDGET.saturating_sub(
        retained_irreplaceable_bytes
            .saturating_add(total_fp_bytes)
            .saturating_add(tier0_bytes),
    );
    let effective_following_byte_cap =
        MAX_SUPPRESSED_FOLLOWING_BYTES.min(remaining_plain_for_following);
    let mut kept_following = Vec::with_capacity(
        following_candidates
            .len()
            .min(MAX_SUPPRESSED_FOLLOWING_ENTRIES),
    );
    let mut following_bytes = 0usize;
    if retained_irreplaceable_items < MAX_INBOX_RECOVERY_IRREPLACEABLE_ITEMS
        && retained_irreplaceable_bytes < MAX_INBOX_RECOVERY_IRREPLACEABLE_BYTES
    {
        for entry in following_candidates {
            if kept_following.len() >= MAX_SUPPRESSED_FOLLOWING_ENTRIES {
                break;
            }
            let sz = serialized_json_bytes(&entry);
            if following_bytes.saturating_add(sz) > effective_following_byte_cap {
                continue;
            }
            following_bytes = following_bytes.saturating_add(sz);
            kept_following.push(entry);
        }
    }
    kept_following.sort_by(|a, b| {
        let a_raw = parse_typed_id(IdKind::Event, &a.event_id).unwrap_or(u64::MAX);
        let b_raw = parse_typed_id(IdKind::Event, &b.event_id).unwrap_or(u64::MAX);
        a_raw
            .cmp(&b_raw)
            .then_with(|| a.saved_at_ms.cmp(&b.saved_at_ms))
            .then_with(|| a.event_id.cmp(&b.event_id))
    });

    let changed = kept_inbox.len() != original_inbox_len
        || kept_mls.len() != original_mls_len
        || state.suppressed_mls_fingerprints.len() != original_fp_len
        || kept_following.len() != original_following_len
        || fp_entries_changed;
    state.entries = kept_inbox;
    state.mls_entries = kept_mls;
    state.suppressed_following_entries = kept_following;
    BoundMetrics {
        changed,
        retained_irreplaceable_items,
        retained_irreplaceable_bytes,
        evicted_mls_fingerprints,
    }
}

fn load_and_preflight_state(
    ctx: &InboxRecoveryContext<'_>,
    require_write_capacity: bool,
    mut key_cache: Option<&mut InboxRecoveryKeyCache>,
) -> Result<(Option<LocalInboxRecoveryV1>, usize, usize, usize, usize), CliError> {
    let (path, lock_path) = resolve_inbox_recovery_paths(ctx.keystore_path);
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    prune_expired_recovery_backups(&path, ctx.now_ms);

    if !require_write_capacity {
        match std::fs::symlink_metadata(&path) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                verify_existing_lock_path(&lock_path)?;
                return Ok((
                    None,
                    0,
                    0,
                    MAX_INBOX_RECOVERY_IRREPLACEABLE_ITEMS,
                    MAX_INBOX_RECOVERY_IRREPLACEABLE_BYTES,
                ));
            }
            Ok(_) | Err(_) => {}
        }
    }

    // For default filtered fetches (`require_write_capacity == true`), ALWAYS acquire the real
    // writable `0o600` lock, create/`fsync`/unlink a sibling `0o600` temp file in `parent`, and
    // verify lock and file ownership — even on first use when `.enc` does not exist yet — so an
    // unwritable `0o400` lock, root-owned lock, or `0o500` parent directory fails closed BEFORE
    // any consuming server fetch burns a waiting zero-delay disappearing item.
    let lock = acquire_recovery_lock(&lock_path)?;
    prune_orphan_recovery_temps(parent, &path, &lock);
    let expected_uid = if require_write_capacity {
        let probe_uid = probe_recovery_dir_writable(parent, &path)?;
        #[cfg(unix)]
        if let Some(uid) = probe_uid
            && lock.uid != uid
        {
            return Err(with_recovery_hint(
                CliError::local(
                    ErrorCode::InvalidInput,
                    format!(
                        "refusing inbox-recovery lock {} owned by uid {} (expected uid {uid})",
                        lock_path.display(),
                        lock.uid
                    ),
                ),
                format!(
                    "fix ownership on {} or remove the foreign-owned lock file and retry",
                    lock_path.display()
                ),
            ));
        }
        probe_uid
    } else {
        None
    };
    let Some(mut state) =
        load_recovery_locked(&path, ctx, &lock, expected_uid, key_cache.as_deref_mut())?
    else {
        return Ok((
            None,
            0,
            0,
            MAX_INBOX_RECOVERY_IRREPLACEABLE_ITEMS,
            MAX_INBOX_RECOVERY_IRREPLACEABLE_BYTES,
        ));
    };

    let metrics = prune_and_bound(&mut state, ctx.now_ms);
    if metrics.changed {
        if state.is_empty_for_unlink() {
            if require_write_capacity {
                std::fs::remove_file(&path).map_err(|e| {
                    CliError::local(
                        ErrorCode::InternalError,
                        format!("remove expired inbox-recovery {}: {e}", path.display()),
                    )
                })?;
            } else {
                let _ = std::fs::remove_file(&path);
            }
            sync_parent_dir(parent);
        } else if require_write_capacity {
            save_recovery_locked(&path, ctx.passphrase, &mut state, &lock, key_cache)?;
        } else {
            let _ = save_recovery_locked(&path, ctx.passphrase, &mut state, &lock, key_cache);
        }
    }

    let remaining_irreplaceable_items =
        MAX_INBOX_RECOVERY_IRREPLACEABLE_ITEMS.saturating_sub(metrics.retained_irreplaceable_items);
    let remaining_irreplaceable_bytes =
        MAX_INBOX_RECOVERY_IRREPLACEABLE_BYTES.saturating_sub(metrics.retained_irreplaceable_bytes);

    // Note: when the recovery store is healthy & writable, full Tier-1 capacity does NOT refuse
    // default filtered reads (anti-harassment): per-source & round-robin Tier-1 capping keep
    // other sources protected while unmuted reads continue normally, overflow metadata is reported
    // on stderr without muted content, and `--include-filtered` drains displayed items.
    Ok((
        Some(state),
        metrics.retained_irreplaceable_items,
        metrics.retained_irreplaceable_bytes,
        remaining_irreplaceable_items,
        remaining_irreplaceable_bytes,
    ))
}

fn earliest_server_deadline_in_state(state: &LocalInboxRecoveryV1) -> Option<u64> {
    state
        .entries
        .iter()
        .filter_map(inbox_entry_server_retain_until_ms)
        .chain(
            state
                .mls_entries
                .iter()
                .filter_map(mls_entry_server_retain_until_ms),
        )
        .min()
}

/// Validate and optionally load encrypted local inbox recovery **before** any consuming
/// `GET /v1/inbox` or `GET /v1/stream/sse` request leaves the machine.
///
/// - `since_cursor` accepts `None`, a canonical `evt_...` event ID (matching strictly newer
///   events), or an opaque `cur_...` continuation token (matching entries recorded with that
///   source cursor).
/// - On default filtered reads (`require_write_capacity == true`), verifies lock writability,
///   owner UID, and parent directory temp-file creation/`fsync` even when `.enc` does not exist
///   yet, failing closed before any HTTP request on broken/unwritable local state.
pub fn preflight_inbox_recovery(
    ctx: &InboxRecoveryContext<'_>,
    lane: &str,
    since_cursor: Option<&str>,
    load_items: bool,
    require_write_capacity: bool,
) -> Result<InboxRecoveryPreflight, CliError> {
    preflight_inbox_recovery_cached(
        ctx,
        lane,
        since_cursor,
        load_items,
        require_write_capacity,
        None,
    )
}

/// Variant of [`preflight_inbox_recovery`] reusing an optional per-process
/// [`InboxRecoveryKeyCache`] to avoid redundant Argon2id derivations across preflight, save,
/// tighten, and drain operations in one command or `hgy watch` session.
pub fn preflight_inbox_recovery_cached(
    ctx: &InboxRecoveryContext<'_>,
    lane: &str,
    since_cursor: Option<&str>,
    load_items: bool,
    require_write_capacity: bool,
    key_cache: Option<&mut InboxRecoveryKeyCache>,
) -> Result<InboxRecoveryPreflight, CliError> {
    let (
        state_opt,
        retained_irreplaceable_items,
        retained_irreplaceable_bytes,
        remaining_irreplaceable_items,
        remaining_irreplaceable_bytes,
    ) = load_and_preflight_state(ctx, require_write_capacity, key_cache)?;

    let since_event_raw = since_cursor.and_then(|s| parse_typed_id(IdKind::Event, s).ok());
    let since_opaque = since_cursor
        .map(str::trim)
        .filter(|s| !s.is_empty() && since_event_raw.is_none());

    let retained_inbox_deadlines: HashMap<String, (Option<bool>, u64)> = state_opt
        .as_ref()
        .map(|state| {
            state
                .entries
                .iter()
                .map(|entry| {
                    (
                        entry.item.event_id.clone(),
                        (entry.item.burned_on_read, entry.item.expires_at_ms),
                    )
                })
                .collect()
        })
        .unwrap_or_default();

    let retained_inbox_reasons: HashMap<String, String> = state_opt
        .as_ref()
        .map(|state| {
            state
                .entries
                .iter()
                .map(|entry| (entry.item.event_id.clone(), entry.reason.clone()))
                .collect()
        })
        .unwrap_or_default();

    let retained_delivery_retry_sources: HashMap<String, String> = state_opt
        .as_ref()
        .map(|state| {
            state
                .entries
                .iter()
                .filter(|entry| is_any_delivery_retry_reason(&entry.reason))
                .map(|entry| {
                    (
                        entry.item.event_id.clone(),
                        inbox_item_source_label(&entry.item),
                    )
                })
                .collect()
        })
        .unwrap_or_default();

    let suppressed_mls_fingerprints: HashMap<String, SuppressedMlsFingerprintRecord> = state_opt
        .as_ref()
        .map(|state| {
            state
                .suppressed_mls_fingerprints
                .iter()
                .filter(|(_, rec)| lanes_match(&rec.lane, lane))
                .map(|(fp, rec)| (fp.clone(), rec.clone()))
                .collect()
        })
        .unwrap_or_default();

    let earliest_server_deadline_ms = state_opt
        .as_ref()
        .and_then(earliest_server_deadline_in_state);

    let recovered_for_lane = if let Some(state) = state_opt {
        state
            .entries
            .into_iter()
            // Watch-owned mid-stream spool-refusal fallbacks (`UNSTAGED_WATCH_BURNED_REASON`)
            // belong exclusively to `hgy watch --replay-dlq` (and `dm`/`group` read ratchet
            // preservation via `hgy-watch-burned`): `hgy inbox` never displays or drains them.
            .filter(|entry| !is_watch_delivery_retry_reason(&entry.reason))
            .filter(|entry| lanes_match(&entry.item.lane, lane))
            // A delivery retry (a burned item kept because it couldn't be staged) shows on every
            // read until it is shown or expires, whatever the read's `--since`; suppressed items
            // only on inspection.
            .filter(|entry| load_items || is_delivery_retry_reason(&entry.reason))
            .filter(|entry| {
                if is_delivery_retry_reason(&entry.reason) {
                    true
                } else if let Some(since_raw) = since_event_raw {
                    parse_typed_id(IdKind::Event, &entry.item.event_id)
                        .is_ok_and(|eid| eid > since_raw)
                } else if let Some(opaque) = since_opaque {
                    entry.source_cursors.iter().any(|c| c == opaque)
                } else {
                    true
                }
            })
            .collect()
    } else {
        Vec::new()
    };

    Ok(InboxRecoveryPreflight {
        recovered_for_lane,
        retained_inbox_deadlines,
        retained_inbox_reasons,
        retained_delivery_retry_sources,
        suppressed_mls_fingerprints,
        earliest_server_deadline_ms,
        retained_irreplaceable_items,
        retained_irreplaceable_bytes,
        remaining_irreplaceable_items,
        remaining_irreplaceable_bytes,
    })
}

/// Validate and optionally load encrypted local recovery for `hgy dm read` / `hgy group read`
/// **before** any consuming `GET /v1/dms/{id}/messages` or `GET /v1/groups/{id}/messages`.
pub fn preflight_mls_recovery(
    ctx: &InboxRecoveryContext<'_>,
    channel_id: &str,
    since_event_raw: Option<u64>,
    topic: Option<&str>,
    load_items: bool,
    require_write_capacity: bool,
) -> Result<MlsRecoveryPreflight, CliError> {
    preflight_mls_recovery_cached(
        ctx,
        channel_id,
        since_event_raw,
        topic,
        load_items,
        require_write_capacity,
        None,
    )
}

fn collect_muted_usage_from_state(
    state: &LocalInboxRecoveryV1,
) -> (
    std::collections::BTreeMap<String, (usize, usize)>,
    usize,
    usize,
) {
    let mut by_channel: std::collections::BTreeMap<String, (usize, usize)> =
        std::collections::BTreeMap::new();
    for entry in &state.mls_entries {
        let sz = serialized_json_bytes(entry);
        let slot = by_channel.entry(entry.channel_id.clone()).or_insert((0, 0));
        slot.0 = slot.0.saturating_add(1);
        slot.1 = slot.1.saturating_add(sz);
    }
    let mut other_items = 0usize;
    let mut other_bytes = 0usize;
    for entry in &state.entries {
        if entry.irreplaceable {
            other_items = other_items.saturating_add(1);
            other_bytes = other_bytes.saturating_add(serialized_json_bytes(entry));
        }
    }
    (by_channel, other_items, other_bytes)
}

/// Live Tier-1 muted-store usage snapshot: `(per_channel_counts_and_bytes, other_items, other_bytes)`.
pub type MutedUsageSnapshot = (
    std::collections::BTreeMap<String, (usize, usize)>,
    usize,
    usize,
);

/// Read-only snapshot of live Tier-1 muted-store usage for settling the device-wide budget ledger
/// (`<mls-state-filename>.budget`, doc 05 §4.3).
pub fn snapshot_muted_usage_cached(
    ctx: &InboxRecoveryContext<'_>,
    key_cache: Option<&mut InboxRecoveryKeyCache>,
) -> Result<MutedUsageSnapshot, CliError> {
    let (state_opt, _, _, _, _) = load_and_preflight_state(ctx, false, key_cache)?;
    Ok(state_opt
        .as_ref()
        .map(collect_muted_usage_from_state)
        .unwrap_or_default())
}

/// Variant of [`preflight_mls_recovery`] reusing an optional per-process [`InboxRecoveryKeyCache`].
pub fn preflight_mls_recovery_cached(
    ctx: &InboxRecoveryContext<'_>,
    channel_id: &str,
    since_event_raw: Option<u64>,
    topic: Option<&str>,
    load_items: bool,
    require_write_capacity: bool,
    key_cache: Option<&mut InboxRecoveryKeyCache>,
) -> Result<MlsRecoveryPreflight, CliError> {
    let (
        state_opt,
        retained_irreplaceable_items,
        retained_irreplaceable_bytes,
        remaining_irreplaceable_items,
        remaining_irreplaceable_bytes,
    ) = load_and_preflight_state(ctx, require_write_capacity, key_cache)?;

    let (muted_usage_by_channel, other_muted_items, other_muted_bytes) = state_opt
        .as_ref()
        .map(collect_muted_usage_from_state)
        .unwrap_or_default();

    let retained_mls_deadlines: HashMap<String, (u64, Option<u64>, Option<u64>)> = state_opt
        .as_ref()
        .map(|state| {
            state
                .mls_entries
                .iter()
                .map(|entry| {
                    (
                        entry.wire.msg_id.clone(),
                        (
                            entry.wire.expires_at_ms,
                            entry.wire.expires_in_ms,
                            entry.wire.delete_after_read_ms,
                        ),
                    )
                })
                .collect()
        })
        .unwrap_or_default();

    let earliest_server_deadline_ms = state_opt
        .as_ref()
        .and_then(earliest_server_deadline_in_state);

    let recovered_for_channel = if load_items && let Some(state) = state_opt {
        state
            .mls_entries
            .into_iter()
            .filter(|entry| entry.channel_id == channel_id)
            .filter(|entry| match topic {
                Some(t) => entry.wire.topic.as_deref() == Some(t),
                None => true,
            })
            .filter(|entry| match since_event_raw {
                Some(since_raw) => parse_typed_id(IdKind::Event, &entry.wire.msg_id)
                    .is_ok_and(|eid| eid > since_raw),
                None => true,
            })
            .collect()
    } else {
        Vec::new()
    };

    Ok(MlsRecoveryPreflight {
        recovered_for_channel,
        retained_mls_deadlines,
        earliest_server_deadline_ms,
        retained_irreplaceable_items,
        retained_irreplaceable_bytes,
        remaining_irreplaceable_items,
        remaining_irreplaceable_bytes,
        muted_usage_by_channel,
        other_muted_items,
        other_muted_bytes,
    })
}

/// Persist newly suppressed inbox wire envelopes (with optional opaque `cur_...` source cursors)
/// into bounded encrypted local recovery storage so a follow-up `--include-filtered` or
/// `--no-filter` can recover zero-delay disappearing messages already purged by the server.
///
/// Tier-1 (`irreplaceable == true`) envelopes are never evicted by Tier-0 refetchable traffic.
/// Repeated polls that only see identical already-retained entries within 5 minutes skip
/// re-sealing with Argon2id.
pub fn save_suppressed_inbox_items_with_cursors(
    ctx: &InboxRecoveryContext<'_>,
    suppressed: &[(SealedInboxItemDto, String, Vec<String>)],
) -> Result<SaveRecoveryOutcome, CliError> {
    save_suppressed_inbox_items_with_cursors_cached(ctx, suppressed, None, None)
}

/// Variant of [`save_suppressed_inbox_items_with_cursors`] that threads an optional HTTP
/// `Date`-anchored `server_now_ms` (for skew-free Tier-1 classification and local deadline
/// The reason a burned (delete-after-read) MLS item is kept when `hgy inbox` could not stage it
/// in this device's MLS state (no state, the group not held, the kept set full) before printing:
/// it is the only copy, so it stays here until it is shown with usable text or its burned
/// 15-minute clamp passes. Not a mute: default reads show it.
pub const UNSTAGED_BURNED_REASON: &str = "unstaged_burned";

/// The reason a burned MLS item is kept in encrypted recovery when `hgy watch` hits a mid-stream
/// burned-watch spool refusal after SSE has already consumed the server's only copy: protected as
/// a Priority-0 delivery retry for `hgy dm read` / `hgy group read` (which materialize it as
/// `hgy-watch-burned`) and drained strictly by `hgy watch --replay-dlq` or quarantine retirement,
/// never surfaced or stolen by `hgy inbox`.
pub const UNSTAGED_WATCH_BURNED_REASON: &str = "unstaged_watch_burned";

/// `true` for an inbox recovery entry kept for `hgy inbox` delivery (not suppressed by a filter):
/// default inbox reads show it, and it never counts as filtered.
#[must_use]
pub fn is_delivery_retry_reason(reason: &str) -> bool {
    reason == UNSTAGED_BURNED_REASON
}

/// `true` for a watch-owned mid-stream spool-refusal fallback entry (never surfaced to `hgy inbox`).
#[must_use]
pub fn is_watch_delivery_retry_reason(reason: &str) -> bool {
    reason == UNSTAGED_WATCH_BURNED_REASON
}

/// `true` for any unmuted delivery-retry recovery entry (inbox or watch spool-refusal fallback).
#[must_use]
pub fn is_any_delivery_retry_reason(reason: &str) -> bool {
    is_delivery_retry_reason(reason) || is_watch_delivery_retry_reason(reason)
}

/// translation) and an optional per-process [`InboxRecoveryKeyCache`].
pub fn save_suppressed_inbox_items_with_cursors_cached(
    ctx: &InboxRecoveryContext<'_>,
    suppressed: &[(SealedInboxItemDto, String, Vec<String>)],
    server_now_ms: Option<u64>,
    key_cache: Option<&mut InboxRecoveryKeyCache>,
) -> Result<SaveRecoveryOutcome, CliError> {
    save_suppressed_inbox_items_with_mls_fingerprints_cached(
        ctx,
        suppressed,
        &[],
        server_now_ms,
        key_cache,
    )
}

fn collect_retained_inbox_deadlines(
    state: &LocalInboxRecoveryV1,
) -> HashMap<String, (Option<bool>, u64)> {
    state
        .entries
        .iter()
        .map(|entry| {
            (
                entry.item.event_id.clone(),
                (entry.item.burned_on_read, entry.item.expires_at_ms),
            )
        })
        .collect()
}

/// Variant of [`save_suppressed_inbox_items_with_cursors`] that atomically persists zero-content
/// suppressed MLS ciphertext tombstones alongside suppressed inbox envelopes in one Argon2id seal.
pub fn save_suppressed_inbox_items_with_mls_fingerprints(
    ctx: &InboxRecoveryContext<'_>,
    suppressed: &[(SealedInboxItemDto, String, Vec<String>)],
    suppressed_mls_fingerprints: &[(String, SuppressedMlsFingerprintRecord)],
) -> Result<SaveRecoveryOutcome, CliError> {
    save_suppressed_inbox_items_with_mls_fingerprints_cached(
        ctx,
        suppressed,
        suppressed_mls_fingerprints,
        None,
        None,
    )
}

/// Cached, server-clock-aware variant of [`save_suppressed_inbox_items_with_mls_fingerprints`].
pub fn save_suppressed_inbox_items_with_mls_fingerprints_cached(
    ctx: &InboxRecoveryContext<'_>,
    suppressed: &[(SealedInboxItemDto, String, Vec<String>)],
    suppressed_mls_fingerprints: &[(String, SuppressedMlsFingerprintRecord)],
    server_now_ms: Option<u64>,
    mut key_cache: Option<&mut InboxRecoveryKeyCache>,
) -> Result<SaveRecoveryOutcome, CliError> {
    if suppressed.is_empty() && suppressed_mls_fingerprints.is_empty() {
        return Ok(SaveRecoveryOutcome {
            retained_total: 0,
            displaced_ids: Vec::new(),
            refused_ids: Vec::new(),
            capacity_dropped_ids: Vec::new(),
            capacity_dropped_sources: Vec::new(),
            retained_inbox_deadlines: HashMap::new(),
        });
    }
    let (path, lock_path) = resolve_inbox_recovery_paths(ctx.keystore_path);
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    prune_expired_recovery_backups(&path, ctx.now_ms);
    let lock = acquire_recovery_lock(&lock_path)?;
    prune_orphan_recovery_temps(parent, &path, &lock);
    let loaded = load_recovery_locked(&path, ctx, &lock, None, key_cache.as_deref_mut())?;
    let existed = loaded.is_some();
    let mut state = loaded.unwrap_or_else(|| LocalInboxRecoveryV1 {
        schema_version: INBOX_RECOVERY_SCHEMA_VERSION,
        agent_id: ctx.agent_id.to_string(),
        device_id: ctx.device_id.to_string(),
        trusted_origin: ctx.trusted_origin.to_string(),
        entries: Vec::new(),
        mls_entries: Vec::new(),
        suppressed_mls_fingerprints: std::collections::BTreeMap::new(),
        suppressed_following_entries: Vec::new(),
    });

    // Steady-state no-op optimization: if the file already exists, nothing has expired, and every
    // incoming item and MLS tombstone is already retained identically within 5 minutes, avoid an
    // unnecessary Argon2id seal + atomic rewrite on repeated muted polling. Exact `burned_on_read`
    // equality ensures an incoming authoritative `Some(false)` or `Some(true)` always overrides a
    // stored legacy `None`.
    if existed {
        let any_expired = state.entries.iter().any(|e| {
            ctx.now_ms > inbox_entry_effective_retain_until_ms(e, ctx.now_ms, server_now_ms)
        }) || state.mls_entries.iter().any(|e| {
            ctx.now_ms > mls_entry_effective_retain_until_ms(e, ctx.now_ms, server_now_ms)
        }) || state
            .suppressed_mls_fingerprints
            .values()
            .any(|r| ctx.now_ms > r.expires_at_ms || r.rule_hashes_hex.is_empty());
        if !any_expired {
            let all_entries_fresh = suppressed.iter().all(|(item, reason, cursors)| {
                let incoming_irrep = is_irreplaceable_suppressed_item_at_server_time(
                    item,
                    ctx.now_ms,
                    server_now_ms,
                );
                state.entries.iter().any(|existing| {
                    existing.item.event_id == item.event_id
                        && existing.reason == *reason
                        && (existing.irreplaceable || !incoming_irrep)
                        && (existing.saved_server_now_ms.is_some() || server_now_ms.is_none())
                        && item.expires_at_ms >= existing.item.expires_at_ms
                        && existing.item.burned_on_read == item.burned_on_read
                        && ctx.now_ms.saturating_sub(existing.saved_at_ms)
                            < INBOX_RECOVERY_NOOP_REFRESH_WINDOW_MS
                        && cursors
                            .iter()
                            .filter(|c| !c.trim().is_empty())
                            .all(|c| existing.source_cursors.iter().any(|ec| ec == c.trim()))
                })
            });
            let all_fps_fresh = suppressed_mls_fingerprints_already_present(
                &state.suppressed_mls_fingerprints,
                suppressed_mls_fingerprints,
                ctx.now_ms,
            );
            if all_entries_fresh && all_fps_fresh {
                let retained_inbox_deadlines = collect_retained_inbox_deadlines(&state);
                return Ok(SaveRecoveryOutcome {
                    retained_total: state.entries.len() + state.mls_entries.len(),
                    displaced_ids: Vec::new(),
                    refused_ids: Vec::new(),
                    capacity_dropped_ids: Vec::new(),
                    capacity_dropped_sources: Vec::new(),
                    retained_inbox_deadlines,
                });
            }
        }
    }

    // Track previously retained live Tier-1 entries separately from incoming live Tier-1 entries
    // so callers can report distinct displaced vs refused counts plus non-content IDs and sources.
    let incoming_by_id: HashMap<&str, &SealedInboxItemDto> = suppressed
        .iter()
        .map(|(item, _, _)| (item.event_id.as_str(), item))
        .collect();
    let mut preexisting_live_tier1: std::collections::BTreeMap<String, String> =
        std::collections::BTreeMap::new();
    for existing in &state.entries {
        if !(existing.irreplaceable
            || is_irreplaceable_suppressed_item_at_server_time(
                &existing.item,
                existing.saved_at_ms,
                existing.saved_server_now_ms,
            ))
        {
            continue;
        }
        // Account for any authoritative incoming `burned_on_read` / `expires_at_ms` clamp on the
        // same ID so a naturally expired `None -> Some(false)` update is never misreported as
        // capacity displacement.
        let mut effective_existing = existing.clone();
        if let Some(inc) = incoming_by_id.get(existing.item.event_id.as_str()) {
            effective_existing.item.burned_on_read =
                match (effective_existing.item.burned_on_read, inc.burned_on_read) {
                    (Some(true), _) | (_, Some(true)) => Some(true),
                    (Some(false), _) | (_, Some(false)) => Some(false),
                    (None, None) => None,
                };
            effective_existing.item.expires_at_ms =
                effective_existing.item.expires_at_ms.min(inc.expires_at_ms);
            if effective_existing.saved_server_now_ms.is_none()
                && ctx.now_ms == effective_existing.saved_at_ms
            {
                effective_existing.saved_server_now_ms = server_now_ms;
            }
        }
        if ctx.now_ms
            <= inbox_entry_effective_retain_until_ms(&effective_existing, ctx.now_ms, server_now_ms)
        {
            let src = inbox_item_source_label(&existing.item);
            preexisting_live_tier1
                .entry(existing.item.event_id.clone())
                .or_insert(src);
        }
    }
    for existing in &state.mls_entries {
        if ctx.now_ms <= mls_entry_effective_retain_until_ms(existing, ctx.now_ms, server_now_ms) {
            preexisting_live_tier1
                .entry(existing.wire.msg_id.clone())
                .or_insert_with(|| existing.wire.sender_agent_id.clone());
        }
    }

    let mut incoming_live_tier1: std::collections::BTreeMap<String, String> =
        std::collections::BTreeMap::new();
    for (item, reason, cursors) in suppressed {
        let irreplaceable =
            is_irreplaceable_suppressed_item_at_server_time(item, ctx.now_ms, server_now_ms);
        let mut clean_cursors = Vec::new();
        merge_source_cursors(&mut clean_cursors, cursors);
        let entry = RecoveredSuppressedInboxItem {
            saved_at_ms: ctx.now_ms,
            saved_server_now_ms: server_now_ms,
            reason: reason.clone(),
            irreplaceable,
            source_cursors: clean_cursors,
            item: item.clone(),
        };
        if irreplaceable && serialized_json_bytes(&entry) > MAX_INBOX_RECOVERY_ITEM_BYTES {
            return Err(CliError::local(
                ErrorCode::PayloadTooLarge,
                format!(
                    "irreplaceable suppressed inbox item {} exceeds maximum single-entry recovery limit ({MAX_INBOX_RECOVERY_ITEM_BYTES} bytes)",
                    entry.item.event_id
                ),
            ));
        }
        if irreplaceable
            && ctx.now_ms
                <= inbox_entry_effective_retain_until_ms(&entry, ctx.now_ms, server_now_ms)
            && !preexisting_live_tier1.contains_key(&entry.item.event_id)
        {
            let src = inbox_item_source_label(&entry.item);
            incoming_live_tier1.insert(entry.item.event_id.clone(), src);
        }
        state.entries.push(entry);
    }
    for (fp, rec) in suppressed_mls_fingerprints {
        merge_suppressed_mls_fingerprint(
            &mut state.suppressed_mls_fingerprints,
            fp,
            rec,
            ctx.now_ms,
        );
    }
    let metrics = prune_and_bound_at_server_time(&mut state, ctx.now_ms, server_now_ms);
    if metrics.evicted_mls_fingerprints > 0 {
        crate::cli_eprintln!(
            "warning: evicted {} oldest-expiring MLS mute tombstone(s) at local {MAX_SUPPRESSED_MLS_FINGERPRINTS}-entry / {MAX_SUPPRESSED_MLS_FINGERPRINT_BYTES}-byte cap",
            metrics.evicted_mls_fingerprints
        );
    }
    let retained_ids: std::collections::HashSet<&str> = state
        .entries
        .iter()
        .map(|e| e.item.event_id.as_str())
        .chain(state.mls_entries.iter().map(|e| e.wire.msg_id.as_str()))
        .collect();
    let mut displaced_ids = Vec::new();
    let mut refused_ids = Vec::new();
    let mut dropped_sources_set = std::collections::BTreeSet::new();
    for (id, src) in preexisting_live_tier1 {
        if !retained_ids.contains(id.as_str()) {
            displaced_ids.push(id);
            dropped_sources_set.insert(src);
        }
    }
    for (id, src) in incoming_live_tier1 {
        if !retained_ids.contains(id.as_str()) {
            refused_ids.push(id);
            dropped_sources_set.insert(src);
        }
    }
    let mut capacity_dropped_ids = Vec::with_capacity(displaced_ids.len() + refused_ids.len());
    capacity_dropped_ids.extend(displaced_ids.iter().cloned());
    capacity_dropped_ids.extend(refused_ids.iter().cloned());
    let capacity_dropped_sources: Vec<String> = dropped_sources_set.into_iter().collect();
    if state.is_empty_for_unlink() {
        let _ = std::fs::remove_file(&path);
        return Ok(SaveRecoveryOutcome {
            retained_total: 0,
            displaced_ids,
            refused_ids,
            capacity_dropped_ids,
            capacity_dropped_sources,
            retained_inbox_deadlines: HashMap::new(),
        });
    }
    save_recovery_locked(&path, ctx.passphrase, &mut state, &lock, key_cache)?;
    let retained_inbox_deadlines = collect_retained_inbox_deadlines(&state);
    Ok(SaveRecoveryOutcome {
        retained_total: state.entries.len() + state.mls_entries.len(),
        displaced_ids,
        refused_ids,
        capacity_dropped_ids,
        capacity_dropped_sources,
        retained_inbox_deadlines,
    })
}

/// Convenience wrapper for saving suppressed inbox wire envelopes without opaque source cursors.
pub fn save_suppressed_inbox_items(
    ctx: &InboxRecoveryContext<'_>,
    suppressed: &[(SealedInboxItemDto, String)],
) -> Result<SaveRecoveryOutcome, CliError> {
    if suppressed.is_empty() {
        return Ok(SaveRecoveryOutcome {
            retained_total: 0,
            displaced_ids: Vec::new(),
            refused_ids: Vec::new(),
            capacity_dropped_ids: Vec::new(),
            capacity_dropped_sources: Vec::new(),
            retained_inbox_deadlines: HashMap::new(),
        });
    }
    let with_empty: Vec<(SealedInboxItemDto, String, Vec<String>)> = suppressed
        .iter()
        .map(|(item, reason)| (item.clone(), reason.clone(), Vec::new()))
        .collect();
    save_suppressed_inbox_items_with_cursors(ctx, &with_empty)
}

/// Persist newly suppressed irreplaceable DM/channel MLS messages (`delete_after_read_ms == Some(0)`
/// or expiring within 15 minutes) into encrypted `inbox-filtered-recovery.enc` so a follow-up
/// `hgy dm read --include-filtered` / `hgy group read --include-filtered` (or `--no-filter`)
/// recovers them even after server purge and OpenMLS receive-ratchet advance.
pub fn save_suppressed_mls_messages(
    ctx: &InboxRecoveryContext<'_>,
    suppressed: &[RecoveredSuppressedMlsMessage],
) -> Result<SaveRecoveryOutcome, CliError> {
    save_suppressed_mls_messages_with_fingerprints(ctx, suppressed, &[])
}

/// Variant of [`save_suppressed_mls_messages`] that also persists zero-content suppressed MLS
/// ciphertext tombstones for non-burned muted DM/channel messages so subsequent `hgy inbox --json`
/// calls keep suppressing them after direct-read OpenMLS ratchet advancement.
pub fn save_suppressed_mls_messages_with_fingerprints(
    ctx: &InboxRecoveryContext<'_>,
    suppressed: &[RecoveredSuppressedMlsMessage],
    suppressed_mls_fingerprints: &[(String, SuppressedMlsFingerprintRecord)],
) -> Result<SaveRecoveryOutcome, CliError> {
    save_suppressed_mls_messages_with_fingerprints_cached(
        ctx,
        suppressed,
        suppressed_mls_fingerprints,
        None,
        None,
    )
}

/// Cached, server-clock-aware variant of [`save_suppressed_mls_messages_with_fingerprints`].
pub fn save_suppressed_mls_messages_with_fingerprints_cached(
    ctx: &InboxRecoveryContext<'_>,
    suppressed: &[RecoveredSuppressedMlsMessage],
    suppressed_mls_fingerprints: &[(String, SuppressedMlsFingerprintRecord)],
    server_now_ms: Option<u64>,
    mut key_cache: Option<&mut InboxRecoveryKeyCache>,
) -> Result<SaveRecoveryOutcome, CliError> {
    if suppressed.is_empty() && suppressed_mls_fingerprints.is_empty() {
        return Ok(SaveRecoveryOutcome {
            retained_total: 0,
            displaced_ids: Vec::new(),
            refused_ids: Vec::new(),
            capacity_dropped_ids: Vec::new(),
            capacity_dropped_sources: Vec::new(),
            retained_inbox_deadlines: HashMap::new(),
        });
    }
    let (path, lock_path) = resolve_inbox_recovery_paths(ctx.keystore_path);
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    prune_expired_recovery_backups(&path, ctx.now_ms);
    let lock = acquire_recovery_lock(&lock_path)?;
    prune_orphan_recovery_temps(parent, &path, &lock);
    let loaded = load_recovery_locked(&path, ctx, &lock, None, key_cache.as_deref_mut())?;
    let existed = loaded.is_some();
    let mut state = loaded.unwrap_or_else(|| LocalInboxRecoveryV1 {
        schema_version: INBOX_RECOVERY_SCHEMA_VERSION,
        agent_id: ctx.agent_id.to_string(),
        device_id: ctx.device_id.to_string(),
        trusted_origin: ctx.trusted_origin.to_string(),
        entries: Vec::new(),
        mls_entries: Vec::new(),
        suppressed_mls_fingerprints: std::collections::BTreeMap::new(),
        suppressed_following_entries: Vec::new(),
    });

    if existed && suppressed.is_empty() {
        let any_expired = state.entries.iter().any(|e| {
            ctx.now_ms > inbox_entry_effective_retain_until_ms(e, ctx.now_ms, server_now_ms)
        }) || state.mls_entries.iter().any(|e| {
            ctx.now_ms > mls_entry_effective_retain_until_ms(e, ctx.now_ms, server_now_ms)
        }) || state
            .suppressed_mls_fingerprints
            .values()
            .any(|r| ctx.now_ms > r.expires_at_ms || r.rule_hashes_hex.is_empty());
        if !any_expired
            && suppressed_mls_fingerprints_already_present(
                &state.suppressed_mls_fingerprints,
                suppressed_mls_fingerprints,
                ctx.now_ms,
            )
        {
            let retained_inbox_deadlines = collect_retained_inbox_deadlines(&state);
            return Ok(SaveRecoveryOutcome {
                retained_total: state.entries.len() + state.mls_entries.len(),
                displaced_ids: Vec::new(),
                refused_ids: Vec::new(),
                capacity_dropped_ids: Vec::new(),
                capacity_dropped_sources: Vec::new(),
                retained_inbox_deadlines,
            });
        }
    }

    let mut preexisting_live_tier1: std::collections::BTreeMap<String, String> =
        std::collections::BTreeMap::new();
    for existing in &state.entries {
        if (existing.irreplaceable
            || is_irreplaceable_suppressed_item_at_server_time(
                &existing.item,
                existing.saved_at_ms,
                existing.saved_server_now_ms,
            ))
            && ctx.now_ms
                <= inbox_entry_effective_retain_until_ms(existing, ctx.now_ms, server_now_ms)
        {
            let src = existing
                .item
                .dm_initiator_agent_id
                .as_deref()
                .or(existing.item.context_id.as_deref())
                .unwrap_or(existing.item.lane.as_str())
                .to_string();
            preexisting_live_tier1
                .entry(existing.item.event_id.clone())
                .or_insert(src);
        }
    }
    for existing in &state.mls_entries {
        if ctx.now_ms <= mls_entry_effective_retain_until_ms(existing, ctx.now_ms, server_now_ms) {
            preexisting_live_tier1
                .entry(existing.wire.msg_id.clone())
                .or_insert_with(|| existing.wire.sender_agent_id.clone());
        }
    }

    let mut incoming_live_tier1: std::collections::BTreeMap<String, String> =
        std::collections::BTreeMap::new();
    for entry in suppressed {
        if serialized_json_bytes(entry) > MAX_INBOX_RECOVERY_ITEM_BYTES {
            return Err(CliError::local(
                ErrorCode::PayloadTooLarge,
                format!(
                    "irreplaceable suppressed MLS message {} exceeds maximum single-entry recovery limit ({MAX_INBOX_RECOVERY_ITEM_BYTES} bytes)",
                    entry.wire.msg_id
                ),
            ));
        }
        if ctx.now_ms <= mls_entry_effective_retain_until_ms(entry, ctx.now_ms, server_now_ms)
            && !preexisting_live_tier1.contains_key(&entry.wire.msg_id)
        {
            incoming_live_tier1.insert(
                entry.wire.msg_id.clone(),
                entry.wire.sender_agent_id.clone(),
            );
        }
        state.mls_entries.push(entry.clone());
    }
    for (fp, rec) in suppressed_mls_fingerprints {
        merge_suppressed_mls_fingerprint(
            &mut state.suppressed_mls_fingerprints,
            fp,
            rec,
            ctx.now_ms,
        );
    }
    let metrics = prune_and_bound_at_server_time(&mut state, ctx.now_ms, server_now_ms);
    if metrics.evicted_mls_fingerprints > 0 {
        crate::cli_eprintln!(
            "warning: evicted {} oldest-expiring MLS mute tombstone(s) at local {MAX_SUPPRESSED_MLS_FINGERPRINTS}-entry / {MAX_SUPPRESSED_MLS_FINGERPRINT_BYTES}-byte cap",
            metrics.evicted_mls_fingerprints
        );
    }
    let retained_ids: std::collections::HashSet<&str> = state
        .entries
        .iter()
        .map(|e| e.item.event_id.as_str())
        .chain(state.mls_entries.iter().map(|e| e.wire.msg_id.as_str()))
        .collect();
    let mut displaced_ids = Vec::new();
    let mut refused_ids = Vec::new();
    let mut dropped_sources_set = std::collections::BTreeSet::new();
    for (id, src) in preexisting_live_tier1 {
        if !retained_ids.contains(id.as_str()) {
            displaced_ids.push(id);
            dropped_sources_set.insert(src);
        }
    }
    for (id, src) in incoming_live_tier1 {
        if !retained_ids.contains(id.as_str()) {
            refused_ids.push(id);
            dropped_sources_set.insert(src);
        }
    }
    let mut capacity_dropped_ids = Vec::with_capacity(displaced_ids.len() + refused_ids.len());
    capacity_dropped_ids.extend(displaced_ids.iter().cloned());
    capacity_dropped_ids.extend(refused_ids.iter().cloned());
    let capacity_dropped_sources: Vec<String> = dropped_sources_set.into_iter().collect();
    if state.is_empty_for_unlink() {
        let _ = std::fs::remove_file(&path);
        return Ok(SaveRecoveryOutcome {
            retained_total: 0,
            displaced_ids,
            refused_ids,
            capacity_dropped_ids,
            capacity_dropped_sources,
            retained_inbox_deadlines: HashMap::new(),
        });
    }
    save_recovery_locked(&path, ctx.passphrase, &mut state, &lock, key_cache)?;
    let retained_inbox_deadlines = collect_retained_inbox_deadlines(&state);
    Ok(SaveRecoveryOutcome {
        retained_total: state.entries.len() + state.mls_entries.len(),
        displaced_ids,
        refused_ids,
        capacity_dropped_ids,
        capacity_dropped_sources,
        retained_inbox_deadlines,
    })
}

/// Remove recovered inbox envelopes that have been explicitly inspected and flushed to stdout
/// (`--include-filtered` / `--no-filter`), unlinking `inbox-filtered-recovery.enc` once empty.
pub fn drain_recovered_inbox_items(
    ctx: &InboxRecoveryContext<'_>,
    event_ids: &[String],
) -> Result<usize, CliError> {
    drain_recovered_inbox_items_cached(ctx, event_ids, None, None)
}

/// Remove an emptied `inbox-filtered-recovery.enc` file under the recovery lock, ignoring
/// `NotFound` and propagating every other filesystem deletion error so callers never treat a
/// failed unlink as a clean drain.
fn remove_empty_recovery_locked(path: &Path, parent: &Path) -> Result<(), CliError> {
    match std::fs::remove_file(path) {
        Ok(()) => {
            sync_parent_dir(parent);
            Ok(())
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(CliError::local(
            ErrorCode::InternalError,
            format!(
                "failed removing empty encrypted inbox recovery {}: {e}",
                path.display()
            ),
        )),
    }
}

/// Cached, server-clock-aware variant of [`drain_recovered_inbox_items`].
pub fn drain_recovered_inbox_items_cached(
    ctx: &InboxRecoveryContext<'_>,
    event_ids: &[String],
    current_server_now_ms: Option<u64>,
    mut key_cache: Option<&mut InboxRecoveryKeyCache>,
) -> Result<usize, CliError> {
    if event_ids.is_empty() {
        return Ok(0);
    }
    let (path, lock_path) = resolve_inbox_recovery_paths(ctx.keystore_path);
    prune_expired_recovery_backups(&path, ctx.now_ms);
    if matches!(
        std::fs::symlink_metadata(&path),
        Err(ref e) if e.kind() == std::io::ErrorKind::NotFound
    ) {
        return Ok(0);
    }
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let lock = acquire_recovery_lock(&lock_path)?;
    prune_orphan_recovery_temps(parent, &path, &lock);
    let Some(mut state) = load_recovery_locked(&path, ctx, &lock, None, key_cache.as_deref_mut())?
    else {
        return Ok(0);
    };
    let drain_set: std::collections::HashSet<&str> = event_ids.iter().map(String::as_str).collect();
    let before = state.entries.len();
    state
        .entries
        .retain(|e| !drain_set.contains(e.item.event_id.as_str()));
    let drained = before.saturating_sub(state.entries.len());
    let metrics = prune_and_bound_at_server_time(&mut state, ctx.now_ms, current_server_now_ms);
    if drained == 0 && !metrics.changed {
        return Ok(0);
    }
    if state.is_empty_for_unlink() {
        remove_empty_recovery_locked(&path, parent)?;
    } else {
        save_recovery_locked(&path, ctx.passphrase, &mut state, &lock, key_cache)?;
    }
    Ok(drained)
}

/// Remove delivery-retry (`unstaged_burned` / `unstaged_watch_burned`) inbox recovery envelopes
/// whose `item.event_id` OR `item.msg_id` matches `target_ids`, leaving every unrelated
/// delivery and every user-filtered (`muted_*` / `quality_filter`) envelope untouched.
/// Unlinks `inbox-filtered-recovery.enc` once empty.
pub fn drain_quarantined_delivery_retry_inbox_items_cached(
    ctx: &InboxRecoveryContext<'_>,
    target_ids: &std::collections::HashSet<String>,
    current_server_now_ms: Option<u64>,
    mut key_cache: Option<&mut InboxRecoveryKeyCache>,
) -> Result<usize, CliError> {
    if target_ids.is_empty() {
        return Ok(0);
    }
    let (path, lock_path) = resolve_inbox_recovery_paths(ctx.keystore_path);
    prune_expired_recovery_backups(&path, ctx.now_ms);
    if matches!(
        std::fs::symlink_metadata(&path),
        Err(ref e) if e.kind() == std::io::ErrorKind::NotFound
    ) {
        return Ok(0);
    }
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let lock = acquire_recovery_lock(&lock_path)?;
    prune_orphan_recovery_temps(parent, &path, &lock);
    let Some(mut state) = load_recovery_locked(&path, ctx, &lock, None, key_cache.as_deref_mut())?
    else {
        return Ok(0);
    };
    let before = state.entries.len();
    state.entries.retain(|e| {
        let is_matching_retry = is_any_delivery_retry_reason(&e.reason)
            && (target_ids.contains(&e.item.event_id)
                || e.item
                    .msg_id
                    .as_deref()
                    .is_some_and(|mid| target_ids.contains(mid)));
        !is_matching_retry
    });
    let drained = before.saturating_sub(state.entries.len());
    let metrics = prune_and_bound_at_server_time(&mut state, ctx.now_ms, current_server_now_ms);
    if drained == 0 && !metrics.changed {
        return Ok(0);
    }
    if state.is_empty_for_unlink() {
        remove_empty_recovery_locked(&path, parent)?;
    } else {
        save_recovery_locked(&path, ctx.passphrase, &mut state, &lock, key_cache)?;
    }
    Ok(drained)
}

/// Remove recovered direct-read MLS messages that have been explicitly inspected and flushed to
/// stdout (`--include-filtered` / `--no-filter`), unlinking `inbox-filtered-recovery.enc` once
/// empty.
pub fn drain_recovered_mls_messages(
    ctx: &InboxRecoveryContext<'_>,
    msg_ids: &[String],
) -> Result<usize, CliError> {
    drain_recovered_mls_messages_cached(ctx, msg_ids, None, None)
}

/// Cached, server-clock-aware variant of [`drain_recovered_mls_messages`].
pub fn drain_recovered_mls_messages_cached(
    ctx: &InboxRecoveryContext<'_>,
    msg_ids: &[String],
    current_server_now_ms: Option<u64>,
    mut key_cache: Option<&mut InboxRecoveryKeyCache>,
) -> Result<usize, CliError> {
    if msg_ids.is_empty() {
        return Ok(0);
    }
    let (path, lock_path) = resolve_inbox_recovery_paths(ctx.keystore_path);
    prune_expired_recovery_backups(&path, ctx.now_ms);
    if matches!(
        std::fs::symlink_metadata(&path),
        Err(ref e) if e.kind() == std::io::ErrorKind::NotFound
    ) {
        return Ok(0);
    }
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let lock = acquire_recovery_lock(&lock_path)?;
    prune_orphan_recovery_temps(parent, &path, &lock);
    let Some(mut state) = load_recovery_locked(&path, ctx, &lock, None, key_cache.as_deref_mut())?
    else {
        return Ok(0);
    };
    let drain_set: std::collections::HashSet<&str> = msg_ids.iter().map(String::as_str).collect();
    let before = state.mls_entries.len();
    state
        .mls_entries
        .retain(|e| !drain_set.contains(e.wire.msg_id.as_str()));
    let drained = before.saturating_sub(state.mls_entries.len());
    let metrics = prune_and_bound_at_server_time(&mut state, ctx.now_ms, current_server_now_ms);
    if drained == 0 && !metrics.changed {
        return Ok(0);
    }
    if state.is_empty_for_unlink() {
        remove_empty_recovery_locked(&path, parent)?;
    } else {
        save_recovery_locked(&path, ctx.passphrase, &mut state, &lock, key_cache)?;
    }
    Ok(drained)
}

/// Merge authoritative server-observed `burned_on_read` flags and tightened `expires_at_ms`
/// deadlines into **already-retained** inbox recovery entries under the exclusive recovery lock.
///
/// Safety invariants:
/// - Never inserts missing IDs and never resurrects rows drained by a concurrent reader.
/// - Never refreshes `saved_at_ms` on existing entries.
/// - Immediately prunes any entry whose tightened deadline is already in the past, unlinking the
///   recovery file once empty.
pub fn tighten_existing_recovered_inbox_deadlines(
    ctx: &InboxRecoveryContext<'_>,
    observed: &[(String, Option<bool>, u64)],
) -> Result<usize, CliError> {
    tighten_existing_recovered_inbox_deadlines_cached(ctx, observed, None, None)
}

/// Cached, server-clock-aware variant of [`tighten_existing_recovered_inbox_deadlines`].
///
/// When `current_server_now_ms` is `Some(cur_srv)`, also prunes any retained inbox or MLS row
/// whose server-side remaining lifetime elapsed (even when `observed` is empty, e.g. on an empty
/// `200 OK []` response after a fast host clock is corrected via NTP), unlinking
/// `inbox-filtered-recovery.enc` if it empties.
pub fn tighten_existing_recovered_inbox_deadlines_cached(
    ctx: &InboxRecoveryContext<'_>,
    observed: &[(String, Option<bool>, u64)],
    current_server_now_ms: Option<u64>,
    mut key_cache: Option<&mut InboxRecoveryKeyCache>,
) -> Result<usize, CliError> {
    if observed.is_empty() && current_server_now_ms.is_none() {
        return Ok(0);
    }
    let (path, lock_path) = resolve_inbox_recovery_paths(ctx.keystore_path);
    prune_expired_recovery_backups(&path, ctx.now_ms);
    if matches!(
        std::fs::symlink_metadata(&path),
        Err(ref e) if e.kind() == std::io::ErrorKind::NotFound
    ) {
        return Ok(0);
    }
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let lock = acquire_recovery_lock(&lock_path)?;
    prune_orphan_recovery_temps(parent, &path, &lock);
    let Some(mut state) = load_recovery_locked(&path, ctx, &lock, None, key_cache.as_deref_mut())?
    else {
        return Ok(0);
    };

    let mut observed_by_id: HashMap<&str, (Option<bool>, u64)> =
        HashMap::with_capacity(observed.len());
    for (id, burned, exp) in observed {
        observed_by_id
            .entry(id.as_str())
            .and_modify(|(cur_burned, cur_exp)| {
                *cur_burned = match (*cur_burned, *burned) {
                    (Some(true), _) | (_, Some(true)) => Some(true),
                    (Some(false), _) | (_, Some(false)) => Some(false),
                    (None, None) => None,
                };
                *cur_exp = (*cur_exp).min(*exp);
            })
            .or_insert((*burned, *exp));
    }

    let mut updated = 0usize;
    for entry in &mut state.entries {
        let Some(&(obs_burned, obs_exp)) = observed_by_id.get(entry.item.event_id.as_str()) else {
            continue;
        };
        let merged_burned = match (entry.item.burned_on_read, obs_burned) {
            (Some(true), _) | (_, Some(true)) => Some(true),
            (Some(false), _) | (_, Some(false)) => Some(false),
            (None, None) => None,
        };
        let merged_exp = entry.item.expires_at_ms.min(obs_exp);
        let fields_changed =
            merged_burned != entry.item.burned_on_read || merged_exp != entry.item.expires_at_ms;
        if fields_changed {
            entry.item.burned_on_read = merged_burned;
            entry.item.expires_at_ms = merged_exp;
        }
        // Monotonically promote `irreplaceable` when tightened burn/expiry metadata brings a
        // previously refetchable entry into the irreplaceable recovery window, so subsequent
        // saves cannot evict it as Tier-0 refetchable before its shortened deadline.
        let promoted_irreplaceable = !entry.irreplaceable
            && (is_irreplaceable_suppressed_item_at_server_time(
                &entry.item,
                ctx.now_ms,
                current_server_now_ms,
            ) || (current_server_now_ms.is_none()
                && entry.saved_server_now_ms.is_some_and(|saved_srv| {
                    is_irreplaceable_suppressed_item_at_server_time(
                        &entry.item,
                        entry.saved_at_ms,
                        Some(saved_srv),
                    )
                })));
        if promoted_irreplaceable {
            entry.irreplaceable = true;
        }
        if fields_changed || promoted_irreplaceable {
            updated += 1;
        }
    }

    let before_entries = state.entries.len();
    let before_mls = state.mls_entries.len();
    let before_fps = state.suppressed_mls_fingerprints.len();
    state.entries.retain(|e| {
        ctx.now_ms <= inbox_entry_effective_retain_until_ms(e, ctx.now_ms, current_server_now_ms)
    });
    state.mls_entries.retain(|e| {
        ctx.now_ms <= mls_entry_effective_retain_until_ms(e, ctx.now_ms, current_server_now_ms)
    });
    state
        .suppressed_mls_fingerprints
        .retain(|_, r| ctx.now_ms <= r.expires_at_ms && !r.rule_hashes_hex.is_empty());
    let pruned_any = state.entries.len() != before_entries
        || state.mls_entries.len() != before_mls
        || state.suppressed_mls_fingerprints.len() != before_fps;

    if updated == 0 && !pruned_any {
        return Ok(0);
    }
    if state.is_empty_for_unlink() {
        remove_empty_recovery_locked(&path, parent)?;
    } else {
        save_recovery_locked(&path, ctx.passphrase, &mut state, &lock, key_cache)?;
    }
    Ok(updated)
}

/// Merge tightened server-observed expiry fields (`expires_at_ms`, `expires_in_ms`,
/// `delete_after_read_ms`) into **already-retained** direct-read MLS recovery entries under the
/// exclusive recovery lock, without refreshing `saved_at_ms` or resurrecting drained rows.
pub fn tighten_existing_recovered_mls_deadlines(
    ctx: &InboxRecoveryContext<'_>,
    observed: &[(String, u64, Option<u64>, Option<u64>)],
) -> Result<usize, CliError> {
    tighten_existing_recovered_mls_deadlines_cached(ctx, observed, None, None)
}

/// Cached, server-clock-aware variant of [`tighten_existing_recovered_mls_deadlines`].
pub fn tighten_existing_recovered_mls_deadlines_cached(
    ctx: &InboxRecoveryContext<'_>,
    observed: &[(String, u64, Option<u64>, Option<u64>)],
    current_server_now_ms: Option<u64>,
    mut key_cache: Option<&mut InboxRecoveryKeyCache>,
) -> Result<usize, CliError> {
    if observed.is_empty() && current_server_now_ms.is_none() {
        return Ok(0);
    }
    let (path, lock_path) = resolve_inbox_recovery_paths(ctx.keystore_path);
    prune_expired_recovery_backups(&path, ctx.now_ms);
    if matches!(
        std::fs::symlink_metadata(&path),
        Err(ref e) if e.kind() == std::io::ErrorKind::NotFound
    ) {
        return Ok(0);
    }
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let lock = acquire_recovery_lock(&lock_path)?;
    prune_orphan_recovery_temps(parent, &path, &lock);
    let Some(mut state) = load_recovery_locked(&path, ctx, &lock, None, key_cache.as_deref_mut())?
    else {
        return Ok(0);
    };

    let mut observed_by_id: HashMap<&str, (u64, Option<u64>, Option<u64>)> =
        HashMap::with_capacity(observed.len());
    for (id, exp, exp_in, dar) in observed {
        observed_by_id
            .entry(id.as_str())
            .and_modify(|(cur_exp, cur_exp_in, cur_dar)| {
                *cur_exp = match (*cur_exp, *exp) {
                    (0, b) => b,
                    (a, 0) => a,
                    (a, b) => a.min(b),
                };
                *cur_exp_in = match (*cur_exp_in, *exp_in) {
                    (Some(a), Some(b)) => Some(a.min(b)),
                    (None, Some(b)) => Some(b),
                    (Some(a), None) => Some(a),
                    (None, None) => None,
                };
                *cur_dar = match (*cur_dar, *dar) {
                    (Some(0), _) | (_, Some(0)) => Some(0),
                    (Some(a), Some(b)) => Some(a.min(b)),
                    (None, Some(b)) => Some(b),
                    (Some(a), None) => Some(a),
                    (None, None) => None,
                };
            })
            .or_insert((*exp, *exp_in, *dar));
    }

    let mut updated = 0usize;
    for entry in &mut state.mls_entries {
        let Some(&(obs_exp, obs_exp_in, obs_dar)) = observed_by_id.get(entry.wire.msg_id.as_str())
        else {
            continue;
        };
        let merged_exp = match (entry.wire.expires_at_ms, obs_exp) {
            (0, b) => b,
            (a, 0) => a,
            (a, b) => a.min(b),
        };
        let merged_exp_in = match (entry.wire.expires_in_ms, obs_exp_in) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (None, Some(b)) => Some(b),
            (Some(a), None) => Some(a),
            (None, None) => None,
        };
        let merged_dar = match (entry.wire.delete_after_read_ms, obs_dar) {
            (Some(0), _) | (_, Some(0)) => Some(0),
            (Some(a), Some(b)) => Some(a.min(b)),
            (None, Some(b)) => Some(b),
            (Some(a), None) => Some(a),
            (None, None) => None,
        };
        if merged_exp != entry.wire.expires_at_ms
            || merged_exp_in != entry.wire.expires_in_ms
            || merged_dar != entry.wire.delete_after_read_ms
        {
            entry.wire.expires_at_ms = merged_exp;
            entry.wire.expires_in_ms = merged_exp_in;
            entry.wire.delete_after_read_ms = merged_dar;
            updated += 1;
        }
    }

    let before_entries = state.entries.len();
    let before_mls = state.mls_entries.len();
    let before_fps = state.suppressed_mls_fingerprints.len();
    state.entries.retain(|e| {
        ctx.now_ms <= inbox_entry_effective_retain_until_ms(e, ctx.now_ms, current_server_now_ms)
    });
    state.mls_entries.retain(|e| {
        ctx.now_ms <= mls_entry_effective_retain_until_ms(e, ctx.now_ms, current_server_now_ms)
    });
    state
        .suppressed_mls_fingerprints
        .retain(|_, r| ctx.now_ms <= r.expires_at_ms && !r.rule_hashes_hex.is_empty());
    let pruned_any = state.entries.len() != before_entries
        || state.mls_entries.len() != before_mls
        || state.suppressed_mls_fingerprints.len() != before_fps;

    if updated == 0 && !pruned_any {
        return Ok(0);
    }
    if state.is_empty_for_unlink() {
        remove_empty_recovery_locked(&path, parent)?;
    } else {
        save_recovery_locked(&path, ctx.passphrase, &mut state, &lock, key_cache)?;
    }
    Ok(updated)
}

/// Convenience wrapper for loading non-expired suppressed inbox envelopes for `lane`
/// (optionally strictly after `since_event_raw`).
pub fn load_recovered_inbox_items_for_lane(
    ctx: &InboxRecoveryContext<'_>,
    lane: &str,
    since_event_raw: Option<u64>,
) -> Result<Vec<RecoveredSuppressedInboxItem>, CliError> {
    let since_owned = since_event_raw.map(|raw| format_typed_id(IdKind::Event, raw));
    preflight_inbox_recovery(ctx, lane, since_owned.as_deref(), true, false)
        .map(|p| p.recovered_for_lane)
}

/// Read-only, ownership-verified loader returning live burned-on-read (`burned_on_read == Some(true)`)
/// MLS inbox envelopes retained in `inbox-filtered-recovery.enc` (optionally scoped to one canonical
/// `channel_id`), releasing the recovery lock immediately before returning.
///
/// Used by MLS pre-advance materializers and pre-fetch read-budget accounting so a burned DM or
/// group message received via `hgy inbox` before this device adopted the group's first Welcome (or
/// before the group existed in `mls-state.enc`) is decrypted and protected before later messages or
/// epoch commits retire its MLS key. Returns an empty list when the recovery file is absent,
/// non-regular, or belongs to a different device/origin.
pub(crate) fn load_live_burned_mls_entries_read_only(
    ctx: &InboxRecoveryContext<'_>,
    only_channel: Option<&str>,
) -> Vec<RecoveredSuppressedInboxItem> {
    let (path, lock_path) = resolve_inbox_recovery_paths(ctx.keystore_path);
    match std::fs::symlink_metadata(&path) {
        Ok(m) if m.file_type().is_file() => {}
        _ => return Vec::new(),
    }
    let Ok(lock) = acquire_recovery_lock(&lock_path) else {
        return Vec::new();
    };
    let Ok(Some(state)) = load_recovery_locked(&path, ctx, &lock, None, None) else {
        return Vec::new();
    };
    state
        .entries
        .into_iter()
        .filter(|entry| {
            inbox_entry_retain_until_ms(entry) > ctx.now_ms
                && entry.item.burned_on_read == Some(true)
                && (entry.item.envelope_kind.as_deref() == Some("mls_group")
                    || entry.item.cipher_suite == CipherSuiteId::MlsPqCnsa2Level5
                    || entry
                        .item
                        .device_seals
                        .iter()
                        .any(|s| s.cipher_suite == CipherSuiteId::MlsPqCnsa2Level5))
                && only_channel.is_none_or(|chn| entry.item.context_id.as_deref() == Some(chn))
        })
        .collect()
}

/// Owned variant of [`InboxRecoveryContext`] for moving into blocking worker threads.
pub(crate) struct OwnedInboxRecoveryContext {
    pub(crate) keystore_path: PathBuf,
    pub(crate) passphrase: Zeroizing<Vec<u8>>,
    pub(crate) agent_id: String,
    pub(crate) device_id: String,
    pub(crate) trusted_origin: String,
    pub(crate) now_ms: u64,
}

impl OwnedInboxRecoveryContext {
    pub(crate) fn as_ctx(&self) -> InboxRecoveryContext<'_> {
        InboxRecoveryContext {
            keystore_path: &self.keystore_path,
            passphrase: &self.passphrase,
            agent_id: &self.agent_id,
            device_id: &self.device_id,
            trusted_origin: &self.trusted_origin,
            now_ms: self.now_ms,
        }
    }
}

/// Async variant of [`drain_recovered_mls_messages_cached`] running file I/O and Argon2id off
/// Tokio worker threads while preserving the caller's single [`InboxRecoveryKeyCache`].
pub(crate) async fn drain_recovered_mls_messages_cached_async(
    ctx: OwnedInboxRecoveryContext,
    msg_ids: Vec<String>,
    current_server_now_ms: Option<u64>,
    mut key_cache: Option<InboxRecoveryKeyCache>,
) -> Result<(Result<usize, CliError>, Option<InboxRecoveryKeyCache>), CliError> {
    run_blocking("drain recovered mls messages", move || {
        let res = drain_recovered_mls_messages_cached(
            &ctx.as_ctx(),
            &msg_ids,
            current_server_now_ms,
            key_cache.as_mut(),
        );
        Ok((res, key_cache))
    })
    .await
}

/// Read-only, ownership-verified loader returning all recovered suppressed MLS group/DM entries
/// retained in `inbox-filtered-recovery.enc` without modifying or removing the file on disk.
///
/// Reuses an optional caller [`InboxRecoveryKeyCache`] so multi-group scans decrypt the recovery
/// file once per invocation while leaving disk state untouched. Callers apply
/// [`mls_entry_effective_retain_until_ms`] with their local/server timestamps to filter expired rows.
pub(crate) fn load_all_recovered_mls_entries_read_only(
    ctx: &InboxRecoveryContext<'_>,
    key_cache: Option<&mut InboxRecoveryKeyCache>,
) -> Result<Vec<RecoveredSuppressedMlsMessage>, CliError> {
    load_all_recovered_mls_entries_read_only_within(ctx, key_cache, INBOX_RECOVERY_LOCK_TIMEOUT)
}

fn load_all_recovered_mls_entries_read_only_within(
    ctx: &InboxRecoveryContext<'_>,
    key_cache: Option<&mut InboxRecoveryKeyCache>,
    max_wait: Duration,
) -> Result<Vec<RecoveredSuppressedMlsMessage>, CliError> {
    let (path, lock_path) = resolve_inbox_recovery_paths(ctx.keystore_path);
    match std::fs::symlink_metadata(&path) {
        Ok(m) if m.file_type().is_file() => {}
        Ok(_) => {
            return Err(CliError::local(
                ErrorCode::InvalidInput,
                format!(
                    "refusing non-regular inbox-recovery file {}",
                    path.display()
                ),
            ));
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(err) => {
            return Err(CliError::local(
                ErrorCode::InternalError,
                format!("stat inbox-recovery {}: {err}", path.display()),
            ));
        }
    }
    let lock = acquire_recovery_lock_within(&lock_path, max_wait)?;
    let Some(state) = load_recovery_locked(&path, ctx, &lock, None, key_cache)? else {
        return Ok(Vec::new());
    };
    Ok(state.mls_entries)
}

/// Async variant of [`load_all_recovered_mls_entries_read_only`] bounded by `max_wait` (capped at
/// [`INBOX_RECOVERY_LOCK_TIMEOUT`]), running off Tokio worker threads while preserving the single
/// [`InboxRecoveryKeyCache`].
pub(crate) async fn load_all_recovered_mls_entries_read_only_async(
    ctx: OwnedInboxRecoveryContext,
    mut key_cache: Option<InboxRecoveryKeyCache>,
    max_wait: Option<Duration>,
) -> Result<
    (
        Result<Vec<RecoveredSuppressedMlsMessage>, CliError>,
        Option<InboxRecoveryKeyCache>,
    ),
    CliError,
> {
    let wait = max_wait.unwrap_or(INBOX_RECOVERY_LOCK_TIMEOUT);
    run_blocking("load recovered mls entries", move || {
        let res = load_all_recovered_mls_entries_read_only_within(
            &ctx.as_ctx(),
            key_cache.as_mut(),
            wait,
        );
        Ok((res, key_cache))
    })
    .await
}

fn to_owned_recovery_ctx(ctx: &InboxRecoveryContext<'_>) -> OwnedInboxRecoveryContext {
    OwnedInboxRecoveryContext {
        keystore_path: ctx.keystore_path.to_path_buf(),
        passphrase: Zeroizing::new(ctx.passphrase.to_vec()),
        agent_id: ctx.agent_id.to_string(),
        device_id: ctx.device_id.to_string(),
        trusted_origin: ctx.trusted_origin.to_string(),
        now_ms: ctx.now_ms,
    }
}

/// Async variant of [`preflight_inbox_recovery_cached`] running file I/O and Argon2id off Tokio
/// worker threads while preserving the caller's single [`InboxRecoveryKeyCache`].
pub(crate) async fn preflight_inbox_recovery_cached_async(
    ctx: &InboxRecoveryContext<'_>,
    lane: &str,
    since_cursor: Option<&str>,
    load_items: bool,
    require_write_capacity: bool,
    key_cache: Option<&mut InboxRecoveryKeyCache>,
) -> Result<InboxRecoveryPreflight, CliError> {
    let owned = to_owned_recovery_ctx(ctx);
    let lane = lane.to_string();
    let since_cursor = since_cursor.map(str::to_string);
    crate::blocking_io::run_blocking_with_cache(
        "preflight inbox recovery",
        key_cache,
        |err| err,
        move |cache| {
            preflight_inbox_recovery_cached(
                &owned.as_ctx(),
                &lane,
                since_cursor.as_deref(),
                load_items,
                require_write_capacity,
                cache,
            )
        },
    )
    .await
}

/// Async variant of [`save_suppressed_inbox_items_with_cursors_cached`] running off Tokio worker
/// threads while preserving the caller's single [`InboxRecoveryKeyCache`].
pub(crate) async fn save_suppressed_inbox_items_with_cursors_cached_async(
    ctx: &InboxRecoveryContext<'_>,
    suppressed: &[(SealedInboxItemDto, String, Vec<String>)],
    server_now_ms: Option<u64>,
    key_cache: Option<&mut InboxRecoveryKeyCache>,
) -> Result<SaveRecoveryOutcome, CliError> {
    let owned = to_owned_recovery_ctx(ctx);
    let suppressed = suppressed.to_vec();
    crate::blocking_io::run_blocking_with_cache(
        "save suppressed inbox items",
        key_cache,
        |err| err,
        move |cache| {
            save_suppressed_inbox_items_with_cursors_cached(
                &owned.as_ctx(),
                &suppressed,
                server_now_ms,
                cache,
            )
        },
    )
    .await
}

/// Async variant of [`save_suppressed_inbox_items_with_mls_fingerprints_cached`] running off Tokio
/// worker threads while preserving the caller's single [`InboxRecoveryKeyCache`].
pub(crate) async fn save_suppressed_inbox_items_with_mls_fingerprints_cached_async(
    ctx: &InboxRecoveryContext<'_>,
    suppressed: &[(SealedInboxItemDto, String, Vec<String>)],
    suppressed_mls_fingerprints: &[(String, SuppressedMlsFingerprintRecord)],
    server_now_ms: Option<u64>,
    key_cache: Option<&mut InboxRecoveryKeyCache>,
) -> Result<SaveRecoveryOutcome, CliError> {
    let owned = to_owned_recovery_ctx(ctx);
    let suppressed = suppressed.to_vec();
    let suppressed_mls_fingerprints = suppressed_mls_fingerprints.to_vec();
    crate::blocking_io::run_blocking_with_cache(
        "save suppressed inbox items with mls fingerprints",
        key_cache,
        |err| err,
        move |cache| {
            save_suppressed_inbox_items_with_mls_fingerprints_cached(
                &owned.as_ctx(),
                &suppressed,
                &suppressed_mls_fingerprints,
                server_now_ms,
                cache,
            )
        },
    )
    .await
}

/// Async variant of [`tighten_existing_recovered_inbox_deadlines_cached`] running off Tokio worker
/// threads while preserving the caller's single [`InboxRecoveryKeyCache`].
pub(crate) async fn tighten_existing_recovered_inbox_deadlines_cached_async(
    ctx: &InboxRecoveryContext<'_>,
    observed: &[(String, Option<bool>, u64)],
    current_server_now_ms: Option<u64>,
    key_cache: Option<&mut InboxRecoveryKeyCache>,
) -> Result<usize, CliError> {
    let owned = to_owned_recovery_ctx(ctx);
    let observed = observed.to_vec();
    crate::blocking_io::run_blocking_with_cache(
        "tighten recovered inbox deadlines",
        key_cache,
        |err| err,
        move |cache| {
            tighten_existing_recovered_inbox_deadlines_cached(
                &owned.as_ctx(),
                &observed,
                current_server_now_ms,
                cache,
            )
        },
    )
    .await
}

/// Async variant of [`save_suppressed_following_entries`] running lock acquisition, file I/O, and
/// Argon2id encryption off Tokio worker threads.
pub(crate) async fn save_suppressed_following_entries_async(
    ctx: &InboxRecoveryContext<'_>,
    incoming: &[SuppressedFollowingEntry],
) -> Result<usize, CliError> {
    if incoming.is_empty() {
        return Ok(0);
    }
    let owned = to_owned_recovery_ctx(ctx);
    let incoming = incoming.to_vec();
    run_blocking("save suppressed following entries", move || {
        save_suppressed_following_entries(&owned.as_ctx(), &incoming)
    })
    .await
}

/// Rotate or remove a prior device's encrypted inbox recovery file during in-place
/// `hgy device recover`, strictly verifying `(old_agent_id, old_device_id, old_origin)` ownership
/// under the sibling advisory lock before moving or deleting anything. Never touches foreign
/// devices' files.
pub fn rotate_inbox_recovery_for_device_recovery(
    keystore_path: &Path,
    old_passphrase: &[u8],
    old_agent_id: &str,
    old_device_id: &str,
    old_origin: &str,
    now_ms: u64,
) -> Result<InboxRecoveryRotationOutcome, CliError> {
    let (path, lock_path) = resolve_inbox_recovery_paths(keystore_path);
    prune_expired_recovery_backups(&path, now_ms);
    match std::fs::symlink_metadata(&path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Ok(InboxRecoveryRotationOutcome::NotPresent);
        }
        Ok(m) if m.file_type().is_symlink() || !m.file_type().is_file() => {
            return Ok(InboxRecoveryRotationOutcome::LeftUntouchedForeign {
                reason: "path is not a regular file".to_string(),
            });
        }
        Ok(_) => {}
        Err(e) => {
            return Err(CliError::local(
                ErrorCode::InternalError,
                format!("stat inbox-recovery {}: {e}", path.display()),
            ));
        }
    }

    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let lock = acquire_recovery_lock(&lock_path)?;
    prune_orphan_recovery_temps(parent, &path, &lock);
    let old_ctx = InboxRecoveryContext {
        keystore_path,
        passphrase: old_passphrase,
        agent_id: old_agent_id,
        device_id: old_device_id,
        trusted_origin: old_origin,
        now_ms,
    };
    let mut rot_key_cache = InboxRecoveryKeyCache::default();
    let mut state =
        match load_recovery_locked(&path, &old_ctx, &lock, None, Some(&mut rot_key_cache)) {
            Ok(Some(st)) => st,
            Ok(None) => return Ok(InboxRecoveryRotationOutcome::NotPresent),
            Err(e)
                if matches!(
                    e.body.code,
                    ErrorCode::Forbidden | ErrorCode::InvalidInput | ErrorCode::PayloadTooLarge
                ) =>
            {
                return Ok(InboxRecoveryRotationOutcome::LeftUntouchedForeign {
                    reason: e.body.message,
                });
            }
            Err(e) => return Err(e),
        };

    let metrics = prune_and_bound(&mut state, now_ms);
    if state.entries.is_empty() && state.mls_entries.is_empty() {
        std::fs::remove_file(&path).map_err(|e| {
            CliError::local(
                ErrorCode::InternalError,
                format!(
                    "remove expired prior-device inbox-recovery {}: {e}",
                    path.display()
                ),
            )
        })?;
        sync_parent_dir(parent);
        return Ok(InboxRecoveryRotationOutcome::RemovedExpired);
    }

    let max_retain_until_ms = state
        .entries
        .iter()
        .map(inbox_entry_retain_until_ms)
        .chain(state.mls_entries.iter().map(mls_entry_retain_until_ms))
        .max()
        .unwrap_or(now_ms)
        .min(now_ms.saturating_add(INBOX_RECOVERY_TTL_MS));
    let rand_suffix = random_bytes::<4>()
        .map_err(|e| CliError::local(ErrorCode::InternalError, e.to_string()))?;
    let mut hex = String::with_capacity(8);
    for b in rand_suffix {
        use std::fmt::Write as _;
        let _ = write!(&mut hex, "{b:02x}");
    }
    let file_name = path
        .file_name()
        .and_then(OsStr::to_str)
        .unwrap_or("inbox-filtered-recovery.enc");
    let backup_path = parent.join(format!(
        "{file_name}.pre-recovery-{old_device_id}-exp{max_retain_until_ms}-{hex}.bak"
    ));
    if metrics.changed {
        // Re-seal only live entries into the aside backup so already-expired entries are scrubbed
        // immediately rather than carried forward inside the rotated `.bak` file.
        save_recovery_locked(
            &backup_path,
            old_passphrase,
            &mut state,
            &lock,
            Some(&mut rot_key_cache),
        )?;
        std::fs::remove_file(&path).map_err(|e| {
            CliError::local(
                ErrorCode::InternalError,
                format!(
                    "remove rotated prior-device inbox-recovery {}: {e}",
                    path.display()
                ),
            )
        })?;
    } else {
        std::fs::rename(&path, &backup_path).map_err(|e| {
            CliError::local(
                ErrorCode::InternalError,
                format!(
                    "rotate prior-device inbox-recovery {} -> {}: {e}",
                    path.display(),
                    backup_path.display()
                ),
            )
        })?;
    }
    sync_parent_dir(parent);
    Ok(InboxRecoveryRotationOutcome::Rotated { backup_path })
}

/// Under `.bba-inbox-filtered-recovery.lock`, verify that the keystore's sibling encrypted
/// recovery file belongs strictly to `(expected_agent_id, expected_device_id, expected_origin)`
/// before unlinking it during `hgy account delete --wipe-local`. Foreign, un-decryptable, or
/// non-regular files are left untouched (`SkippedForeign`).
pub fn wipe_inbox_recovery_if_owned(
    keystore_path: &Path,
    passphrase: &[u8],
    expected_agent_id: &str,
    expected_device_id: &str,
    expected_origin: &str,
    now_ms: u64,
) -> Result<(PathBuf, crate::mls_state::LocalFileWipeOutcome), CliError> {
    use crate::mls_state::LocalFileWipeOutcome;
    let (path, lock_path) = resolve_inbox_recovery_paths(keystore_path);
    match std::fs::symlink_metadata(&path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Ok((path, LocalFileWipeOutcome::NotPresent));
        }
        Ok(m) if m.file_type().is_symlink() || !m.file_type().is_file() => {
            return Ok((path, LocalFileWipeOutcome::SkippedForeign));
        }
        Ok(_) => {}
        Err(e) => {
            return Err(CliError::local(
                ErrorCode::InternalError,
                format!("stat inbox-recovery {}: {e}", path.display()),
            ));
        }
    }
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let lock = acquire_recovery_lock(&lock_path)?;
    let ctx = InboxRecoveryContext {
        keystore_path,
        passphrase,
        agent_id: expected_agent_id,
        device_id: expected_device_id,
        trusted_origin: expected_origin,
        now_ms,
    };
    let mut key_cache = InboxRecoveryKeyCache::default();
    match load_recovery_locked(&path, &ctx, &lock, None, Some(&mut key_cache)) {
        Ok(Some(_)) => {
            std::fs::remove_file(&path).map_err(|e| {
                CliError::local(
                    ErrorCode::InternalError,
                    format!("remove owned inbox-recovery {}: {e}", path.display()),
                )
            })?;
            sync_parent_dir(parent);
            Ok((path, LocalFileWipeOutcome::Removed))
        }
        Ok(None) => Ok((path, LocalFileWipeOutcome::NotPresent)),
        Err(e)
            if matches!(
                e.body.code,
                ErrorCode::Unauthorized
                    | ErrorCode::Forbidden
                    | ErrorCode::InvalidInput
                    | ErrorCode::PayloadTooLarge
            ) =>
        {
            Ok((path, LocalFileWipeOutcome::SkippedForeign))
        }
        Err(e) => Err(e),
    }
}

/// Persist metadata-only suppressed `following` entries into the bounded local encrypted recovery
/// file (`inbox-filtered-recovery.enc`) so hidden muted posts are never silently dropped without a
/// local trace (`docs/design/02-following-and-mentions.md` §6). Strictly subordinate to Tier-1
/// irreplaceable inbox/MLS entries and never modifies or displaces them.
pub fn save_suppressed_following_entries(
    ctx: &InboxRecoveryContext<'_>,
    incoming: &[SuppressedFollowingEntry],
) -> Result<usize, CliError> {
    if incoming.is_empty() {
        return Ok(0);
    }
    let (path, lock_path) = resolve_inbox_recovery_paths(ctx.keystore_path);
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    prune_expired_recovery_backups(&path, ctx.now_ms);
    let lock = acquire_recovery_lock(&lock_path)?;
    prune_orphan_recovery_temps(parent, &path, &lock);
    let mut key_cache = InboxRecoveryKeyCache::default();
    let loaded = load_recovery_locked(&path, ctx, &lock, None, Some(&mut key_cache))?;
    let mut state = loaded.unwrap_or_else(|| LocalInboxRecoveryV1 {
        schema_version: INBOX_RECOVERY_SCHEMA_VERSION,
        agent_id: ctx.agent_id.to_string(),
        device_id: ctx.device_id.to_string(),
        trusted_origin: ctx.trusted_origin.to_string(),
        entries: Vec::new(),
        mls_entries: Vec::new(),
        suppressed_mls_fingerprints: std::collections::BTreeMap::new(),
        suppressed_following_entries: Vec::new(),
    });
    state
        .suppressed_following_entries
        .extend_from_slice(incoming);
    let _ = prune_and_bound(&mut state, ctx.now_ms);
    let retained = state.suppressed_following_entries.len();
    if state.is_empty_for_unlink() {
        let _ = std::fs::remove_file(&path);
        return Ok(0);
    }
    save_recovery_locked(
        &path,
        ctx.passphrase,
        &mut state,
        &lock,
        Some(&mut key_cache),
    )?;
    Ok(retained)
}

/// Read live (non-expired) suppressed `following` entries recorded in the local encrypted recovery
/// file without modifying disk state.
pub fn read_suppressed_following_entries(
    ctx: &InboxRecoveryContext<'_>,
) -> Result<Vec<SuppressedFollowingEntry>, CliError> {
    let (path, lock_path) = resolve_inbox_recovery_paths(ctx.keystore_path);
    if !path.exists() {
        return Ok(Vec::new());
    }
    let lock = acquire_recovery_lock(&lock_path)?;
    let mut key_cache = InboxRecoveryKeyCache::default();
    let Some(mut state) = load_recovery_locked(&path, ctx, &lock, None, Some(&mut key_cache))?
    else {
        return Ok(Vec::new());
    };
    let _ = prune_and_bound(&mut state, ctx.now_ms);
    Ok(state.suppressed_following_entries)
}
