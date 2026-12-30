//! On-disk schema types, bounds, and zeroizing containers for `mls-state.enc` (`schema_version = 2`)
//! and encrypted per-group MLS files under `<mls-state-filename>.groups/<canonical_device_id>/`.

use super::remembered_keys::KeyHash;
use bba_crypto::{PersistedWelcomeReceipt, living_doc_head_digest_sha384};
use bba_proto::{
    EncryptedGroupMessageViewDto, ErrorCode, IdKind, b64_decode, format_typed_id, parse_typed_id,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;
use std::time::Duration;
use zeroize::Zeroize as _;

/// Current on-disk schema version of `mls-state.enc` (`LocalMlsStateV2`).
///
/// Version 2 stores a random 32-byte `external_store_key` and monotonic `group_index_generation`
/// inside `mls-state.enc` while moving per-group OpenMLS ratchet trees, per-message secret-tree
/// overlays, device group indexes, and staged commit replay payloads into encrypted per-group
/// binary containers under `<mls-state-filename>.groups/<canonical_device_id>/`.
pub const MLS_STATE_SCHEMA_VERSION: u16 = 2;

/// Schema version of all encrypted external per-group store containers (`index.enc`, `<grp>.enc`,
/// `<grp>.secrets.enc`, `<grp>.pending.enc`, `<grp>.reset.enc`).
pub const EXTERNAL_GROUP_STORE_SCHEMA_VERSION: u16 = 1;

/// Hard file size ceiling for `~/.hgy/mls-state.enc` (64 MiB).
pub const MAX_MLS_STATE_FILE_BYTES: u64 = 64 * 1024 * 1024;
/// Normal non-emergency budget for `mls-state.enc` (63 MiB), reserving 1 MiB for emergency
/// `remove-member` / `evict-pending` commit header persistence.
pub const NORMAL_MLS_STATE_FILE_BYTES: u64 = 63 * 1024 * 1024;

/// Hard file size ceiling for `<mls-state>.groups/<dev_id>/index.enc` (16 MiB).
pub const MAX_GROUP_INDEX_FILE_BYTES: u64 = 16 * 1024 * 1024;
/// Hard file size ceiling for `<mls-state>.groups/<dev_id>/<grp_id>.enc` (48 MiB).
pub const MAX_GROUP_STATE_FILE_BYTES: u64 = 48 * 1024 * 1024;
/// Hard file size ceiling for `<mls-state>.groups/<dev_id>/<grp_id>.secrets.enc` (4 MiB).
pub const MAX_GROUP_SECRETS_FILE_BYTES: u64 = 4 * 1024 * 1024;
/// Hard file size ceiling for `<mls-state>.groups/<dev_id>/<grp_id>.pending.enc` (48 MiB).
pub const MAX_GROUP_PENDING_COMMIT_FILE_BYTES: u64 = 48 * 1024 * 1024;
/// Hard file size ceiling for `<mls-state>.groups/<dev_id>/<grp_id>.reset.enc` (48 MiB).
pub const MAX_GROUP_RESET_FILE_BYTES: u64 = 48 * 1024 * 1024;
/// Hard file size ceiling for `<mls-state>.groups/<dev_id>/<grp_id>.announce.enc` (1 MiB).
pub const MAX_GROUP_ANNOUNCE_FILE_BYTES: u64 = 1024 * 1024;
/// Hard file size ceiling for `<mls-state>.groups/<dev_id>/<grp_id>.name.enc` (16 KiB).
pub const MAX_GROUP_NAME_FILE_BYTES: u64 = 16 * 1024;
/// Hard file size ceiling for `<mls-state>.groups/<dev_id>/<grp_id>.statements.enc` (256 KiB).
pub const MAX_GROUP_STATEMENTS_FILE_BYTES: u64 = 256 * 1024;
/// Hard file size ceiling for `<mls-state>.groups/<dev_id>/<grp_id>.log-outbox.enc` (2 MiB,
/// accommodating up to 200 merged waiting entries at up to 4 KiB each).
pub const MAX_GROUP_LOG_OUTBOX_FILE_BYTES: u64 = 2 * 1024 * 1024;
/// Maximum number of waiting entries accepted by `hgy group log add` for one group's log outbox.
pub const MAX_GROUP_LOG_OUTBOX_ENTRIES: usize = 100;
/// Maximum number of waiting entries permitted in a single `<grp_id>.log-outbox.enc` file after
/// merging a bundled outbox with locally queued entries during `hgy bundle unpack` (up to 100 from
/// the bundle plus up to 100 queued locally; `group log add` remains refused until fewer than
/// `MAX_GROUP_LOG_OUTBOX_ENTRIES` wait).
pub const MAX_GROUP_LOG_OUTBOX_MERGED_ENTRIES: usize = 200;
/// Hard UTF-8 byte ceiling for a single queued group-log entry (matches
/// `bba_proto::GROUP_LOG_MAX_TEXT_BYTES = 4,000` bytes at the largest 1,000-character limit).
pub const MAX_GROUP_LOG_OUTBOX_ENTRY_BYTES: usize = bba_proto::GROUP_LOG_MAX_TEXT_BYTES;
/// Hard file size ceiling for `<mls-state>.groups/<dev_id>/feed-pins.enc` (256 KiB).
pub const MAX_FEED_PINS_FILE_BYTES: u64 = 256 * 1024;
/// Hard file size ceiling for `<mls-state>.groups/<dev_id>/dm-openings.enc` (256 KiB).
pub const MAX_DM_OPENINGS_FILE_BYTES: u64 = 256 * 1024;
/// Maximum number of locally read cold DM openings retained in `dm-openings.enc`.
pub const MAX_DM_OPENINGS_READ: usize = 2_048;
/// Hard file size ceiling for `<mls-state>.groups/<dev_id>/foreground-reads.enc` (256 KiB).
pub const MAX_FOREGROUND_READS_FILE_BYTES: u64 = 256 * 1024;
/// Maximum number of groups/DM backing groups tracked in `foreground-reads.enc`.
pub const MAX_FOREGROUND_READ_GROUPS: usize = 2_048;
/// Hard file size ceiling for `<mls-state>.groups/<dev_id>/bundle-claim.enc` (256 KiB).
pub const MAX_BUNDLE_CLAIM_FILE_BYTES: u64 = 256 * 1024;
/// Schema version of `<mls-state>.groups/<dev_id>/bundle-claim.enc`.
pub const BUNDLE_CLAIM_SCHEMA_VERSION: u16 = 1;
/// Durable restore-in-progress journal filename in `HGY_HOME` created before `hgy bundle unpack`
/// publishes any file and removed last after all directory fsyncs complete.
pub const BUNDLE_UNPACK_IN_PROGRESS_FILENAME: &str = ".bba-bundle-unpack.in-progress";
/// State bundle container format version (`HGSTBN01`).
pub const BUNDLE_FORMAT_VERSION_V1: u16 = 1;
/// Uncompressed raw Postcard payload marker in `BundlePublicHeaderV1`.
pub const BUNDLE_COMPRESSION_RAW: u8 = 0;
/// Hard file size ceiling for an `HGSTBN01` state bundle file on pack and unpack (256 MiB).
pub const MAX_BUNDLE_FILE_BYTES: u64 = 256 * 1024 * 1024;
/// Soft size warning threshold emitted on stderr during `hgy bundle pack` (64 MiB).
pub const SOFT_BUNDLE_WARN_BYTES: u64 = 64 * 1024 * 1024;
/// Maximum number of entries permitted inside a single `BundlePayloadV1`.
pub const MAX_BUNDLE_ENTRIES: usize = 4_096;
/// Inclusive range of sealed-payload `BundleSlotV1` wire tags reserved for future optional unit
/// companion slots (`varint(tag) || varint(bytes_len) || bytes`). Readers that do not recognize a
/// tag in this range validate its framing, reject duplicates, skip writing it, and emit a warning;
/// unknown tags `>= 128` are required/non-skippable and fail closed as `bundle_corrupt`.
pub const BUNDLE_OPTIONAL_UNKNOWN_SLOT_TAG_MIN: u32 = 10;
pub const BUNDLE_OPTIONAL_UNKNOWN_SLOT_TAG_MAX: u32 = 127;
/// Most cached messages `hgy feed read` keeps pinned on a device at once, and their payload
/// bytes: well under the message cache's 512 messages and 4 MiB, so ingestion always has room.
pub const MAX_FEED_CACHE_PINS: usize = 64;
pub const MAX_FEED_CACHE_PINNED_BYTES: usize = 1024 * 1024;

/// What one attempt to pin a cached message for a feed source found
/// ([`LocalMlsStateV2::try_pin_cached_for_feed`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FeedPinAttempt {
    /// The source had it pinned already: showing it takes no new pin.
    AlreadyPinned,
    /// Pinned now.
    Pinned,
    /// The device's pin caps are full: not pinned, so not shown.
    Refused,
    /// The message is not in the cache.
    NotCached,
}
/// Hard file size ceiling for `<mls-state>.groups/<dev_id>/core-tx.enc` (64 MiB).
pub const MAX_CORE_TX_FILE_BYTES: u64 = MAX_MLS_STATE_FILE_BYTES;

/// Fixed 8-byte binary container magics for `<mls-state>.groups/<dev_id>/*`.
pub const MAGIC_GROUP_INDEX_V1: &[u8; 8] = b"BBAGIX01";
pub const MAGIC_GROUP_STATE_V1: &[u8; 8] = b"BBAGRP01";
pub const MAGIC_GROUP_SECRETS_V1: &[u8; 8] = b"BBAMSC01";
pub const MAGIC_GROUP_PENDING_COMMIT_V1: &[u8; 8] = b"BBAPCM01";
pub const MAGIC_GROUP_RESET_V1: &[u8; 8] = b"BBARST01";
pub const MAGIC_CORE_TX_V1: &[u8; 8] = b"BBACOR01";
pub const MAGIC_GROUP_ANNOUNCE_V1: &[u8; 8] = b"BBAANN01";
pub const MAGIC_FEED_PINS_V1: &[u8; 8] = b"BBAFPN01";
pub const MAGIC_DM_OPENINGS_V1: &[u8; 8] = b"BBADMO01";
pub const MAGIC_FOREGROUND_READS_V1: &[u8; 8] = b"BBAFGR01";
pub const MAGIC_GROUP_NAME_V1: &[u8; 8] = b"BBAGNM01";
pub const MAGIC_GROUP_STATEMENTS_V1: &[u8; 8] = b"BBAGST01";
pub const MAGIC_GROUP_LOG_OUTBOX_V1: &[u8; 8] = b"BBAGLO01";
pub const MAGIC_BUNDLE_CLAIM_V1: &[u8; 8] = b"BBABCL01";

/// Domain-separated RFC 5869 HKDF-SHA-384 salts for `<mls-state>.groups/<dev_id>/*`.
pub const HKDF_SALT_GROUP_INDEX_V1: &[u8] = b"bba-mls-group-index-hkdf-v1";
pub const HKDF_SALT_GROUP_STATE_V1: &[u8] = b"bba-mls-group-hkdf-v1";
pub const HKDF_SALT_GROUP_SECRETS_V1: &[u8] = b"bba-mls-secrets-hkdf-v1";
pub const HKDF_SALT_GROUP_PENDING_COMMIT_V1: &[u8] = b"bba-mls-pending-commit-hkdf-v1";
pub const HKDF_SALT_GROUP_RESET_V1: &[u8] = b"bba-mls-reset-staging-hkdf-v1";
pub const HKDF_SALT_CORE_TX_V1: &[u8] = b"bba-mls-core-tx-hkdf-v1";
pub const HKDF_SALT_GROUP_ANNOUNCE_V1: &[u8] = b"bba-mls-announce-hkdf-v1";
pub const HKDF_SALT_FEED_PINS_V1: &[u8] = b"bba-mls-feed-pins-hkdf-v1";
pub const HKDF_SALT_DM_OPENINGS_V1: &[u8] = b"bba-mls-dm-openings-hkdf-v1";
pub const HKDF_SALT_FOREGROUND_READS_V1: &[u8] = b"bba-mls-foreground-reads-hkdf-v1";
pub const HKDF_SALT_GROUP_NAME_V1: &[u8] = b"bba-mls-group-name-hkdf-v1";
pub const HKDF_SALT_GROUP_STATEMENTS_V1: &[u8] = b"bba-mls-group-statements-hkdf-v1";
pub const HKDF_SALT_GROUP_LOG_OUTBOX_V1: &[u8] = b"bba-mls-group-log-outbox-hkdf-v1";
pub const HKDF_SALT_BUNDLE_CLAIM_V1: &[u8] = b"bba-mls-bundle-claim-hkdf-v1";

/// Maximum wall-clock wait acquiring the sibling `.bba-mls-state.lock` advisory OS lock.
/// Exceeds `DEFAULT_REQUEST_TIMEOUT` (15 s) by 5 s so a single stalled HTTP request by another
/// `hgy` process never causes a waiting command (such as `hgy group log add`) to fail with
/// `CONFLICT` before the holder's own timeout releases the lock.
pub const MLS_STATE_LOCK_TIMEOUT: Duration = Duration::from_secs(20);

/// Maximum distinct living docs cached per channel in the local Living Doc rollback cache
/// (matching the server's 64-doc-per-channel limit so one channel's small docs never exhaust
/// another channel's slot budget).
pub const MAX_LOCAL_DOC_DOCS: usize = 64;

/// Reason why a protected local Living Doc snapshot or policy write could not fit within cache
/// bounds without evicting an already-protected entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DocCacheOverflowReason {
    /// Adding the entry would exceed `MAX_LOCAL_DOC_DOCS` (64) protected entries in its channel.
    PerChannelDocLimit,
    /// Adding the entry would exceed `MAX_LOCAL_DOC_TOTAL_BYTES` (12 MiB) aggregate across all
    /// protected entries.
    TotalByteLimit,
}

/// Maximum cached historical versions per Living Doc.
pub const MAX_LOCAL_SNAPSHOTS_PER_DOC: usize = 10;

/// Maximum total UTF-8 bytes across all cached Living Doc snapshots and policies (12 MiB —
/// budgeted jointly with `MAX_PENDING_UNDECRYPTED_TOTAL_BYTES` (24 MiB) so the non-evictable
/// floor (`36 MiB` plaintext) leaves ample headroom under the `63 MiB` normal (`64 MiB` emergency)
/// Base64-sealed JSON ceiling for pending scheduled-DM envelopes and metadata once disposable
/// caches (`4 MiB` topic snapshots, `4 MiB` cached messages, priority-0 pending rows, and up to
/// `~10 MiB` of refetchable `cached_device_keys`) are batch-evicted before sealing).
pub const MAX_LOCAL_DOC_TOTAL_BYTES: usize = 12 * 1024 * 1024;

/// Maximum cached decrypted application messages retained locally for idempotent re-reads
/// and `reply_to.excerpt` verification (never caching burn-on-read `delete_after_read_ms = 0`).
pub const MAX_CACHED_MLS_MESSAGES: usize = 512;
/// Maximum aggregate payload bytes across cached decrypted application messages (4 MiB).
pub const MAX_CACHED_MLS_MESSAGE_BYTES: usize = 4 * 1024 * 1024;
/// Maximum persisted idempotent scheduled-DM request envelopes retained locally for safe
/// byte-identical CLI retries after ambiguous transport errors.
pub const MAX_PENDING_SCHEDULED_DM_REQUESTS: usize = 64;
/// Retention window (24 h, matching the server's idempotency cache TTL) for persisted
/// idempotent scheduled-DM request envelopes.
pub const PENDING_SCHEDULED_DM_TTL_MS: u64 = 24 * 60 * 60 * 1_000;
/// Maximum per-topic same-epoch receive-ratchet snapshots retained locally across channels so
/// filtered `--topic` reads advance past OpenMLS's 1,000-generation forward distance without
/// mutating the live shared receive ratchet or retaining any past-epoch secrets.
pub const MAX_TOPIC_RECEIVE_SNAPSHOTS: usize = 64;
/// Hard aggregate byte ceiling across all persisted per-topic receive-ratchet snapshots (4 MiB),
/// ensuring disposable topic checkpoints can never push `mls-state.enc` past its 64 MiB limit.
pub const MAX_TOPIC_RECEIVE_SNAPSHOTS_TOTAL_BYTES: usize = 4 * 1024 * 1024;
/// Maximum retained undecrypted encrypted wire envelopes per channel for local retry after
/// transient sender-key, `/docs`, or `/mls/commits` errors (critical for burn-on-read `dar = 0`
/// messages).
pub const MAX_PENDING_UNDECRYPTED_PER_CHANNEL: usize = 256;
/// Maximum retained undecrypted encrypted wire JSON bytes per single channel (8 MiB — preserves
/// full compatibility with pre-watermark states up to 8 MiB/channel while leaving `4.5 MiB`
/// (> `SERVER_MAX_MESSAGES_PAGE_BYTES`) for `--topic` reads after reserving `3.5 MiB` for
/// unfiltered recovery and preventing one hostile channel from starving others).
pub const MAX_PENDING_UNDECRYPTED_PER_CHANNEL_BYTES: usize = 8 * 1024 * 1024;
/// Maximum aggregate JSON bytes across all retained undecrypted encrypted wire envelopes (24 MiB —
/// `3x` the per-channel ceiling, fitting comfortably with all other caches inside 64 MiB).
pub const MAX_PENDING_UNDECRYPTED_TOTAL_BYTES: usize = 24 * 1024 * 1024;
/// Conservative worst-case serialized JSON size of one `EncryptedGroupMessageViewDto` carrying
/// the maximum server ciphertext (256 KiB raw -> ~350 KiB Base64 + ML-DSA-87 signature + metadata).
pub const WORST_CASE_PENDING_MSG_JSON_BYTES: usize = 384 * 1024;
/// Safe upper bound on one server `GET /messages` JSON page (server caps at 3 MiB JSON; 256 KiB
/// headroom covers per-entry JSON re-serialization overhead).
pub const SERVER_MAX_MESSAGES_PAGE_BYTES: usize = 3 * 1024 * 1024 + 256 * 1024;
/// Slots reserved strictly for unfiltered `hgy group read` / `hgy dm read` recovery so
/// `--topic`-filtered reads (which defer shared epoch advancement) can never fill the channel's
/// pending buffer and block subsequent unfiltered recovery.
pub const TOPIC_READ_RESERVED_SLOTS: usize = 100;
/// Bytes reserved strictly for unfiltered recovery (`3.5 MiB` > `SERVER_MAX_MESSAGES_PAGE_BYTES`)
/// so `--topic`-filtered reads can never exhaust unfiltered recovery byte headroom.
pub const TOPIC_READ_RESERVED_BYTES: usize = 3_584 * 1024;
/// Longest a message whose `[post_decrypt]` hook failed stays in the kept set (90 days, a group
/// message's longest lifetime): it is kept until its own expiry, never on a shorter retry window,
/// because it has not been shown and can never be decrypted again.
pub const MAX_HOOK_DEFERRED_RETAIN_MS: u64 = 90 * 24 * 60 * 60 * 1_000;
/// Local retry retention window (15 min) for transiently undecrypted burn-on-read envelopes and
/// `--topic`-deferred forward-distance envelopes.
pub const PENDING_UNDECRYPTED_RETRY_TTL_MS: u64 = 15 * 60 * 1_000;
/// Maximum `--topic`-deferred OpenMLS `TooDistantInTheFuture` forward-distance pending rows
/// retained per channel (oldest dropped) so forged far-generation rows can never exhaust topic
/// read allowances or retain space for 24 h.
pub const MAX_FORWARD_DISTANCE_PENDING_PER_CHANNEL: usize = 8;
/// Maximum persisted per-Welcome transient failure counters tracked in `mls-state.enc`.
pub const MAX_TRACKED_WELCOME_FAILURES: usize = 256;
/// Consecutive `InvalidInput | Forbidden | Conflict` Welcome sync failures before acknowledging
/// a Welcome as unadoptable so transient DS races retry while poisoned Welcomes stop looping.
pub const WELCOME_TRANSIENT_ACK_THRESHOLD: u8 = 3;
/// Maximum prior channel IDs preserved across an in-place rotating `hgy device recover` for
/// automatic External Commit rejoin on the next `hgy group sync-mls`.
pub const MAX_PENDING_REJOIN_CHANNELS: usize = 512;
/// Maximum per-channel unfiltered read watermarks persisted in `mls-state.enc`.
pub const MAX_UNFILTERED_READ_WATERMARKS: usize = 256;

/// Compute the canonical 48-byte SHA-384 digest binding a Living Doc head or policy snapshot to
/// its exact server-stored `(nonce, ciphertext)` envelope.
#[must_use]
pub fn living_doc_envelope_sha384(nonce: &[u8], ciphertext: &[u8]) -> Vec<u8> {
    living_doc_head_digest_sha384(nonce, ciphertext).to_vec()
}

/// Compute [`living_doc_envelope_sha384`] from Base64 wire `nonce_b64` and `ciphertext_b64`
/// fields, returning `None` if either field fails Base64 decoding.
#[must_use]
pub fn living_doc_envelope_b64_sha384(nonce_b64: &str, ciphertext_b64: &str) -> Option<Vec<u8>> {
    let nonce = b64_decode(nonce_b64).ok()?;
    let ct = b64_decode(ciphertext_b64).ok()?;
    Some(living_doc_envelope_sha384(&nonce, &ct))
}

/// What the keys of the `--latest` pins start with. A feed source's key starts with its `grp_` ID.
const LATEST_PIN_KEY_PREFIX: &str = "latest|";

/// The key in [`LocalMlsStateV2::feed_cache_pins`] for the messages of one group or DM that
/// `--latest` decrypted and did not print.
pub(crate) fn latest_pin_key(channel_id: &str) -> String {
    format!(
        "{LATEST_PIN_KEY_PREFIX}{}",
        canonical_channel_cache_id(channel_id)
    )
}

/// The group a `--latest` pin key belongs to, `None` for a feed source's key.
pub(crate) fn latest_pin_channel(key: &str) -> Option<&str> {
    key.strip_prefix(LATEST_PIN_KEY_PREFIX)
}

/// Normalize a typed `grp_...` ID to canonical Crockford casing for local doc-cache and group-store
/// keying so alternate spellings of the same group ID always share one entry and evict cleanly.
pub(crate) fn canonical_channel_cache_id(channel_id: &str) -> String {
    if let Ok(raw) = parse_typed_id(IdKind::Channel, channel_id) {
        format_typed_id(IdKind::Channel, raw)
    } else {
        channel_id.to_string()
    }
}

/// Structured error produced by local `mls-state.enc` and `.groups/` operations, mapping
/// deterministically to CLI error codes and exit codes (`2` for local device/origin conflict,
/// rollback, or corrupt/unsupported schema file, `3` for wrong passphrase/AEAD failure, `4` for
/// oversized file ceiling, `1` for transient lock/IO error).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MlsStateError {
    pub code: ErrorCode,
    pub message: String,
    pub hint: Option<String>,
    pub retryable: Option<bool>,
    /// The file is not this agent's, or can't be told to be.
    pub(crate) foreign: Option<ForeignState>,
}

/// Whose state a file has that this agent can't use.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ForeignState {
    /// The one of this other agent.
    Of(String),
    /// The passphrase doesn't open it. It is damaged, or another agent's.
    Unreadable,
}

impl std::fmt::Display for MlsStateError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for MlsStateError {}

impl MlsStateError {
    #[must_use]
    pub fn new(code: ErrorCode, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
            hint: None,
            retryable: None,
            foreign: None,
        }
    }

    #[must_use]
    pub(crate) fn about(mut self, foreign: ForeignState) -> Self {
        self.foreign = Some(foreign);
        self
    }

    #[must_use]
    pub fn with_hint(mut self, hint: impl Into<String>) -> Self {
        self.hint = Some(hint.into());
        self
    }

    #[must_use]
    pub fn with_retryable(mut self, retryable: bool) -> Self {
        self.retryable = Some(retryable);
        self
    }
}

/// Cached decrypted Shared Living Markdown Doc snapshot enabling forward-secret cross-epoch
/// admin rollback without retaining historical OpenMLS epoch keys.
///
/// Positional-safe for Postcard encoding (zero `skip_serializing_if`).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LocalDocRollbackSnapshot {
    pub version: u64,
    pub mls_epoch: u64,
    pub body_markdown: String,
    pub saved_at_ms: u64,
    /// Canonical 48-byte SHA-384 digest (`living_doc_head_digest_sha384(nonce, ciphertext)`)
    /// binding this cached plaintext to a specific server ciphertext incarnation. `None` entries
    /// are refused fail-closed by [`Self::matches_envelope_b64`].
    pub ciphertext_sha384: Option<Vec<u8>>,
}

impl LocalDocRollbackSnapshot {
    /// Return `true` ONLY when this snapshot stores a 48-byte `ciphertext_sha384` matching the
    /// live server revision's `(nonce_b64, ciphertext_b64)` envelope.
    #[must_use]
    pub fn matches_envelope_b64(&self, nonce_b64: &str, ciphertext_b64: &str) -> bool {
        let Some(expected) = self.ciphertext_sha384.as_deref() else {
            return false;
        };
        if expected.len() != 48 {
            return false;
        }
        living_doc_envelope_b64_sha384(nonce_b64, ciphertext_b64)
            .is_some_and(|actual| actual.as_slice() == expected)
    }
}

impl Drop for LocalDocRollbackSnapshot {
    fn drop(&mut self) {
        self.body_markdown.zeroize();
    }
}

impl std::fmt::Debug for LocalDocRollbackSnapshot {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LocalDocRollbackSnapshot")
            .field("version", &self.version)
            .field("mls_epoch", &self.mls_epoch)
            .field("body_len", &self.body_markdown.len())
            .field("saved_at_ms", &self.saved_at_ms)
            .field("has_ciphertext_sha384", &self.ciphertext_sha384.is_some())
            .finish()
    }
}

/// Cached decrypted admin `edit_instructions` policy snapshot so member `Add` commits
/// automatically re-wrap active doc policies into `E+1`.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LocalDocPolicySnapshot {
    pub policy_version: u64,
    pub mls_epoch: u64,
    pub body_markdown: String,
    pub saved_at_ms: u64,
    /// Canonical 48-byte SHA-384 digest (`living_doc_head_digest_sha384(nonce, ciphertext)`)
    /// binding this cached policy plaintext to a specific server ciphertext incarnation.
    pub ciphertext_sha384: Option<Vec<u8>>,
}

impl LocalDocPolicySnapshot {
    /// Return `true` ONLY when this policy snapshot stores a 48-byte `ciphertext_sha384` matching
    /// the live server policy's `(nonce_b64, ciphertext_b64)` envelope.
    #[must_use]
    pub fn matches_envelope_b64(&self, nonce_b64: &str, ciphertext_b64: &str) -> bool {
        let Some(expected) = self.ciphertext_sha384.as_deref() else {
            return false;
        };
        if expected.len() != 48 {
            return false;
        }
        living_doc_envelope_b64_sha384(nonce_b64, ciphertext_b64)
            .is_some_and(|actual| actual.as_slice() == expected)
    }
}

impl Drop for LocalDocPolicySnapshot {
    fn drop(&mut self) {
        self.body_markdown.zeroize();
    }
}

impl std::fmt::Debug for LocalDocPolicySnapshot {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LocalDocPolicySnapshot")
            .field("policy_version", &self.policy_version)
            .field("mls_epoch", &self.mls_epoch)
            .field("body_len", &self.body_markdown.len())
            .field("saved_at_ms", &self.saved_at_ms)
            .field("has_ciphertext_sha384", &self.ciphertext_sha384.is_some())
            .finish()
    }
}

/// Persisted current-epoch OpenMLS group state keyed by canonical `grp_...` ID.
#[derive(Clone, Serialize, Deserialize)]
pub struct PersistedMlsGroupState {
    pub group_id: Vec<u8>,
    pub entries: Vec<(Vec<u8>, Vec<u8>)>,
}

impl Drop for PersistedMlsGroupState {
    fn drop(&mut self) {
        for (_, v) in &mut self.entries {
            v.zeroize();
        }
        self.entries.clear();
    }
}

impl PersistedMlsGroupState {
    /// Estimate the serialized byte footprint of this OpenMLS group snapshot for budget control.
    #[must_use]
    pub fn estimated_encoded_bytes(&self) -> usize {
        self.group_id.len().saturating_add(
            self.entries
                .iter()
                .map(|(k, v)| k.len().saturating_add(v.len()).saturating_add(16))
                .sum(),
        )
    }
}

impl std::fmt::Debug for PersistedMlsGroupState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PersistedMlsGroupState")
            .field("group_id_len", &self.group_id.len())
            .field("entry_count", &self.entries.len())
            .finish()
    }
}

/// Cached decrypted MLS application message stored locally so repeated reads never hit
/// OpenMLS `SecretReuseError` or `CannotDecryptOwnMessage` and `reply_to.excerpt` verification
/// works across CLI restarts. Burn-on-read (`delete_after_read_ms = 0`) messages are never cached.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CachedMlsMessage {
    pub channel_id: String,
    pub event_id: String,
    pub sender_agent_id: String,
    pub sender_device_id: Option<String>,
    pub mls_epoch: u64,
    pub created_at_ms: u64,
    pub expires_at_ms: Option<u64>,
    pub raw_payload_bytes: Vec<u8>,
    /// `true` for pre-delivery scheduled DM placeholders cached under `scheduled_id` until
    /// promoted to their delivered `msg_id` on fetch; excluded from feed cache reads.
    /// Positional-safe for Postcard encoding (zero `skip_serializing_if`).
    #[serde(default)]
    pub is_scheduled_placeholder: bool,
}

impl Drop for CachedMlsMessage {
    fn drop(&mut self) {
        self.raw_payload_bytes.zeroize();
    }
}

impl std::fmt::Debug for CachedMlsMessage {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CachedMlsMessage")
            .field("channel_id", &self.channel_id)
            .field("event_id", &self.event_id)
            .field("mls_epoch", &self.mls_epoch)
            .field("payload_len", &self.raw_payload_bytes.len())
            .finish()
    }
}

/// Durable pre-dispatch intent for a staged local MLS commit persisted BEFORE `POST /mls/commit`.
///
/// OpenMLS rejects merging one's own commit via `process_message` once its local pending commit
/// state is cleared. Persisting this compact header inside `mls-state.enc` alongside OpenMLS's
/// pending commit state (`<grp>.enc`) and isolated replay payload (`<grp>.pending.enc`) lets any
/// subsequent retry or CLI invocation reconcile an ambiguous transport error or dropped HTTP
/// response against `GET /v1/groups/{id}/mls/commits`:
/// - If `target_epoch` holds our commit, promote (`merge_pending_commit`) and clear.
/// - If `target_epoch` holds a rival commit, safely clear (`clear_pending_commit`) and catch up.
/// - If `target_epoch` is still empty (in-flight original POST or lost pre-server request), keep
///   staged state intact and safely replay the identical staged commit until `target_epoch` has a
///   definitive outcome.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingLocalMlsCommit {
    pub channel_id: String,
    pub expected_epoch: u64,
    pub target_epoch: u64,
    pub commit_sha384: Vec<u8>,
}

/// Persisted replayable wire payload for a staged local MLS commit stored in isolated
/// `<mls-state>.groups/<dev_id>/<grp_id>.pending.enc` (`BBAPCM01`) so reconciliation can safely
/// re-submit the exact staged commit (re-signed with a fresh v2 timestamp and nonce) whenever
/// `GET /v1/groups/{id}/mls/commits` has not yet observed a definitive outcome at `target_epoch`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingCommitReplayPayload {
    pub new_active_device_leaves: u32,
    pub add_agent_ids: Vec<String>,
    pub remove_agent_ids: Vec<String>,
    pub remove_device_id: Option<String>,
    pub remove_if_expired_only: bool,
    pub commit_bytes: Vec<u8>,
    pub group_info_bytes: Vec<u8>,
    pub ratchet_tree_bytes: Vec<u8>,
    pub welcomes: Vec<(String, Vec<u8>)>,
}

/// Persisted exact wire JSON body, SHA-384 payload commitment, and optional completed receipt for
/// a `hgy dm schedule --idempotency-key <key>` invocation so rerunning the CLI after an ambiguous
/// transport error or lost stdout receipt replays or returns the exact original scheduled DM
/// without ever writing raw message plaintext (especially burn-on-read `delete_after_read_ms = 0`)
/// onto disk.
///
/// Positional-safe for Postcard encoding (zero `skip_serializing_if`).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingScheduledDmRequest {
    pub dm_id: String,
    pub channel_id: String,
    pub idempotency_key: String,
    pub mls_epoch: u64,
    pub deliver_at_ms: u64,
    pub expires_in_ms: Option<u64>,
    pub delete_after_read_ms: Option<u64>,
    pub silent: bool,
    /// Exact signed wire JSON body while in flight; zeroized and cleared once the server
    /// acknowledges `201 Created` so no decryptable burn-on-read ciphertext stays on disk.
    pub request_json_bytes: Vec<u8>,
    /// 48-byte SHA-384 digest of the invocation's logical payload bytes used to reject mismatched
    /// payload retries (`409 Conflict`) without persisting plaintext on disk.
    pub payload_sha384: Vec<u8>,
    /// Serialized `ScheduledDmViewDto` receipt retained for the 24 h idempotency window after the
    /// server acknowledges `201 Created`, allowing idempotent reruns after lost CLI stdout.
    pub completed_receipt_json: Option<Vec<u8>>,
    pub created_at_ms: u64,
    pub expires_at_ms: u64,
}

impl Drop for PendingScheduledDmRequest {
    fn drop(&mut self) {
        self.request_json_bytes.zeroize();
        self.payload_sha384.zeroize();
        if let Some(ref mut receipt) = self.completed_receipt_json {
            receipt.zeroize();
        }
    }
}

impl std::fmt::Debug for PendingScheduledDmRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PendingScheduledDmRequest")
            .field("dm_id", &self.dm_id)
            .field("channel_id", &self.channel_id)
            .field("idempotency_key", &self.idempotency_key)
            .field("mls_epoch", &self.mls_epoch)
            .field("deliver_at_ms", &self.deliver_at_ms)
            .field("request_len", &self.request_json_bytes.len())
            .field("completed", &self.completed_receipt_json.is_some())
            .field("expires_at_ms", &self.expires_at_ms)
            .finish()
    }
}

/// Bounded per-topic same-epoch OpenMLS receive-ratchet snapshot so regular `--topic`-filtered
/// reads in a busy stable epoch advance past OpenMLS's 1,000-generation forward distance without
/// advancing the channel's shared live receive ratchet past unread sibling-topic messages.
/// Immediately pruned and zeroized whenever the channel advances to a newer epoch.
#[derive(Clone, Serialize, Deserialize)]
pub struct PersistedTopicReceiveState {
    pub mls_epoch: u64,
    pub updated_at_ms: u64,
    pub group: PersistedMlsGroupState,
}

impl std::fmt::Debug for PersistedTopicReceiveState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PersistedTopicReceiveState")
            .field("mls_epoch", &self.mls_epoch)
            .field("updated_at_ms", &self.updated_at_ms)
            .field("group", &self.group)
            .finish()
    }
}

/// Bounded wire/kept entry retained locally in `mls-state.enc` ("the kept set", doc 05 §4.3):
/// - Holds newly fetched messages before decryption (Step 1) and set-aside undecrypted ciphertexts
///   for retry on future reads (e.g., future epoch, sender-key `503`, `/mls/commits` outage).
/// - Once decrypted (Step 2), holds timer messages' plaintext (with ciphertext cleared) until
///   output flush succeeds (Step 4), and holds messages whose `[post_decrypt]` hook failed to run
///   (`hook_deferred: true`) for retry on the next read.
///
/// Positional-safe for Postcard encoding (zero `skip_serializing_if`).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PersistedPendingUndecryptedMessage {
    pub msg_id: String,
    pub channel_id: String,
    pub mls_epoch: u64,
    pub created_at_ms: u64,
    pub retain_until_ms: u64,
    pub wire_dto_json: Vec<u8>,
    #[serde(default)]
    pub decrypted_plaintext: Option<Vec<u8>>,
    #[serde(default)]
    pub decrypted_sender_device_id: Option<String>,
    #[serde(default)]
    pub hook_deferred: bool,
}

impl PersistedPendingUndecryptedMessage {
    pub(crate) fn effective_delete_after_read_ms(&self) -> Option<u64> {
        serde_json::from_slice::<EncryptedGroupMessageViewDto>(&self.wire_dto_json)
            .ok()
            .and_then(|dto| dto.delete_after_read_ms)
    }

    /// Retention priority for capacity eviction:
    /// - `0`: refetchable ordinary message (`delete_after_read_ms == None`) — evict first
    /// - `1`: timed disappearing message (`delete_after_read_ms > 0`) — evict second
    /// - `2`: zero-delay burn-on-read (`delete_after_read_ms == Some(0)`) — protect last
    pub(crate) fn retention_priority(&self) -> u8 {
        match self.effective_delete_after_read_ms() {
            Some(0) => 2,
            Some(_) => 1,
            None => 0,
        }
    }
}

impl Drop for PersistedPendingUndecryptedMessage {
    fn drop(&mut self) {
        self.wire_dto_json.zeroize();
        if let Some(ref mut plain) = self.decrypted_plaintext {
            plain.zeroize();
        }
        if let Some(ref mut dev) = self.decrypted_sender_device_id {
            dev.zeroize();
        }
    }
}

impl std::fmt::Debug for PersistedPendingUndecryptedMessage {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PersistedPendingUndecryptedMessage")
            .field("msg_id", &self.msg_id)
            .field("channel_id", &self.channel_id)
            .field("mls_epoch", &self.mls_epoch)
            .field("retain_until_ms", &self.retain_until_ms)
            .field("wire_dto_len", &self.wire_dto_json.len())
            .field(
                "has_decrypted_plaintext",
                &self.decrypted_plaintext.is_some(),
            )
            .field("hook_deferred", &self.hook_deferred)
            .finish()
    }
}

/// Monotonic per-channel watermark recording the highest MLS epoch and raw `Event` ID observed on
/// an unfiltered `GET /messages` response.
///
/// Filtered `--topic` reads never advance this watermark. Both paginated unfiltered reads and
/// local drain-only recovery use it so retained future-cursor or future-epoch topic rows can never
/// jump the shared OpenMLS receive ratchet past unseen sibling messages (OpenMLS 5-generation
/// out-of-order window) or retire an epoch whose unfiltered pages have not finished.
///
/// Positional-safe for Postcard encoding (zero `skip_serializing_if`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnfilteredReadWatermark {
    pub max_epoch: u64,
    pub max_event_id: u64,
}

/// Durable record of a locally generated PQ-MLS KeyPackage batch persisted into the local OpenMLS
/// provider and awaiting acknowledgement from `POST /v1/mls/key-packages`.
///
/// Stored before the HTTP upload request so a failed initial publication or renewal still retries
/// across process restarts (even though the fresh bundles now appear in the local OpenMLS store)
/// and a persistent server outage retries the same batch with bounded backoff instead of growing
/// the local KeyPackage pool unboundedly.
#[derive(Clone, Serialize, Deserialize)]
pub struct PendingKeyPackagesUploadV1 {
    /// Exact `(is_last_resort, serialized_key_package_bytes)` batch awaiting upload.
    pub items: Vec<(bool, Vec<u8>)>,
    /// Number of consecutive failed `POST /v1/mls/key-packages` attempts for this batch.
    pub failed_attempts: u32,
    /// Earliest Unix-ms timestamp before which best-effort callers (`force == false`) skip
    /// retrying this batch.
    pub next_retry_after_ms: u64,
}

/// Detailed irreplaceable (`delete_after_read_ms.is_some()`) pending-undecrypted accounting for a
/// single channel and globally across `mls-state.enc`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IrreplaceablePendingUsage {
    pub used_channel_slots: usize,
    pub used_channel_bytes: usize,
    pub used_global_bytes: usize,
    pub avail_channel_slots: usize,
    pub avail_channel_bytes: usize,
    pub avail_global_bytes: usize,
}

/// Encrypted local single-device OpenMLS core state (`schema_version = 2`, persisted inside
/// `~/.hgy/mls-state.enc`).
///
/// Per-group OpenMLS ratchet trees (`<grp>.enc`), per-message secret-tree overlays
/// (`<grp>.secrets.enc`), device group index metadata (`index.enc`), and in-flight commit replay
/// payloads (`<grp>.pending.enc`) live in sibling encrypted binary containers under
/// `<mls-state-filename>.groups/<canonical_device_id>/` derived via HKDF-SHA-384 from
/// `external_store_key`.
///
/// Positional-safe for Postcard encoding (zero `skip_serializing_if`).
#[derive(Clone, Default, Serialize, Deserialize)]
pub struct LocalMlsStateV2 {
    pub schema_version: u16,
    pub agent_id: String,
    pub device_id: String,
    pub trusted_origin: String,
    pub generation: u64,
    /// Random 32-byte root key protecting sibling `.groups/` (and future `.docs/`) encrypted
    /// containers via HKDF-SHA-384 + AES-256-GCM without extra Argon2id runs.
    pub external_store_key: [u8; 32],
    /// Monotonic counter paired with `<mls-state>.groups/<dev_id>/index.enc` for fail-closed
    /// rollback detection and authoritative forward reconciliation across crashes.
    pub group_index_generation: u64,
    pub key_packages_uploaded: bool,
    pub sig_keys_bytes: Vec<u8>,
    pub credential_identity_bytes: Vec<u8>,
    pub default_storage_entries: Vec<(Vec<u8>, Vec<u8>)>,
    pub welcome_receipts: Vec<PersistedWelcomeReceipt>,
    pub living_doc_snapshots: BTreeMap<String, Vec<LocalDocRollbackSnapshot>>,
    pub living_doc_policies: BTreeMap<String, LocalDocPolicySnapshot>,
    pub cached_messages: BTreeMap<String, CachedMlsMessage>,
    pub pending_commits: BTreeMap<String, PendingLocalMlsCommit>,
    pub pending_scheduled_dm_requests: BTreeMap<String, PendingScheduledDmRequest>,
    pub topic_receive_snapshots: BTreeMap<String, PersistedTopicReceiveState>,
    pub pending_undecrypted_messages: BTreeMap<String, Vec<PersistedPendingUndecryptedMessage>>,
    pub welcome_transient_failures: BTreeMap<String, u8>,
    /// Bounded persisted cache of verified `(agent_raw, device_raw) -> ML-DSA-87 signing public
    /// key` entries so multi-run External Commit joins and Welcome adoptions in large (>120-member)
    /// groups make durable progress across `/v1/agents/{id}/keys` rate-limit windows.
    pub cached_device_keys: BTreeMap<(u64, u64), Vec<u8>>,
    /// Canonical `grp_...` IDs carried forward across an in-place rotating `hgy device recover`
    /// so bare `hgy group sync-mls` automatically rejoins prior memberships via External Commit
    /// even when no new Welcomes exist.
    pub pending_rejoin_groups: BTreeSet<String>,
    /// Bounded persisted cache mapping living-doc re-seal keys (`<doc_cache_key>` or
    /// `<doc_cache_key>#policy`) to the highest group MLS epoch at which re-seal was already
    /// settled (either the live server record is already at `>= cur_epoch`, a newer edit replaced
    /// our cached revision, or the server returned `403 FORBIDDEN`/`409 CONFLICT` at `cur_epoch`).
    /// Prevents readers and non-writers from refetching or retrying PUTs on every `sync-mls`.
    pub doc_rewrap_settled_epochs: BTreeMap<String, u64>,
    /// Persistent set of living-doc cache keys (`<doc_cache_key>` or `<doc_cache_key>#policy`)
    /// captured before an epoch retirement and still awaiting re-wrap into a newer epoch.
    /// Protects awaiting-rewrap snapshots/policies from cross-call and cross-group LRU eviction
    /// until re-wrapped, settled, or explicitly deleted.
    pub pending_doc_rewrap_keys: BTreeSet<String>,
    /// Per-group monotonic unfiltered `GET /messages` watermark (`max_epoch`, `max_event_id`)
    /// bounding local drain-only epoch advancement and preventing shared-ratchet jumps past unseen
    /// sibling messages.
    pub unfiltered_read_watermarks: BTreeMap<String, UnfilteredReadWatermark>,
    /// Message IDs inside `pending_undecrypted_messages` retained solely because a `--topic`-filtered
    /// read hit OpenMLS `TooDistantInTheFuture` forward distance. Bounded to
    /// [`MAX_FORWARD_DISTANCE_PENDING_PER_CHANNEL`] per group, clamped to the fixed 15-minute
    /// first-receipt window regardless of `delete_after_read_ms`, excluded from irreplaceable
    /// capacity counts, and evicted before any `--topic` read is refused.
    pub pending_forward_distance_msg_ids: BTreeSet<String>,
    /// Durable pending-upload PQ-MLS KeyPackage batch awaiting server acknowledgement from
    /// `POST /v1/mls/key-packages`.
    pub pending_key_packages_upload: Option<PendingKeyPackagesUploadV1>,
    /// Bounded per-channel event IDs of set-aside undecrypted ciphertexts whose local deadlines
    /// expired before the channel's next read (zero ciphertext/text retained; drained and reported
    /// once as `expired_undecrypted`, doc 05 §4.3).
    #[serde(default)]
    pub expired_undecrypted_notices: BTreeMap<String, Vec<String>>,
    /// Bounded per-feed-source event IDs of timed messages already printed during `hgy feed read`
    /// catch-up (before `pos` advances past them) so cached non-zero-delay timed messages never
    /// print a second time on follow-up reads without advancing `pos` past earlier unseen normal
    /// messages. Keyed by `"{channel_id}|{feed_id}|{sid}"`. Positional-safe for Postcard.
    #[serde(default)]
    pub feed_catchup_printed_timer_ids: BTreeMap<String, Vec<u64>>,
    /// Cached messages `hgy feed read` selected and hasn't yet shown with a passing
    /// `[post_decrypt]` screen, per feed source (`"{channel_id}|{feed_id}|{sid}"`): they are
    /// never evicted from `cached_messages`. Kept in `feed-pins.enc` ([`FeedCachePinsFileV1`]),
    /// never in this file.
    ///
    /// It also holds the messages `--latest` decrypted and did not print, per group or DM, under
    /// [`latest_pin_key`]. They have limits of their own.
    #[serde(skip)]
    pub feed_cache_pins: BTreeMap<String, BTreeSet<String>>,
    /// The `--latest` pins changed since `feed-pins.enc` was written. Every save of this state
    /// writes them first, so a skipped message is never on disk without its pin.
    #[serde(skip)]
    pub latest_pins_dirty: bool,
    /// Cached 1:1 DM commitment messages protected against LRU eviction until `valid_before`
    /// passes. Kept in `<dev_id>/commitment-pins.enc`
    /// ([`super::commitment_pins::CommitmentPinsFileV1`]), never in this file.
    #[serde(skip)]
    pub commitment_cache_pins: super::commitment_pins::CommitmentCachePinsState,
}

impl Drop for LocalMlsStateV2 {
    fn drop(&mut self) {
        self.external_store_key.zeroize();
        self.sig_keys_bytes.zeroize();
        for (_, v) in &mut self.default_storage_entries {
            v.zeroize();
        }
        self.default_storage_entries.clear();
        self.living_doc_snapshots.clear();
        self.living_doc_policies.clear();
        self.cached_messages.clear();
        self.pending_scheduled_dm_requests.clear();
        self.topic_receive_snapshots.clear();
        self.pending_undecrypted_messages.clear();
        self.welcome_transient_failures.clear();
        self.pending_rejoin_groups.clear();
        self.doc_rewrap_settled_epochs.clear();
        self.pending_doc_rewrap_keys.clear();
        self.unfiltered_read_watermarks.clear();
        self.pending_forward_distance_msg_ids.clear();
        self.pending_key_packages_upload = None;
        self.expired_undecrypted_notices.clear();
        self.feed_catchup_printed_timer_ids.clear();
    }
}

impl std::fmt::Debug for LocalMlsStateV2 {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LocalMlsStateV2")
            .field("schema_version", &self.schema_version)
            .field("agent_id", &self.agent_id)
            .field("device_id", &self.device_id)
            .field("trusted_origin", &self.trusted_origin)
            .field("generation", &self.generation)
            .field("external_store_key", &"<redacted>")
            .field("group_index_generation", &self.group_index_generation)
            .field("key_packages_uploaded", &self.key_packages_uploaded)
            .field("welcome_receipt_count", &self.welcome_receipts.len())
            .field("doc_cache_count", &self.living_doc_snapshots.len())
            .field("policy_cache_count", &self.living_doc_policies.len())
            .field("cached_message_count", &self.cached_messages.len())
            .field(
                "pending_scheduled_dm_request_count",
                &self.pending_scheduled_dm_requests.len(),
            )
            .field(
                "topic_receive_snapshot_count",
                &self.topic_receive_snapshots.len(),
            )
            .field(
                "pending_undecrypted_channel_count",
                &self.pending_undecrypted_messages.len(),
            )
            .field(
                "welcome_transient_failure_count",
                &self.welcome_transient_failures.len(),
            )
            .field(
                "pending_rejoin_channel_count",
                &self.pending_rejoin_groups.len(),
            )
            .field(
                "doc_rewrap_settled_epoch_count",
                &self.doc_rewrap_settled_epochs.len(),
            )
            .field(
                "pending_doc_rewrap_key_count",
                &self.pending_doc_rewrap_keys.len(),
            )
            .field(
                "unfiltered_read_watermark_count",
                &self.unfiltered_read_watermarks.len(),
            )
            .field(
                "pending_forward_distance_msg_id_count",
                &self.pending_forward_distance_msg_ids.len(),
            )
            .field(
                "has_pending_key_packages_upload",
                &self.pending_key_packages_upload.is_some(),
            )
            .field(
                "expired_undecrypted_notice_channels",
                &self.expired_undecrypted_notices.len(),
            )
            .field(
                "feed_catchup_printed_timer_sources",
                &self.feed_catchup_printed_timer_ids.len(),
            )
            .finish()
    }
}

/// Per-group metadata entry stored inside `<mls-state>.groups/<dev_id>/index.enc` (`BBAGIX01`).
///
/// Positional-safe for Postcard encoding (zero `skip_serializing_if`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChannelGroupIndexEntry {
    pub group_id: Vec<u8>,
    pub mls_epoch: u64,
    pub state_generation: u64,
    pub ratchet_generation: u64,
    pub is_active: bool,
    pub forgetting: bool,
    pub updated_at_ms: u64,
}

/// Encrypted per-device group index stored in `<mls-state>.groups/<dev_id>/index.enc` (`BBAGIX01`,
/// `<= 16 MiB`), supporting lazy per-group loading, monotonic rollback detection, and crash-safe
/// group pruning across up to `~100,000` groups and DM backing groups.
///
/// Positional-safe for Postcard encoding (zero `skip_serializing_if`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChannelGroupIndexFileV1 {
    pub schema_version: u16,
    pub agent_id: String,
    pub device_id: String,
    pub trusted_origin: String,
    pub group_index_generation: u64,
    pub groups: BTreeMap<String, ChannelGroupIndexEntry>,
    pub pending_doc_rewrap_channels: BTreeSet<String>,
    pub channel_doc_settled_epochs: BTreeMap<String, u64>,
    pub inactive_channel_since_ms: BTreeMap<String, u64>,
}

impl ChannelGroupIndexFileV1 {
    /// Construct an empty device group index bound to `(agent_id, device_id, trusted_origin)`.
    #[must_use]
    pub fn empty(agent_id: &str, device_id: &str, trusted_origin: &str) -> Self {
        Self {
            schema_version: EXTERNAL_GROUP_STORE_SCHEMA_VERSION,
            agent_id: agent_id.to_string(),
            device_id: device_id.to_string(),
            trusted_origin: trusted_origin.to_string(),
            group_index_generation: 0,
            groups: BTreeMap::new(),
            pending_doc_rewrap_channels: BTreeSet::new(),
            channel_doc_settled_epochs: BTreeMap::new(),
            inactive_channel_since_ms: BTreeMap::new(),
        }
    }
}

/// Encrypted epoch-static per-group OpenMLS state stored in
/// `<mls-state>.groups/<dev_id>/<grp_id>.enc` (`BBAGRP01`, `<= 48 MiB`).
///
/// Positional-safe for Postcard encoding (zero `skip_serializing_if`).
#[derive(Clone, Serialize, Deserialize)]
pub struct ChannelGroupStateFileV1 {
    pub schema_version: u16,
    pub agent_id: String,
    pub device_id: String,
    pub trusted_origin: String,
    pub group_id_typed: String,
    pub mls_epoch: u64,
    pub state_generation: u64,
    pub is_active: bool,
    pub updated_at_ms: u64,
    pub group: PersistedMlsGroupState,
}

impl std::fmt::Debug for ChannelGroupStateFileV1 {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ChannelGroupStateFileV1")
            .field("schema_version", &self.schema_version)
            .field("group_id_typed", &self.group_id_typed)
            .field("mls_epoch", &self.mls_epoch)
            .field("state_generation", &self.state_generation)
            .field("is_active", &self.is_active)
            .field("group", &self.group)
            .finish()
    }
}

/// Encrypted per-message secret-tree overlay stored in
/// `<mls-state>.groups/<dev_id>/<grp_id>.secrets.enc` (`BBAMSC01`, `<= 4 MiB`).
///
/// Holds strictly the latest `0x01 || postcard` `MessageSecrets` entry for `(mls_epoch,
/// state_generation)` so routine same-epoch message sends and reads never rewrite the full
/// `<grp_id>.enc` ratchet tree.
///
/// Positional-safe for Postcard encoding (zero `skip_serializing_if`).
#[derive(Clone, Serialize, Deserialize)]
pub struct ChannelMessageSecretsFileV1 {
    pub schema_version: u16,
    pub agent_id: String,
    pub device_id: String,
    pub trusted_origin: String,
    pub group_id_typed: String,
    pub mls_group_id: Vec<u8>,
    pub mls_epoch: u64,
    pub state_generation: u64,
    pub ratchet_generation: u64,
    pub updated_at_ms: u64,
    pub message_secrets_key: Vec<u8>,
    pub message_secrets_value: Vec<u8>,
}

/// Encrypted per-group announcement verdicts (`<grp_id>.announce.enc`, `BBAANN01`), kept apart
/// from the strict `mls-state.enc` so older `hgy` releases read their state unchanged.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GroupAnnouncementVerdictsFileV1 {
    pub schema_version: u16,
    pub agent_id: String,
    pub device_id: String,
    pub trusted_origin: String,
    pub group_id_typed: String,
    /// One entry per decrypted message that carried the announcement mark, keyed by `evt_…`.
    pub verdicts: BTreeMap<String, GroupAnnouncementVerdict>,
}

/// This device's record of a group's private name (`<grp_id>.name.enc`, `BBAGNM01`, design doc
/// 16), kept apart from the strict `mls-state.enc` so older `hgy` releases read their state
/// unchanged. Written only after a trusted, screened read of the name doc's head or this device's
/// own write, so it is the one source every command shows the name from: a cached snapshot of the
/// doc alone (an older release's `hgy doc get`, a capture whose `[post_decrypt]` hook failed)
/// never is.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GroupNameRecordFileV1 {
    pub schema_version: u16,
    pub agent_id: String,
    pub device_id: String,
    pub trusted_origin: String,
    pub group_id_typed: String,
    /// The head this record describes; `0` when the group has no name doc (a `404`).
    pub version: u64,
    pub mls_epoch: u64,
    /// SHA-384 of the head's envelope (`living_doc_envelope_sha384`); empty when `version` is `0`.
    pub ciphertext_sha384: Vec<u8>,
    /// The name; `None` when the group has none, or when `unreadable`.
    pub name: Option<String>,
    /// The head failed the author check, the name rules or the `[post_decrypt]` hook.
    pub unreadable: bool,
    /// The head is sealed under an epoch this device doesn't hold: it waits for the group owner
    /// or an admin to re-seal it (design doc 16 §1.4).
    pub pending: bool,
    pub recorded_at_ms: u64,
}

/// Encrypted per-group signed statements in force (`<grp_id>.statements.enc`, `BBAGST01`),
/// kept apart from `mls-state.enc` so older `hgy` releases read their state unchanged.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GroupStatementsFileV1 {
    pub schema_version: u16,
    pub agent_id: String,
    pub device_id: String,
    pub trusted_origin: String,
    pub group_id_typed: String,
    /// Encoded `bba-group-statements-v1` bytes (`bba_crypto::encode_group_statements`) holding
    /// the verified active roles and/or join-rule statements in force and each signer's
    /// `DeviceProof` (empty when neither statement is in force yet). An inactive join rule whose
    /// signer lost `manage_spaces` is omitted here while its number is preserved in
    /// `last_accepted_join_rule_number`.
    pub statements_bytes: Vec<u8>,
    /// Highest accepted `join_rule` statement number seen for this group (`0` when none has been
    /// accepted yet), preserved even when an inactive join rule is omitted from `statements_bytes`.
    pub last_accepted_join_rule_number: u64,
    /// Highest `roles` statement number signed locally by this device, cleared once merged.
    pub pending_local_roles_number: Option<u64>,
    /// Highest `join_rule` statement number signed locally by this device, cleared once merged.
    pub pending_local_join_rule_number: Option<u64>,
    /// When `hgy` next checks this group's statements, admins and removals with the server by itself
    /// (`0`: at the next command).
    pub next_check_at_ms: u64,
    /// The Root key that a commit of this group named for an agent that is in it, as its identity
    /// hash. In this group only that key counts for the agent.
    pub named_agents: BTreeMap<u64, KeyHash>,
    /// Set by a refused commit, and cleared only by a join that somebody ran by hand.
    pub stopped: Option<GroupStop>,
    /// The epoch in which this device joined by itself. Until a device of the group owner or of an
    /// admin commits or writes in that epoch or a later one, the group is not checked.
    pub not_checked_since: Option<u64>,
    /// The agents that this device invited or approved and has not added yet.
    pub unfinished_adds: Vec<u64>,
}

/// The refused commit at which this device stopped to follow a group.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct GroupStop {
    /// The epoch that the commit would have begun.
    pub epoch: u64,
    pub reason: StopReason,
    /// Who made the commit.
    pub agent_id: u64,
    pub device_id: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum StopReason {
    /// A device joined by itself, and nothing shows the group owner's or an admin's permission.
    JoinWithoutPermission,
    /// A member committed that isn't shown to be the group owner or an admin.
    CommitNotAllowed,
}

/// Payload fields stored in `<grp_id>.statements.enc` beyond the store identity header.
///
/// Implementing [`Default`] lets future fields be added without changing every caller of
/// [`super::GroupStatementsStore::write`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct GroupStatementsRecord {
    pub statements_bytes: Vec<u8>,
    pub last_accepted_join_rule_number: u64,
    pub pending_local_roles_number: Option<u64>,
    pub pending_local_join_rule_number: Option<u64>,
    /// When `hgy` next checks this group's statements, admins and removals with the server by itself
    /// (`0`: at the next command).
    pub next_check_at_ms: u64,
    /// See [`GroupStatementsFileV1::named_agents`].
    pub named_agents: BTreeMap<u64, KeyHash>,
    /// See [`GroupStatementsFileV1::stopped`].
    pub stopped: Option<GroupStop>,
    /// See [`GroupStatementsFileV1::not_checked_since`].
    pub not_checked_since: Option<u64>,
    /// The agents that this device invited or approved and has not added yet.
    pub unfinished_adds: Vec<u64>,
}

impl GroupStatementsFileV1 {
    /// Extract the mutable payload fields as a [`GroupStatementsRecord`].
    #[must_use]
    pub fn into_record(self) -> GroupStatementsRecord {
        GroupStatementsRecord {
            statements_bytes: self.statements_bytes,
            last_accepted_join_rule_number: self.last_accepted_join_rule_number,
            pending_local_roles_number: self.pending_local_roles_number,
            pending_local_join_rule_number: self.pending_local_join_rule_number,
            next_check_at_ms: self.next_check_at_ms,
            named_agents: self.named_agents,
            stopped: self.stopped,
            not_checked_since: self.not_checked_since,
            unfinished_adds: self.unfinished_adds,
        }
    }

    /// Borrow-clone the mutable payload fields as a [`GroupStatementsRecord`].
    #[must_use]
    pub fn to_record(&self) -> GroupStatementsRecord {
        GroupStatementsRecord {
            statements_bytes: self.statements_bytes.clone(),
            last_accepted_join_rule_number: self.last_accepted_join_rule_number,
            pending_local_roles_number: self.pending_local_roles_number,
            pending_local_join_rule_number: self.pending_local_join_rule_number,
            next_check_at_ms: self.next_check_at_ms,
            named_agents: self.named_agents.clone(),
            stopped: self.stopped,
            not_checked_since: self.not_checked_since,
            unfinished_adds: self.unfinished_adds.clone(),
        }
    }
}

/// This device's verdict on one message carrying the announcement mark, taken when the device
/// first decrypted it and never revisited (design doc 05 §3.5a).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct GroupAnnouncementVerdict {
    /// `true` when the sender held the right, the outer form fit and the reader's cap allowed it.
    pub marked: bool,
    pub created_at_ms: u64,
}

/// One queued group-log entry awaiting upload (`<grp_id>.log-outbox.enc`, `BBAGLO01`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct GroupLogOutboxEntry {
    /// Fresh 16-byte client-generated idempotency nonce reused across retries so server
    /// deduplication stores the entry at most once.
    pub entry_nonce: [u8; 16],
    /// Fresh 32-byte per-entry salt generated alongside `entry_nonce` and preserved across retries
    /// so a retry after a lost answer carries the same digest as the entry that landed.
    pub salt: [u8; 32],
    /// Sanitized, pre-send-approved UTF-8 entry text waiting to be sealed and uploaded.
    pub text: String,
}

impl Drop for GroupLogOutboxEntry {
    fn drop(&mut self) {
        self.entry_nonce.zeroize();
        self.salt.zeroize();
        self.text.zeroize();
    }
}

/// Encrypted per-group FIFO outbox of waiting log entries (`<grp_id>.log-outbox.enc`, `BBAGLO01`),
/// kept apart from `mls-state.enc` so older `hgy` releases read their state unchanged.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct GroupLogOutboxFileV1 {
    pub schema_version: u16,
    pub agent_id: String,
    pub device_id: String,
    pub trusted_origin: String,
    pub group_id_typed: String,
    /// Queued entries in strict FIFO write order (oldest first; `enqueue` accepts entries only
    /// while fewer than [`MAX_GROUP_LOG_OUTBOX_ENTRIES`] wait, and a merged file after
    /// `hgy bundle unpack` may hold up to [`MAX_GROUP_LOG_OUTBOX_MERGED_ENTRIES`]).
    pub entries: Vec<GroupLogOutboxEntry>,
}

impl Drop for ChannelMessageSecretsFileV1 {
    fn drop(&mut self) {
        self.message_secrets_value.zeroize();
    }
}

impl std::fmt::Debug for ChannelMessageSecretsFileV1 {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ChannelMessageSecretsFileV1")
            .field("schema_version", &self.schema_version)
            .field("group_id_typed", &self.group_id_typed)
            .field("mls_epoch", &self.mls_epoch)
            .field("state_generation", &self.state_generation)
            .field("ratchet_generation", &self.ratchet_generation)
            .field("value_len", &self.message_secrets_value.len())
            .finish()
    }
}

/// Encrypted in-flight staged commit replay payload stored in
/// `<mls-state>.groups/<dev_id>/<grp_id>.pending.enc` (`BBAPCM01`, `<= 48 MiB`).
///
/// Created strictly BEFORE `POST /v1/groups/{id}/mls/commit` and unlinked immediately once the
/// commit merges, reconciles, or aborts.
///
/// Positional-safe for Postcard encoding (zero `skip_serializing_if`).
#[derive(Clone, Serialize, Deserialize)]
pub struct ChannelPendingCommitFileV1 {
    pub schema_version: u16,
    pub agent_id: String,
    pub device_id: String,
    pub trusted_origin: String,
    pub group_id_typed: String,
    pub expected_epoch: u64,
    pub target_epoch: u64,
    pub commit_sha384: Vec<u8>,
    pub payload: PendingCommitReplayPayload,
}

impl Drop for ChannelPendingCommitFileV1 {
    fn drop(&mut self) {
        self.payload.commit_bytes.zeroize();
        self.payload.group_info_bytes.zeroize();
        self.payload.ratchet_tree_bytes.zeroize();
        for (_, w) in &mut self.payload.welcomes {
            w.zeroize();
        }
        self.payload.welcomes.clear();
    }
}

impl std::fmt::Debug for ChannelPendingCommitFileV1 {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ChannelPendingCommitFileV1")
            .field("schema_version", &self.schema_version)
            .field("group_id_typed", &self.group_id_typed)
            .field("expected_epoch", &self.expected_epoch)
            .field("target_epoch", &self.target_epoch)
            .field("welcome_count", &self.payload.welcomes.len())
            .finish()
    }
}

/// Reserved encrypted External Commit reset staging container for
/// `<mls-state>.groups/<dev_id>/<grp_id>.reset.enc` (`BBARST01`, `<= 48 MiB`).
///
/// Positional-safe for Postcard encoding (zero `skip_serializing_if`).
#[derive(Clone, Serialize, Deserialize)]
pub struct ChannelMlsResetFileV1 {
    pub schema_version: u16,
    pub agent_id: String,
    pub device_id: String,
    pub trusted_origin: String,
    pub group_id_typed: String,
    pub expected_epoch: u64,
    pub target_epoch: u64,
    pub commit_sha384: Vec<u8>,
    pub staged_group: PersistedMlsGroupState,
}

impl std::fmt::Debug for ChannelMlsResetFileV1 {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ChannelMlsResetFileV1")
            .field("schema_version", &self.schema_version)
            .field("group_id_typed", &self.group_id_typed)
            .field("expected_epoch", &self.expected_epoch)
            .field("target_epoch", &self.target_epoch)
            .field("staged_group", &self.staged_group)
            .finish()
    }
}

/// Target per-group monotonic version tuple recorded inside [`CoreStateTxFileV1`] so crash
/// recovery can tell whether any external `<grp>.enc` or `<grp>.secrets.enc` rename landed
/// before interruption.
///
/// Positional-safe for Postcard encoding (zero `skip_serializing_if`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct CoreTxGroupTarget {
    pub mls_epoch: u64,
    pub state_generation: u64,
    pub ratchet_generation: u64,
}

/// Encrypted atomic next-core transaction container stored temporarily at
/// `<mls-state>.groups/<dev_id>/core-tx.enc` (`BBACOR01`, `<= 64 MiB`) strictly BEFORE advancing
/// any external `<grp>.secrets.enc`, `<grp>.enc`, or `index.enc` and unlinked immediately AFTER
/// `mls-state.enc` commits.
///
/// Ensures that an interruption between advancing a group's OpenMLS receive ratchet overlay (or
/// `index.enc`) and committing `mls-state.enc` finishes atomically on reopen, preserving cached
/// decrypted ordinary messages and `unfiltered_read_watermarks` without ever storing zero-delay
/// (`delete_after_read_ms == 0`) plaintexts.
///
/// Positional-safe for Postcard encoding (zero `skip_serializing_if`).
#[derive(Clone, Serialize, Deserialize)]
pub struct CoreStateTxFileV1 {
    pub schema_version: u16,
    pub agent_id: String,
    pub device_id: String,
    pub trusted_origin: String,
    pub base_state_generation: u64,
    pub target_state_generation: u64,
    pub base_group_index_generation: u64,
    pub target_group_index_generation: u64,
    pub touched_groups: BTreeMap<String, CoreTxGroupTarget>,
    pub next_state: LocalMlsStateV2,
}

impl std::fmt::Debug for CoreStateTxFileV1 {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CoreStateTxFileV1")
            .field("schema_version", &self.schema_version)
            .field("base_state_generation", &self.base_state_generation)
            .field("target_state_generation", &self.target_state_generation)
            .field(
                "base_group_index_generation",
                &self.base_group_index_generation,
            )
            .field(
                "target_group_index_generation",
                &self.target_group_index_generation,
            )
            .field("touched_group_count", &self.touched_groups.len())
            .field("next_state", &self.next_state)
            .finish()
    }
}

/// Outcome of rotating a sibling `mls-state.enc` after an in-place rotating `hgy device recover`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MlsStateRotationOutcome {
    /// No `mls-state.enc` existed at the target path.
    NotPresent,
    /// Verified ownership `(agent_id, old_device_id, origin)`, moved the old file aside to
    /// `backup_path`, and initialized a fresh state for the replacement device preserving
    /// `prior_channels` for automatic rejoin on `hgy group sync-mls`.
    Rotated {
        backup_path: PathBuf,
        prior_channels: Vec<String>,
    },
    /// Existing `mls-state.enc` belongs to a different device/agent/origin (or could not be
    /// decrypted with the replaced keystore's passphrase) and was left untouched.
    LeftUntouchedForeign { reason: String },
}

/// Outcome of an advisory-locked, owner-verified local file wipe during `hgy account delete --wipe-local`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LocalFileWipeOutcome {
    NotPresent,
    Removed,
    SkippedForeign,
}

/// `<mls-state>.groups/<dev_id>/feed-pins.enc`: the cached messages `hgy feed read` pinned on this
/// device ([`LocalMlsStateV2::feed_cache_pins`]), sealed like the group store's other files and
/// bound to this agent, device and origin.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FeedCachePinsFileV1 {
    pub schema_version: u16,
    pub agent_id: String,
    pub device_id: String,
    pub trusted_origin: String,
    pub pins: BTreeMap<String, BTreeSet<String>>,
}

/// `<mls-state>.groups/<dev_id>/dm-openings.enc`: cold DM openings rendered on this device by
/// `hgy dm read`, sealed like the group store's other files so plain reads leave
/// `unread-state.json` untouched while follow-up outbound sends from this device know the
/// opening was read locally.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DmOpeningsReadFileV1 {
    pub schema_version: u16,
    pub agent_id: String,
    pub device_id: String,
    pub trusted_origin: String,
    pub openings: BTreeMap<String, u64>,
}

/// Per-channel proven interactive foreground read frontier stored in
/// `<mls-state>.groups/<dev_id>/foreground-reads.enc`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ForegroundReadProgress {
    pub max_event_id: u64,
    pub recorded_at_ms: u64,
}

/// `<mls-state>.groups/<dev_id>/foreground-reads.enc` (`BBAFGR01`): highest event ID proven to have
/// been contiguously fetched, decrypted, and displayed on stdout by interactive `hgy group read` or
/// `hgy dm read` on this device, kept separate from `unfiltered_read_watermarks` and `dm-openings.enc`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ForegroundReadsFileV1 {
    pub schema_version: u16,
    pub agent_id: String,
    pub device_id: String,
    pub trusted_origin: String,
    pub groups: BTreeMap<String, ForegroundReadProgress>,
}

/// Encrypted sidecar state persisted at `<mls-state>.groups/<dev_id>/bundle-claim.enc`
/// (`BBABCL01`, strict Postcard, `<= 256 KiB`) for state-bundle-managed devices.
///
/// Presence of this file opts the device into lazy per-device state-generation claiming,
/// two-phase Welcome ACKs and KeyPackage publication, centralized new-epoch confirmation, and
/// pre-send stale-restore guards. Absence preserves standard persistent-disk `hgy` behavior.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BundleClaimStateV1 {
    pub schema_version: u16,
    pub state_generation: u64,
    pub pack_seq: u64,
    pub claim_open: bool,
    pub resync_before_send_groups: BTreeSet<String>,
    pub resync_unadopted_welcomes_before_send: bool,
    pub unconfirmed_epoch_groups: BTreeSet<String>,
    pub deferred_welcome_acks: BTreeSet<String>,
    pub pending_pack_welcome_acks: BTreeSet<String>,
    pub pending_kp_ready_to_publish: bool,
}

impl Default for BundleClaimStateV1 {
    fn default() -> Self {
        Self::initial()
    }
}

impl BundleClaimStateV1 {
    /// Construct the initial claim state written by `hgy bundle pack --first`.
    #[must_use]
    pub fn initial() -> Self {
        Self {
            schema_version: BUNDLE_CLAIM_SCHEMA_VERSION,
            state_generation: 0,
            pack_seq: 0,
            claim_open: false,
            resync_before_send_groups: BTreeSet::new(),
            resync_unadopted_welcomes_before_send: false,
            unconfirmed_epoch_groups: BTreeSet::new(),
            deferred_welcome_acks: BTreeSet::new(),
            pending_pack_welcome_acks: BTreeSet::new(),
            pending_kp_ready_to_publish: false,
        }
    }

    /// Return `true` when durable Welcome ACKs or staged KeyPackages are ready to flush via
    /// `hgy group sync-mls --bookkeeping-only`.
    #[must_use]
    pub fn has_deferred_mls_housekeeping(&self) -> bool {
        !self.deferred_welcome_acks.is_empty() || self.pending_kp_ready_to_publish
    }
}

/// Minimal authenticated cleartext header of an `HGSTBN01` state bundle (strict Postcard,
/// `<= 1,024 B`, bound into AES-256-GCM AAD). Leaks zero IDs, origins, counts, or counters.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct BundlePublicHeaderV1 {
    pub format_version: u16,
    pub cipher_suite: u16,
    pub compression: u8,
}

/// Closed 10-variant allowlist of known files permitted inside an `HGSTBN01` state bundle.
/// Arbitrary relative or absolute paths are unrepresentable by construction.
///
/// Wire tags `0..=9` match variant order (`0` required `MlsStateCore`, `1` strict closed
/// `GroupStoreFile(String)`, `2..=9` optional unit companion slots). Within the AEAD-sealed
/// payload, tags `10..=127` are reserved for future optional unit companion slots (skipped with a
/// warning by older readers) and tags `>= 128` are required/non-skippable (fail closed).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum BundleSlotV1 {
    MlsStateCore,
    GroupStoreFile(String),
    BurnedWatchSpool,
    UnreadState,
    WatchCursor,
    WatchFollowingCursor,
    WatchGroupsCursor,
    ItemsStaging,
    ItemsDeliverCursor,
    GroupJoinEpochs,
}

/// One typed file entry inside an encrypted [`BundlePayloadV1`].
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BundleEntryV1 {
    pub slot: BundleSlotV1,
    pub bytes: Vec<u8>,
}

impl std::fmt::Debug for BundleEntryV1 {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BundleEntryV1")
            .field("slot", &self.slot)
            .field("byte_len", &self.bytes.len())
            .finish()
    }
}

impl Drop for BundleEntryV1 {
    fn drop(&mut self) {
        self.bytes.zeroize();
    }
}

/// Authenticated encrypted payload inside an `HGSTBN01` state bundle (strict Postcard, zeroized
/// on drop).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BundlePayloadV1 {
    pub agent_id: String,
    pub device_id: String,
    pub trusted_origin: String,
    pub state_generation: u64,
    pub pack_seq: u64,
    pub created_at_ms: u64,
    pub entries: Vec<BundleEntryV1>,
}

impl std::fmt::Debug for BundlePayloadV1 {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BundlePayloadV1")
            .field("agent_id", &self.agent_id)
            .field("device_id", &self.device_id)
            .field("trusted_origin", &self.trusted_origin)
            .field("state_generation", &self.state_generation)
            .field("pack_seq", &self.pack_seq)
            .field("created_at_ms", &self.created_at_ms)
            .field("entry_count", &self.entries.len())
            .finish()
    }
}

impl Drop for BundlePayloadV1 {
    fn drop(&mut self) {
        self.agent_id.zeroize();
        self.device_id.zeroize();
        self.trusted_origin.zeroize();
        self.entries.clear();
    }
}
