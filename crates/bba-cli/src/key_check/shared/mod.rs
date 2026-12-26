//! Pure codec, budgeted upload projection, and additive merge for the `key_memory` synced
//! settings slot shared across an agent's own devices.
//!
//! This module performs zero network calls and acquires no file locks. Callers run
//! [`merge_shared_memory`] inside `RememberedKeysStore::update`, read and verify any queued
//! contact revocations in `local.shared.pending_revocations` outside the file lock, and build
//! upload snapshots with [`project_shared_memory`].

mod codec;
mod merge;
mod project;

pub use codec::{decode_shared_memory, encode_shared_memory};
pub use merge::{merge_shared_memory, record_own_signed_revocation, verify_own_signed_revocation};
pub use project::{project_shared_memory, replace_group_owner_after_succession};

use super::judge::{MAX_REMEMBERED_DEVICES, OwnDevice};
use crate::mls_state::{
    CommunityGrantKindKey, ConfirmedKey, GroupOwnerSource, KeyHash, MAX_PENDING_GRANT_ENDINGS,
    MAX_REMEMBERED_COMMUNITIES, MAX_REMEMBERED_GRANT_KINDS, MAX_REMEMBERED_GROUP_OWNERS,
    PendingGrantEnding, SharedRootConflict, SignedOwnRevocation,
};
use bba_crypto::{MAX_PERSONAL_STATE_CIPHERTEXT_BYTES, MAX_PERSONAL_STATE_DEVICES};
use serde::Serialize;

/// Postcard schema version of [`SharedKeyMemoryV1`].
pub const SHARED_KEY_MEMORY_SCHEMA_VERSION: u16 = 1;
/// Conservative upper bound on the serialized JSON size of one `PersonalStateWrappedKey` entry in
/// `MultiDevicePersonalStateEnvelopeV1` for the largest supported PQ-HPKE suite
/// (`HpkeMlKem1024P384Aes256Gcm`: 1,665-byte encapsulated key -> 2,220 B Base64, 48-byte wrapped
/// DEK -> 64 B Base64, suite name 30 B, `dev_...` ID <= 24 B, JSON keys/punctuation 84 B = 2,422 B,
/// rounded up to 2,448 B).
const MAX_WORST_CASE_WRAP_JSON_BYTES: usize = 2_448;
/// Fixed JSON scaffolding of `MultiDevicePersonalStateEnvelopeV1` (68 B keys/braces + 16 B nonce
/// Base64 = 84 B, rounded up to 128 B) plus all 16 worst-case PQ-HPKE wraps.
const MAX_PERSONAL_STATE_ENVELOPE_OVERHEAD_BYTES: usize =
    128 + MAX_PERSONAL_STATE_DEVICES * MAX_WORST_CASE_WRAP_JSON_BYTES;
/// Maximum Base64 length available for `payload_ciphertext_b64` inside the 256 KiB personal-state
/// envelope when sealing for all 16 devices using the largest PQ-HPKE suite.
const MAX_PAYLOAD_CIPHERTEXT_B64_BYTES: usize =
    MAX_PERSONAL_STATE_CIPHERTEXT_BYTES - MAX_PERSONAL_STATE_ENVELOPE_OVERHEAD_BYTES;
/// Maximum plaintext byte allowance for [`project_shared_memory`], derived directly from
/// [`MAX_PERSONAL_STATE_CIPHERTEXT_BYTES`] minus 16 worst-case PQ-HPKE wraps, Base64 expansion
/// (`4/3`), and the 16-byte AES-256-GCM authentication tag. Any projection within this budget is
/// guaranteed to fit through `seal_multi_device_personal_state` for 1 to 16 active devices.
pub const MAX_SHARED_KEY_MEMORY_PLAINTEXT_BYTES: usize =
    (MAX_PAYLOAD_CIPHERTEXT_B64_BYTES / 4) * 3 - 16;
/// Hard decode ceiling on decrypted `key_memory` payload bytes (matches the 256 KiB slot cap).
pub const MAX_SHARED_KEY_MEMORY_DECODE_BYTES: usize = MAX_PERSONAL_STATE_CIPHERTEXT_BYTES;
/// Maximum own-device Root-signed revocations carried in `key_memory` (newest 10 kept so an
/// agent on ephemeral hosts that recovers frequently cannot fill the slot with old revocations).
pub const MAX_SHARED_OWN_REVOCATIONS: usize = 10;
/// Maximum agents encoded in one `key_memory` payload.
pub const MAX_SHARED_AGENTS: usize = 2_048;
/// Maximum witness device IDs recorded on one agent or group-owner entry.
pub const MAX_SHARED_WITNESSES_PER_ENTRY: usize = 64;
/// Maximum contact revoked device IDs carried per agent in `key_memory` (matches the local
/// [`MAX_REMEMBERED_DEVICES`] per-agent device cap).
pub const MAX_SHARED_REVOKED_DEVICES_PER_AGENT: usize = MAX_REMEMBERED_DEVICES;
/// Maximum remembered `@name -> agent_id` entries in `key_memory`.
pub const MAX_SHARED_NAMES: usize = 2_048;
/// Maximum UTF-8 byte length of a remembered `@name` entry.
pub const MAX_SHARED_NAME_BYTES: usize = 128;
/// Maximum remembered DMs in `key_memory`.
pub const MAX_SHARED_DMS: usize = 2_048;
/// Maximum remembered followers-only streams in `key_memory`.
pub const MAX_SHARED_STREAMS: usize = 2_048;
/// Maximum remembered group owners in `key_memory` (matches [`MAX_REMEMBERED_GROUP_OWNERS`]).
pub const MAX_SHARED_GROUP_OWNERS: usize = MAX_REMEMBERED_GROUP_OWNERS;
/// Maximum owned communities carried in `key_memory` (matches [`MAX_REMEMBERED_COMMUNITIES`]).
pub const MAX_SHARED_COMMUNITIES: usize = MAX_REMEMBERED_COMMUNITIES;
/// Maximum grant kinds carried per community in `key_memory` (matches [`MAX_REMEMBERED_GRANT_KINDS`]).
pub const MAX_SHARED_GRANT_KINDS: usize = MAX_REMEMBERED_GRANT_KINDS;
/// Maximum waiting grant endings carried per community in `key_memory`.
pub const MAX_SHARED_PENDING_GRANT_ENDINGS: usize = MAX_PENDING_GRANT_ENDINGS;
/// Maximum UTF-8 byte length of a confirmed DNS domain in `ConfirmedHow::Domain`.
pub const MAX_SHARED_DOMAIN_BYTES: usize = 256;
/// Exact byte length of an ML-DSA-87 signature (`FIPS 204`).
pub const MAX_ML_DSA_87_SIG_BYTES: usize = 4_627;
/// Maximum contact `(agent_id, device_id)` revocations queued in `shared.pending_revocations`.
pub const MAX_PENDING_REVOCATIONS: usize = 512;

/// One agent entry in `key_memory` (no `seen_day`: encoding is deterministic for the same content).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SharedAgentEntry {
    pub agent_id: u64,
    pub identity_hash: KeyHash,
    pub seen_by_device_ids: Vec<u64>,
    pub confirmed: Option<ConfirmedKey>,
    pub revoked_device_ids: Vec<u64>,
}

/// One remembered `@name -> agent_id` mapping in `key_memory`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SharedNameEntry {
    pub name: String,
    pub agent_id: u64,
}

/// One remembered DM place in `key_memory`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct SharedDmEntry {
    pub dm_id: u64,
    pub agent_id: u64,
    pub group_id: Option<u64>,
}

/// One remembered followers-only stream place in `key_memory`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct SharedStreamEntry {
    pub group_id: u64,
    pub agent_id: u64,
}

/// One remembered group owner in `key_memory`, carrying the witnesses that stood behind it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SharedGroupOwnerEntry {
    pub group_id: u64,
    pub owner_agent_id: u64,
    pub owner_identity_hash: KeyHash,
    pub learned_via: GroupOwnerSource,
    pub seen_by_device_ids: Vec<u64>,
}

/// One grant kind's remembered rule number and last-raise time in `key_memory`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct SharedGrantKindEntry {
    pub kind: CommunityGrantKindKey,
    pub rule_number: u64,
    pub last_raise_at_ms: u64,
}

/// What the community owner's devices share for one owned community in `key_memory`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SharedCommunityGrantsEntry {
    pub community_id: u64,
    pub highest_number: u64,
    pub kinds: Vec<SharedGrantKindEntry>,
    pub pending_endings: Vec<PendingGrantEnding>,
}

/// Decoded `key_memory` payload (`schema_version = 1`).
///
/// Every vector is sorted by its canonical ID/name when produced by [`project_shared_memory`] so
/// identical shared content encodes to identical bytes for `shared.synced` comparison.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SharedKeyMemoryV1 {
    pub schema_version: u16,
    pub agent_id: u64,
    pub own_revocations: Vec<SignedOwnRevocation>,
    pub agents: Vec<SharedAgentEntry>,
    pub names: Vec<SharedNameEntry>,
    pub dms: Vec<SharedDmEntry>,
    pub streams: Vec<SharedStreamEntry>,
    pub group_owners: Vec<SharedGroupOwnerEntry>,
    pub community_grants: Vec<SharedCommunityGrantsEntry>,
}

/// Result of decoding raw `key_memory` plaintext bytes.
///
/// `UnsupportedVersion` is intentionally distinct from `Unreadable` so callers can show different
/// messages while refusing to overwrite the remote slot in either case.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SharedDecodeOutcome {
    V1(Box<SharedKeyMemoryV1>),
    UnsupportedVersion(u16),
    Unreadable,
}

/// Error returned when [`encode_shared_memory`] rejects an out-of-bounds payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SharedEncodeError {
    UnsupportedVersion(u16),
    LimitExceeded(&'static str),
    TooLarge { len: usize, max: usize },
    SerializeFailed,
}

impl std::fmt::Display for SharedEncodeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::UnsupportedVersion(v) => write!(f, "unsupported key_memory schema version {v}"),
            Self::LimitExceeded(field) => write!(f, "key_memory field `{field}` exceeds its bound"),
            Self::TooLarge { len, max } => {
                write!(f, "encoded key_memory is {len} bytes (maximum {max})")
            }
            Self::SerializeFailed => write!(f, "failed to encode key_memory payload"),
        }
    }
}

impl std::error::Error for SharedEncodeError {}

/// Result of [`project_shared_memory`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProjectedSharedMemory {
    pub payload: SharedKeyMemoryV1,
    pub encoded: Vec<u8>,
    pub dropped_entries: usize,
}

/// Caller-supplied inputs for [`merge_shared_memory`].
///
/// Revoked own devices are read directly from `local` after verified `own_revocations` from the
/// shared copy are added, so callers cannot accidentally pass an incomplete set.
#[derive(Debug, Clone, Copy)]
pub struct MergeSharedInput<'a> {
    pub own: OwnDevice,
    /// This agent's `local` Root public key (from keystore / `local.own.root_pubkey`), used to
    /// verify `own_revocations` directly with zero network calls.
    pub own_root_pubkey: &'a [u8],
    /// Certified own device that signed the `key_memory` slot (`SlotWriter::CertifiedDevice`).
    pub writer_device_id: u64,
    pub now_ms: u64,
}

/// Result of [`merge_shared_memory`].
///
/// Contact revocations that need server verification are queued directly in
/// `local.shared.pending_revocations` rather than duplicated here.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SharedMergeOutcome {
    /// Whether `local` changed and should be written back to disk.
    pub changed: bool,
    /// Active Root-key conflicts detected from counting shared entries (also recorded on each
    /// affected agent's `root_conflict_from_shared`).
    pub root_conflicts: Vec<(u64, SharedRootConflict)>,
    /// Own device IDs whose Root-signed revocations in `key_memory` verified under
    /// `own_root_pubkey` and were newly recorded as `DeviceState::Revoked`.
    pub newly_revoked_own_devices: Vec<u64>,
}
