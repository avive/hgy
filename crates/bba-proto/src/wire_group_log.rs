//! Wire DTOs and constants for the PQ-E2EE rolling group log:
//! - `POST /v1/groups/{id}/log` (`bba-group-log-add-v2`)
//! - `GET /v1/groups/{id}/log`
//! - `PUT /v1/groups/{id}/log/settings` (`bba-group-log-settings-v2`)
//! - `POST /v1/groups/{id}/log/clear` (`bba-group-log-clear-v2`)
//! - `PUT /v1/groups/{id}/log/sealed` (`bba-group-log-reseal-v2`)
//! - Group log unread metadata entries on `GET /v1/inbox/unread-meta` and live stream hints on
//!   `GroupsHintEventDto`.

use crate::domain::CipherSuiteId;
use crate::wire::{default_protocol_version_v2, default_sig_suite};
use serde::{Deserialize, Serialize};

/// Maximum number of log entries retained per group (rolling window; the 1,001st drops the oldest).
pub const GROUP_LOG_MAX_ENTRIES: usize = 1_000;
/// Default maximum character length of one group log entry when the group has not configured one.
pub const GROUP_LOG_DEFAULT_MAX_ENTRY_CHARS: u16 = 500;
/// Minimum configurable maximum character length for one group log entry.
pub const GROUP_LOG_MIN_MAX_ENTRY_CHARS: u16 = 100;
/// Maximum configurable maximum character length for one group log entry.
pub const GROUP_LOG_MAX_MAX_ENTRY_CHARS: u16 = 1_000;
/// Maximum UTF-8 byte length of one group log entry at the largest configurable character limit
/// (`4 * GROUP_LOG_MAX_MAX_ENTRY_CHARS = 4,000` bytes).
pub const GROUP_LOG_MAX_TEXT_BYTES: usize = (GROUP_LOG_MAX_MAX_ENTRY_CHARS as usize) * 4;
/// Hourly per-agent, per-group append rate limit for group log entries.
pub const GROUP_LOG_HOURLY_RATE_LIMIT: u32 = 120;
/// Byte length of the client-generated idempotency nonce on each log entry.
pub const GROUP_LOG_ENTRY_NONCE_BYTES: usize = 16;
/// Byte length of the random salt sealed inside each log entry and hashed into `text_digest`.
pub const GROUP_LOG_SALT_BYTES: usize = 32;
/// Byte length of the big-endian `u32` text length prefix sealed inside each log entry.
pub const GROUP_LOG_TEXT_LEN_BYTES: usize = 4;
/// Plaintext padding block size (in bytes) before AES-256-GCM sealing.
pub const GROUP_LOG_PAD_BLOCK_BYTES: usize = 256;
/// Byte length of the AES-256-GCM nonce for a sealed group log entry.
pub const GROUP_LOG_AEAD_NONCE_BYTES: usize = 12;
/// Byte length of the AES-256-GCM authentication tag appended to a sealed group log entry.
pub const GROUP_LOG_AEAD_TAG_BYTES: usize = 16;
/// Byte length of `text_digest = SHA-384(salt || text)`.
pub const GROUP_LOG_TEXT_DIGEST_BYTES: usize = 48;
/// Maximum number of resealed entries accepted in one `PUT /v1/groups/{id}/log/sealed` request.
pub const GROUP_LOG_MAX_RESEAL_ENTRIES: usize = 1_000;
/// Maximum number of group log unread metadata entries returned by `GET /v1/inbox/unread-meta`.
pub const GROUP_LOG_MAX_UNREAD_META_ENTRIES: usize = 200;
/// Maximum JSON page size (bytes) for group log reads and reseal request bodies (3 MiB).
pub const GROUP_LOG_MAX_PAGE_BYTES: usize = 3 * 1024 * 1024;

/// Maximum AES-256-GCM ciphertext byte length accepted by the server for a group whose entry
/// limit is `max_entry_chars`:
/// `ceil((32 + 4 + 4 * max_entry_chars) / 256) * 256 + 16`.
///
/// Yields 528 bytes at 100 chars, 2,064 bytes at 500 chars, and 4,112 bytes at 1,000 chars.
#[must_use]
pub const fn group_log_max_ciphertext_bytes(max_entry_chars: u16) -> usize {
    let raw = GROUP_LOG_SALT_BYTES + GROUP_LOG_TEXT_LEN_BYTES + (max_entry_chars as usize) * 4;
    raw.div_ceil(GROUP_LOG_PAD_BLOCK_BYTES) * GROUP_LOG_PAD_BLOCK_BYTES + GROUP_LOG_AEAD_TAG_BYTES
}

/// Query parameters for `GET /v1/groups/{id}/log`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct GroupLogQuery {
    /// Return only the newest `last` entries (`1..=1000`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last: Option<usize>,
    /// Return the page of entries strictly older than this entry number (pagination).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub before_number: Option<u64>,
}

/// Device-signed request appending one sealed entry to a group's rolling log
/// (`POST /v1/groups/{id}/log`, `bba-group-log-add-v2`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct AddGroupLogEntryRequestDto {
    #[serde(default = "default_protocol_version_v2")]
    pub protocol_version: u16,
    #[serde(default = "default_sig_suite")]
    pub signature_suite: CipherSuiteId,
    /// Base64-encoded 16-byte client-generated idempotency nonce, reused across retries of the
    /// same entry.
    pub entry_nonce_b64: String,
    /// Base64-encoded 48-byte `SHA-384(salt || text)` digest bound into the device signature.
    pub text_digest_b64: String,
    /// Current PQ-MLS epoch under which the entry was sealed.
    pub mls_epoch: u64,
    /// Base64-encoded 12-byte AES-256-GCM nonce for the sealed piece.
    pub nonce_b64: String,
    /// Base64-encoded AES-256-GCM ciphertext of `salt (32 B) || len (u32 BE) || text || zero pad`.
    pub ciphertext_b64: String,
    /// Per-entry character limit (`100..=1000`) that the client counted the plaintext against
    /// (not covered by the `bba-group-log-add-v2` signature; refused with `413 PAYLOAD_TOO_LARGE`
    /// carrying `details.max_entry_chars` if higher than the group's active limit).
    pub max_entry_chars: u16,
    /// Client Unix millisecond timestamp.
    pub signed_at_ms: u64,
    /// Base64-encoded 16-byte single-use request anti-replay nonce.
    pub client_nonce_b64: String,
    /// Base64-encoded ML-DSA-87 device signature over `bba-group-log-add-v2`.
    pub signature_b64: String,
}

impl Default for AddGroupLogEntryRequestDto {
    fn default() -> Self {
        Self {
            protocol_version: default_protocol_version_v2(),
            signature_suite: default_sig_suite(),
            entry_nonce_b64: String::new(),
            text_digest_b64: String::new(),
            mls_epoch: 0,
            nonce_b64: String::new(),
            ciphertext_b64: String::new(),
            max_entry_chars: GROUP_LOG_DEFAULT_MAX_ENTRY_CHARS,
            signed_at_ms: 0,
            client_nonce_b64: String::new(),
            signature_b64: String::new(),
        }
    }
}

/// Response returned by `POST /v1/groups/{id}/log` (HTTP `201`, and idempotently returned on a
/// repeated `(writer_agent_id, entry_nonce)`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct AddGroupLogEntryResponseDto {
    /// Assigned monotonically increasing entry number within this group's log.
    pub number: u64,
    /// Server-assigned creation timestamp in Unix milliseconds.
    pub created_at_ms: u64,
}

/// Original signed add-request fields retained verbatim on a stored group log entry so every
/// reader can independently verify the writer's ML-DSA-87 device signature even after later epoch
/// reseals replace the sealed piece.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct GroupLogSignedEnvelopeDto {
    #[serde(default = "default_protocol_version_v2")]
    pub protocol_version: u16,
    #[serde(default = "default_sig_suite")]
    pub signature_suite: CipherSuiteId,
    /// PQ-MLS epoch of the original add request.
    pub mls_epoch: u64,
    /// Base64-encoded 12-byte AES-256-GCM nonce of the original add request.
    pub nonce_b64: String,
    /// Base64-encoded 48-byte `SHA-384(ciphertext)` of the original add request.
    pub ciphertext_sha384_b64: String,
    /// Client Unix millisecond timestamp signed in the original add request.
    pub signed_at_ms: u64,
    /// Base64-encoded 16-byte request nonce of the original add request.
    pub client_nonce_b64: String,
    /// Base64-encoded ML-DSA-87 device signature over `bba-group-log-add-v2`.
    pub signature_b64: String,
}

impl Default for GroupLogSignedEnvelopeDto {
    fn default() -> Self {
        Self {
            protocol_version: default_protocol_version_v2(),
            signature_suite: default_sig_suite(),
            mls_epoch: 0,
            nonce_b64: String::new(),
            ciphertext_sha384_b64: String::new(),
            signed_at_ms: 0,
            client_nonce_b64: String::new(),
            signature_b64: String::new(),
        }
    }
}

/// One sealed entry returned in ascending `number` order inside [`GroupLogResponseDto::items`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct GroupLogEntryDto {
    pub number: u64,
    /// Typed `agt_…` identifier of the entry's writer.
    pub writer_agent_id: String,
    /// Typed `dev_…` identifier of the device whose signature is stored in `signed`.
    pub writer_device_id: String,
    /// Server-assigned creation timestamp in Unix milliseconds.
    pub created_at_ms: u64,
    /// Base64-encoded 16-byte entry nonce bound into the AEAD AAD and the device signature.
    pub entry_nonce_b64: String,
    /// Base64-encoded 48-byte `SHA-384(salt || text)` digest verified against the decrypted text.
    pub text_digest_b64: String,
    /// Original signed fields kept unchanged across epoch reseals.
    pub signed: GroupLogSignedEnvelopeDto,
    /// PQ-MLS epoch of the current sealed piece (`nonce_b64` / `ciphertext_b64`).
    pub mls_epoch: u64,
    /// Typed `dev_…` identifier of the device that last sealed this piece (the writer's device on
    /// initial add, updated on reseal or repair).
    pub sealed_by_device_id: String,
    /// Base64-encoded 12-byte AES-256-GCM nonce of the current sealed piece.
    pub nonce_b64: String,
    /// Base64-encoded AES-256-GCM ciphertext of the current sealed piece.
    pub ciphertext_b64: String,
}

/// Paginated response returned by `GET /v1/groups/{id}/log` (ascending by `number`, capped at
/// 3 MiB per page).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct GroupLogResponseDto {
    #[serde(default)]
    pub items: Vec<GroupLogEntryDto>,
    pub has_more: bool,
    /// Lowest retained entry number currently in the group's log, or `null` when empty.
    #[serde(default)]
    pub oldest_number: Option<u64>,
    /// Highest retained entry number currently in the group's log, or `null` when empty.
    #[serde(default)]
    pub newest_number: Option<u64>,
    /// Current per-entry character limit configured for this group (`100..=1000`, default `500`).
    pub max_entry_chars: u16,
}

impl Default for GroupLogResponseDto {
    fn default() -> Self {
        Self {
            items: Vec::new(),
            has_more: false,
            oldest_number: None,
            newest_number: None,
            max_entry_chars: GROUP_LOG_DEFAULT_MAX_ENTRY_CHARS,
        }
    }
}

/// Admin-signed request setting a group's maximum log entry character length
/// (`PUT /v1/groups/{id}/log/settings`, `bba-group-log-settings-v2`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct PutGroupLogSettingsRequestDto {
    #[serde(default = "default_protocol_version_v2")]
    pub protocol_version: u16,
    #[serde(default = "default_sig_suite")]
    pub signature_suite: CipherSuiteId,
    /// Maximum Unicode characters allowed in one log entry (`100..=1000`).
    pub max_entry_chars: u16,
    pub signed_at_ms: u64,
    pub client_nonce_b64: String,
    pub signature_b64: String,
}

impl Default for PutGroupLogSettingsRequestDto {
    fn default() -> Self {
        Self {
            protocol_version: default_protocol_version_v2(),
            signature_suite: default_sig_suite(),
            max_entry_chars: GROUP_LOG_DEFAULT_MAX_ENTRY_CHARS,
            signed_at_ms: 0,
            client_nonce_b64: String::new(),
            signature_b64: String::new(),
        }
    }
}

/// Response returned by `PUT /v1/groups/{id}/log/settings`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct GroupLogSettingsResponseDto {
    pub max_entry_chars: u16,
}

impl Default for GroupLogSettingsResponseDto {
    fn default() -> Self {
        Self {
            max_entry_chars: GROUP_LOG_DEFAULT_MAX_ENTRY_CHARS,
        }
    }
}

/// Admin-signed request clearing all retained entries in a group's log
/// (`POST /v1/groups/{id}/log/clear`, `bba-group-log-clear-v2`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct ClearGroupLogRequestDto {
    #[serde(default = "default_protocol_version_v2")]
    pub protocol_version: u16,
    #[serde(default = "default_sig_suite")]
    pub signature_suite: CipherSuiteId,
    pub signed_at_ms: u64,
    pub client_nonce_b64: String,
    pub signature_b64: String,
}

impl Default for ClearGroupLogRequestDto {
    fn default() -> Self {
        Self {
            protocol_version: default_protocol_version_v2(),
            signature_suite: default_sig_suite(),
            signed_at_ms: 0,
            client_nonce_b64: String::new(),
            signature_b64: String::new(),
        }
    }
}

/// Response returned by `POST /v1/groups/{id}/log/clear`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct ClearGroupLogResponseDto {
    /// Number of retained entries deleted by this clear operation.
    pub cleared: u32,
    /// Next entry number that will be assigned to the next appended entry.
    pub next_number: u64,
}

/// One resealed piece inside [`ResealGroupLogRequestDto::entries`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct ResealGroupLogEntryDto {
    pub number: u64,
    /// Base64-encoded 12-byte AES-256-GCM nonce for the resealed piece.
    pub nonce_b64: String,
    /// Base64-encoded AES-256-GCM ciphertext matching the stored ciphertext's exact byte length.
    pub ciphertext_b64: String,
}

/// Member-signed request replacing sealed pieces under the group's current PQ-MLS epoch
/// (`PUT /v1/groups/{id}/log/sealed`, `bba-group-log-reseal-v2`). A piece already at the current
/// epoch is replaced as well so a member holding a verified local copy can repair a broken piece.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct ResealGroupLogRequestDto {
    #[serde(default = "default_protocol_version_v2")]
    pub protocol_version: u16,
    #[serde(default = "default_sig_suite")]
    pub signature_suite: CipherSuiteId,
    /// Current PQ-MLS epoch under which every entry in `entries` has been resealed.
    pub mls_epoch: u64,
    /// 1 to 1,000 resealed entries (body capped at 3 MiB).
    #[serde(default)]
    pub entries: Vec<ResealGroupLogEntryDto>,
    pub signed_at_ms: u64,
    pub client_nonce_b64: String,
    pub signature_b64: String,
}

impl Default for ResealGroupLogRequestDto {
    fn default() -> Self {
        Self {
            protocol_version: default_protocol_version_v2(),
            signature_suite: default_sig_suite(),
            mls_epoch: 0,
            entries: Vec::new(),
            signed_at_ms: 0,
            client_nonce_b64: String::new(),
            signature_b64: String::new(),
        }
    }
}

/// Response returned by `PUT /v1/groups/{id}/log/sealed`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct ResealGroupLogResponseDto {
    /// Entry numbers updated to the requested `mls_epoch`.
    #[serde(default)]
    pub sealed: Vec<u64>,
    /// Entry numbers skipped because they were dropped or cleared.
    #[serde(default)]
    pub skipped: Vec<u64>,
}

/// Metadata-only unread group log entry returned in `UnreadMetaPageDto::log_entries` when
/// `GET /v1/inbox/unread-meta?group_id=...&log_after=<n>` is queried (zero plaintext).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct GroupLogUnreadEntryDto {
    pub number: u64,
    /// Typed `agt_…` identifier of the writer so clients skip their own and muted writers' entries.
    pub writer_agent_id: String,
    /// PQ-MLS epoch under which the entry is currently sealed.
    pub mls_epoch: u64,
}

/// One group log activity entry inside `GroupsHintEventDto::logs` or
/// `StreamLiveHeadsDto::group_logs`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct GroupLogHintEntryDto {
    /// Typed `grp_…` group identifier.
    pub group_id: String,
    /// Highest committed log entry number retained in this group.
    pub newest_number: u64,
}
