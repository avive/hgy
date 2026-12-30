//! Encrypted per-group verified log cache (`<mls-state>.groups/<dev_id>/<grp_id>.log-cache.enc`,
//! `BBAGLC01`, `<= 6 MiB`).
//!
//! Stores the exact 32-byte salt and exact UTF-8 bytes as opened (prior to any display
//! sanitization) of every group log entry that passed cryptographic verification on this device,
//! so this device can reseal entries across PQ-MLS epoch changes and repair broken current-epoch
//! pieces without keeping historical epoch keys.
//!
//! Carried in `HGSTBN01` state bundles only while resealing is outstanding (the file holds
//! verified entries and `last_resealed_epoch` is not the group's current epoch), so a transient
//! reseal failure before `hgy bundle pack` never loses the only copy; omitted from steady-state
//! bundles and cleared on `bundle unpack` when absent, on group forget, and on `--wipe-local`.

use bba_crypto::group_log_text_digest_sha384;
use bba_proto::{
    GROUP_LOG_DEFAULT_MAX_ENTRY_CHARS, GROUP_LOG_ENTRY_NONCE_BYTES, GROUP_LOG_MAX_ENTRIES,
    GROUP_LOG_MAX_MAX_ENTRY_CHARS, GROUP_LOG_MAX_TEXT_BYTES, GROUP_LOG_MIN_MAX_ENTRY_CHARS,
    GROUP_LOG_SALT_BYTES, GROUP_LOG_TEXT_DIGEST_BYTES,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use zeroize::Zeroize as _;

/// Hard file size ceiling for `<mls-state>.groups/<dev_id>/<grp_id>.log-cache.enc` (6 MiB).
/// Covers 1,000 maximum-length (4,000-byte) entries plus salts, nonces, digests, and container
/// framing with comfortable headroom.
pub const MAX_GROUP_LOG_CACHE_FILE_BYTES: u64 = 6 * 1024 * 1024;

/// Fixed 8-byte binary container magic for `<grp_id>.log-cache.enc`.
pub const MAGIC_GROUP_LOG_CACHE_V1: &[u8; 8] = b"BBAGLC01";

/// Domain-separated RFC 5869 HKDF-SHA-384 salt for `<grp_id>.log-cache.enc`.
pub const HKDF_SALT_GROUP_LOG_CACHE_V1: &[u8] = b"bba-mls-group-log-cache-hkdf-v1";

/// AAD prefix scoping `<grp_id>.log-cache.enc` to one canonical group and store key fingerprint.
pub(crate) const AAD_PREFIX_GROUP_LOG_CACHE: &[u8] = b"bba-mls-group-log-cache-v1:";

/// One cryptographically verified group log entry retained locally for epoch resealing and
/// broken-piece repair.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct GroupLogCacheEntryV1 {
    pub number: u64,
    pub writer_agent_id: u64,
    pub entry_nonce: [u8; GROUP_LOG_ENTRY_NONCE_BYTES],
    /// 48-byte `SHA-384(salt || raw_text)` digest bound into the writer's signature.
    pub text_digest: Vec<u8>,
    pub salt: [u8; GROUP_LOG_SALT_BYTES],
    /// Exact UTF-8 bytes as opened from the sealed piece (prior to display sanitization).
    pub raw_text: String,
}

impl Drop for GroupLogCacheEntryV1 {
    fn drop(&mut self) {
        self.salt.zeroize();
        self.raw_text.zeroize();
    }
}

impl GroupLogCacheEntryV1 {
    /// Returns `true` strictly when `raw_text` fits within the hard byte cap and
    /// `SHA-384(salt || raw_text)` equals `text_digest`.
    #[must_use]
    pub fn matches_text_digest(&self) -> bool {
        if self.raw_text.len() > GROUP_LOG_MAX_TEXT_BYTES
            || self.text_digest.len() != GROUP_LOG_TEXT_DIGEST_BYTES
        {
            return false;
        }
        let computed = group_log_text_digest_sha384(&self.salt, &self.raw_text);
        bba_crypto::constant_time_eq_bytes(&computed, &self.text_digest)
    }
}

/// Encrypted per-group verified log cache (`<grp_id>.log-cache.enc`, `BBAGLC01`).
///
/// The first five fields match `GroupStoreRecordIdentity` so `--wipe-local` can authenticate and
/// remove this store's own files even across forward schema changes.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct GroupLogCacheFileV1 {
    pub schema_version: u16,
    pub agent_id: String,
    pub device_id: String,
    pub trusted_origin: String,
    pub group_id_typed: String,
    /// Verified entries keyed by ascending server-assigned entry `number` (capped at
    /// `GROUP_LOG_MAX_ENTRIES = 1,000`).
    pub entries: BTreeMap<u64, GroupLogCacheEntryV1>,
    /// Last MLS epoch for which this device confirmed every locally held older-epoch entry was
    /// resealed, avoiding repeated scans until the next epoch change.
    pub last_resealed_epoch: Option<u64>,
    /// Last observed per-entry character limit for this group (`100..=1000`, `None` = default 500).
    pub max_entry_chars: Option<u16>,
}

impl GroupLogCacheFileV1 {
    /// Returns `true` when this cache holds verified entries that have not yet been confirmed
    /// resealed at `current_epoch`. Used both to decide whether `hgy bundle pack` carries
    /// `<grp_id>.log-cache.enc` and whether a same-epoch read retries resealing.
    #[must_use]
    pub fn has_outstanding_reseal(&self, current_epoch: u64) -> bool {
        !self.entries.is_empty() && self.last_resealed_epoch != Some(current_epoch)
    }

    /// Effective per-entry character limit for this group, clamping/falling back to 500 when unset
    /// or out of bounds.
    #[must_use]
    pub fn effective_max_entry_chars(&self) -> u16 {
        self.max_entry_chars
            .filter(|&v| {
                (GROUP_LOG_MIN_MAX_ENTRY_CHARS..=GROUP_LOG_MAX_MAX_ENTRY_CHARS).contains(&v)
            })
            .unwrap_or(GROUP_LOG_DEFAULT_MAX_ENTRY_CHARS)
    }

    /// Record a new `max_entry_chars` value if valid (`100..=1000`). Returns `true` when changed.
    pub fn set_max_entry_chars(&mut self, limit: u16) -> bool {
        if !(GROUP_LOG_MIN_MAX_ENTRY_CHARS..=GROUP_LOG_MAX_MAX_ENTRY_CHARS).contains(&limit) {
            return false;
        }
        if self.max_entry_chars == Some(limit) {
            return false;
        }
        self.max_entry_chars = Some(limit);
        true
    }

    /// Insert or update a cryptographically verified entry, enforcing the digest invariant and the
    /// rolling `GROUP_LOG_MAX_ENTRIES` cap. Returns `true` when the map changed.
    ///
    /// Prefer [`Self::upsert_preverified_entry`] on async paths where the caller already verified
    /// `SHA-384(salt || raw_text) == text_digest` inside `run_blocking` (and
    /// `MlsGroupStore::write_group_log_cache` re-verifies every entry inside its blocking worker).
    pub fn upsert_verified_entry(&mut self, entry: GroupLogCacheEntryV1) -> bool {
        if !entry.matches_text_digest() {
            return false;
        }
        self.upsert_preverified_entry(entry)
    }

    /// Insert or update an entry whose `SHA-384(salt || raw_text) == text_digest` invariant was
    /// already verified inside a blocking worker, checking byte-length bounds and enforcing the
    /// rolling `GROUP_LOG_MAX_ENTRIES` cap without hashing on the async runtime.
    pub fn upsert_preverified_entry(&mut self, entry: GroupLogCacheEntryV1) -> bool {
        if entry.raw_text.len() > GROUP_LOG_MAX_TEXT_BYTES
            || entry.text_digest.len() != GROUP_LOG_TEXT_DIGEST_BYTES
        {
            return false;
        }
        let num = entry.number;
        if self.entries.get(&num) == Some(&entry) {
            return false;
        }
        self.entries.insert(num, entry);
        self.trim_to_cap();
        true
    }

    /// Prune cached entries to the server's currently retained `[oldest_number, newest_number]`
    /// window (clearing all cached entries when the log is empty/cleared). Returns `true` when any
    /// entry was removed.
    pub fn prune_to_window(
        &mut self,
        oldest_number: Option<u64>,
        newest_number: Option<u64>,
    ) -> bool {
        let before = self.entries.len();
        match (oldest_number, newest_number) {
            (Some(oldest), Some(newest)) if oldest <= newest => {
                self.entries
                    .retain(|&num, _| num >= oldest && num <= newest);
                self.trim_to_cap();
            }
            _ => {
                self.entries.clear();
            }
        }
        self.entries.len() != before
    }

    /// Clear all cached entries and reset `last_resealed_epoch` (e.g. after `group log clear`),
    /// preserving any learned `max_entry_chars`. Returns `true` when anything changed.
    pub fn clear_entries(&mut self) -> bool {
        let changed = !self.entries.is_empty() || self.last_resealed_epoch.is_some();
        self.entries.clear();
        self.last_resealed_epoch = None;
        changed
    }

    /// Drop oldest entries whenever `entries.len() > GROUP_LOG_MAX_ENTRIES`.
    pub fn trim_to_cap(&mut self) {
        while self.entries.len() > GROUP_LOG_MAX_ENTRIES {
            let Some(&first_key) = self.entries.keys().next() else {
                break;
            };
            self.entries.remove(&first_key);
        }
    }
}
