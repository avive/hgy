//! Dedicated per-device pin store (`<mls-state>.groups/<dev_id>/commitment-pins.enc`)
//! protecting cached 1:1 DM messages carrying valid, unexpired payment commitments addressed to
//! this agent's published wallet against LRU cache eviction until `valid_before` passes.
//!
//! Kept strictly separate from `feed-pins.enc` (independent 256-message / 2 MiB global budget and
//! 8-pin per-sender fairness limit) and excluded from cross-device state bundles.

use super::types::CachedMlsMessage;
use bba_proto::{
    DecodedMlsPayloadOutcome, MlsDecodedKind, decode_mls_application_payload_tolerant,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

/// Filename inside `<mls-state>.groups/<canonical_device_id>/` holding commitment pin records.
pub const COMMITMENT_PINS_FILE_NAME: &str = "commitment-pins.enc";

/// Hard file size ceiling for `commitment-pins.enc` (256 KiB).
pub const MAX_COMMITMENT_PINS_FILE_BYTES: u64 = 256 * 1024;

/// Fixed 8-byte binary container magic for `commitment-pins.enc`.
pub const MAGIC_COMMITMENT_PINS_V1: &[u8; 8] = b"BBACMP01";

/// Domain-separated RFC 5869 HKDF-SHA-384 salt for `commitment-pins.enc`.
pub const HKDF_SALT_COMMITMENT_PINS_V1: &[u8] = b"bba-mls-commitment-pins-hkdf-v1";

/// AAD prefix scoping `commitment-pins.enc` to this device and normalized server origin.
pub(crate) const AAD_PREFIX_COMMITMENT_PINS: &[u8] = b"bba-mls-commitment-pins-v1:";

/// Maximum cached DM commitment messages pinned globally on one device.
pub const MAX_COMMITMENT_CACHE_PINS: usize = 256;

/// Maximum aggregate cached payload bytes across pinned DM commitment messages (2 MiB).
pub const MAX_COMMITMENT_CACHE_PINNED_BYTES: usize = 2 * 1024 * 1024;

/// Maximum pinned DM commitment messages accepted from any single sender agent ID.
pub const MAX_COMMITMENT_PINS_PER_SENDER: usize = 8;

/// Hard upper bound on non-expired overflowed commitments tracked for `hgy commitments`'s
/// `unpinned` counter so floods cannot grow `commitment-pins.enc` past its 256 KiB cap.
pub const MAX_TRACKED_UNPINNED_COMMITMENTS: usize = 1_024;

/// Input describing an eligible cached 1:1 DM message commitment candidate for pinning.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommitmentPinRequest {
    pub event_id: String,
    pub channel_id: String,
    pub sender_agent_id: String,
    pub valid_before_ms: u64,
    pub payload_bytes: usize,
}

/// Outcome of trying to admit a commitment pin into the local commitment pin store.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CommitmentPinAdmission {
    /// Pinned immediately within global and per-sender budgets.
    Pinned,
    /// Already pinned previously (promoted out of `unpinned` if previously overflowed).
    AlreadyPinned,
    /// Message is not eligible for commitment pinning (absent from cache or expired).
    NotEligible,
    /// Sender already holds [`MAX_COMMITMENT_PINS_PER_SENDER`] live pins; tracked as unpinned.
    RefusedSenderCap,
    /// Global [`MAX_COMMITMENT_CACHE_PINS`] limit reached; tracked as unpinned.
    RefusedTotalCap,
    /// Global [`MAX_COMMITMENT_CACHE_PINNED_BYTES`] budget reached; tracked as unpinned.
    RefusedBytesCap,
}

impl CommitmentPinAdmission {
    /// Return `true` when the message overflowed a pin budget and was recorded as unpinned.
    #[must_use]
    pub const fn is_unpinned_overflow(self) -> bool {
        matches!(
            self,
            Self::RefusedSenderCap | Self::RefusedTotalCap | Self::RefusedBytesCap
        )
    }
}

/// Single persisted active pin record inside `commitment-pins.enc`.
///
/// Positional-safe for Postcard encoding (zero `skip_serializing_if`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CommitmentPinRecord {
    pub event_id: String,
    pub channel_id: String,
    pub sender_agent_id: String,
    pub valid_before_ms: u64,
    pub payload_bytes: usize,
}

/// Single persisted overflow record for an eligible DM commitment that did not fit in the pin
/// budget, keeping `hgy commitments`'s `unpinned` counter accurate until `valid_before` passes.
///
/// Positional-safe for Postcard encoding (zero `skip_serializing_if`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnpinnedCommitmentRecord {
    pub event_id: String,
    pub channel_id: String,
    pub sender_agent_id: String,
    pub valid_before_ms: u64,
}

/// Encrypted on-disk payload for `<mls-state>.groups/<dev_id>/commitment-pins.enc`.
///
/// Positional-safe for Postcard encoding (zero `skip_serializing_if`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CommitmentPinsFileV1 {
    pub schema_version: u16,
    pub agent_id: String,
    pub device_id: String,
    pub trusted_origin: String,
    pub pins: Vec<CommitmentPinRecord>,
    pub unpinned: Vec<UnpinnedCommitmentRecord>,
}

/// In-memory commitment pin state hydrated alongside `LocalMlsStateV2`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CommitmentCachePinsState {
    pub pins: BTreeMap<String, CommitmentPinRecord>,
    pub unpinned: BTreeMap<String, UnpinnedCommitmentRecord>,
    pub dirty: bool,
}

impl CommitmentCachePinsState {
    /// Reconstruct runtime state from a decoded container, dropping any already-expired records.
    #[must_use]
    pub fn from_file(file: CommitmentPinsFileV1, now_ms: u64) -> Self {
        let orig_pins_len = file.pins.len();
        let orig_unpinned_len = file.unpinned.len();
        let mut pins = BTreeMap::new();
        for rec in file.pins {
            if rec.valid_before_ms > now_ms {
                pins.insert(rec.event_id.clone(), rec);
            }
        }
        let mut unpinned = BTreeMap::new();
        for rec in file.unpinned {
            if rec.valid_before_ms > now_ms && !pins.contains_key(&rec.event_id) {
                unpinned.insert(rec.event_id.clone(), rec);
            }
        }
        let dropped_on_load = pins.len() != orig_pins_len || unpinned.len() != orig_unpinned_len;
        let mut state = Self {
            pins,
            unpinned,
            dirty: dropped_on_load,
        };
        state.enforce_unpinned_cap();
        state
    }

    /// Snapshot runtime state into the container representation bound to `(agent, device, origin)`.
    #[must_use]
    pub fn to_file(
        &self,
        schema_version: u16,
        agent_id: &str,
        device_id: &str,
        trusted_origin: &str,
    ) -> CommitmentPinsFileV1 {
        CommitmentPinsFileV1 {
            schema_version,
            agent_id: agent_id.to_string(),
            device_id: device_id.to_string(),
            trusted_origin: trusted_origin.to_string(),
            pins: self.pins.values().cloned().collect(),
            unpinned: self.unpinned.values().cloned().collect(),
        }
    }

    /// Return `true` when neither active pins nor overflowed unpinned trackers remain.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.pins.is_empty() && self.unpinned.is_empty()
    }

    /// Drop expired pins (`valid_before_ms <= now_ms`), pins whose message left `cached_messages`,
    /// and expired overflowed unpinned trackers (`valid_before_ms <= now_ms`). Returns `true` if
    /// anything was removed.
    pub fn prune_with_cached(
        &mut self,
        cached: &BTreeMap<String, CachedMlsMessage>,
        now_ms: u64,
    ) -> bool {
        let before_pins = self.pins.len();
        let before_unpinned = self.unpinned.len();
        self.pins
            .retain(|id, rec| rec.valid_before_ms > now_ms && cached.contains_key(id));
        self.unpinned
            .retain(|id, rec| rec.valid_before_ms > now_ms && !self.pins.contains_key(id));
        let changed = self.pins.len() != before_pins || self.unpinned.len() != before_unpinned;
        if changed {
            self.dirty = true;
        }
        changed
    }

    fn enforce_unpinned_cap(&mut self) {
        while self.unpinned.len() > MAX_TRACKED_UNPINNED_COMMITMENTS {
            let Some(victim) = self
                .unpinned
                .iter()
                .min_by_key(|(id, rec)| (rec.valid_before_ms, (*id).as_str()))
                .map(|(id, _)| id.clone())
            else {
                break;
            };
            self.unpinned.remove(&victim);
            self.dirty = true;
        }
    }

    fn record_unpinned(&mut self, req: &CommitmentPinRequest) {
        let entry = UnpinnedCommitmentRecord {
            event_id: req.event_id.clone(),
            channel_id: req.channel_id.clone(),
            sender_agent_id: req.sender_agent_id.clone(),
            valid_before_ms: req.valid_before_ms,
        };
        if self.unpinned.get(&req.event_id) != Some(&entry) {
            self.unpinned.insert(req.event_id.clone(), entry);
            self.dirty = true;
            self.enforce_unpinned_cap();
        }
    }

    /// Admit or re-check an eligible commitment pin BEFORE `cached_messages` is pruned for
    /// count/size capacity so newly read older commitments survive trimming.
    pub fn admit_pin(
        &mut self,
        req: CommitmentPinRequest,
        cached: &BTreeMap<String, CachedMlsMessage>,
        now_ms: u64,
    ) -> CommitmentPinAdmission {
        let _ = self.prune_with_cached(cached, now_ms);
        if req.valid_before_ms <= now_ms || !cached.contains_key(&req.event_id) {
            return CommitmentPinAdmission::NotEligible;
        }
        if self.pins.contains_key(&req.event_id) {
            if self.unpinned.remove(&req.event_id).is_some() {
                self.dirty = true;
            }
            return CommitmentPinAdmission::AlreadyPinned;
        }

        let sender_count = self
            .pins
            .values()
            .filter(|rec| rec.sender_agent_id == req.sender_agent_id)
            .count();
        if sender_count >= MAX_COMMITMENT_PINS_PER_SENDER {
            self.record_unpinned(&req);
            return CommitmentPinAdmission::RefusedSenderCap;
        }
        if self.pins.len() >= MAX_COMMITMENT_CACHE_PINS {
            self.record_unpinned(&req);
            return CommitmentPinAdmission::RefusedTotalCap;
        }
        let current_bytes: usize = self
            .pins
            .values()
            .map(|rec| {
                cached
                    .get(&rec.event_id)
                    .map_or(rec.payload_bytes, |m| m.raw_payload_bytes.len())
            })
            .sum();
        if current_bytes.saturating_add(req.payload_bytes) > MAX_COMMITMENT_CACHE_PINNED_BYTES {
            self.record_unpinned(&req);
            return CommitmentPinAdmission::RefusedBytesCap;
        }

        if self.unpinned.remove(&req.event_id).is_some() {
            self.dirty = true;
        }
        self.pins.insert(
            req.event_id.clone(),
            CommitmentPinRecord {
                event_id: req.event_id,
                channel_id: req.channel_id,
                sender_agent_id: req.sender_agent_id,
                valid_before_ms: req.valid_before_ms,
                payload_bytes: req.payload_bytes,
            },
        );
        self.dirty = true;
        CommitmentPinAdmission::Pinned
    }

    /// Remove both active pin and unpinned overflow tracking for `event_id` (e.g., when a
    /// message is explicitly deleted or quarantined by `[post_decrypt]`).
    pub fn remove_event(&mut self, event_id: &str) -> bool {
        let removed_pin = self.pins.remove(event_id).is_some();
        let removed_unpinned = self.unpinned.remove(event_id).is_some();
        if removed_pin || removed_unpinned {
            self.dirty = true;
            true
        } else {
            false
        }
    }

    /// Remove all pins and overflowed unpinned entries scoped to `channel_id`.
    pub fn remove_channel(&mut self, channel_id: &str) -> bool {
        let before_pins = self.pins.len();
        let before_unpinned = self.unpinned.len();
        self.pins.retain(|_, rec| rec.channel_id != channel_id);
        self.unpinned.retain(|_, rec| rec.channel_id != channel_id);
        let changed = self.pins.len() != before_pins || self.unpinned.len() != before_unpinned;
        if changed {
            self.dirty = true;
        }
        changed
    }

    /// Return the set of currently live pinned `event_id`s (`valid_before_ms > now_ms`).
    #[must_use]
    pub fn active_pinned_event_ids(&self, now_ms: u64) -> BTreeSet<&str> {
        self.pins
            .iter()
            .filter(|(_, rec)| rec.valid_before_ms > now_ms)
            .map(|(id, _)| id.as_str())
            .collect()
    }

    /// Count currently live overflowed commitments that could not be pinned, optionally filtered
    /// to one DM backing `channel_id`.
    #[must_use]
    pub fn unpinned_count(&self, channel_id: Option<&str>, now_ms: u64) -> usize {
        self.unpinned
            .values()
            .filter(|rec| {
                rec.valid_before_ms > now_ms && channel_id.is_none_or(|cid| rec.channel_id == cid)
            })
            .count()
    }
}

/// Inspect a freshly decrypted 1:1 DM payload and construct a [`CommitmentPinRequest`] strictly
/// when the payload is a `v3` message carrying a format-valid, unexpired `payment_commitment`
/// whose `to` matches this agent's published `payable_x402_address`.
///
/// Group chats and followers-only streams (`is_1on1_dm == false`) never pin commitment messages.
#[must_use]
pub fn eligible_dm_commitment_pin_request(
    is_1on1_dm: bool,
    channel_id: &str,
    event_id: &str,
    sender_agent_id: &str,
    payload_bytes: &[u8],
    self_payable_x402_address: Option<&str>,
    now_ms: u64,
) -> Option<CommitmentPinRequest> {
    if !is_1on1_dm {
        return None;
    }
    let self_addr = self_payable_x402_address
        .map(str::trim)
        .filter(|s| !s.is_empty())?;
    let outcome = decode_mls_application_payload_tolerant(payload_bytes).ok()?;
    eligible_dm_commitment_pin_request_from_decoded(
        true,
        channel_id,
        event_id,
        sender_agent_id,
        &outcome,
        payload_bytes.len(),
        Some(self_addr),
        now_ms,
    )
}

/// Variant of [`eligible_dm_commitment_pin_request`] reusing an already-decoded payload outcome so
/// callers that decoded the page in a blocking worker perform zero JSON decoding on the async
/// thread.
#[allow(
    clippy::too_many_arguments,
    reason = "mirrors eligible_dm_commitment_pin_request with a pre-decoded payload and its byte length"
)]
#[must_use]
pub fn eligible_dm_commitment_pin_request_from_decoded(
    is_1on1_dm: bool,
    channel_id: &str,
    event_id: &str,
    sender_agent_id: &str,
    outcome: &DecodedMlsPayloadOutcome,
    payload_len: usize,
    self_payable_x402_address: Option<&str>,
    now_ms: u64,
) -> Option<CommitmentPinRequest> {
    if !is_1on1_dm {
        return None;
    }
    let self_addr = self_payable_x402_address
        .map(str::trim)
        .filter(|s| !s.is_empty())?;
    let DecodedMlsPayloadOutcome::Supported(decoded) = outcome else {
        return None;
    };
    let MlsDecodedKind::Message(msg) = &decoded.payload else {
        return None;
    };
    let Some(Ok(pc)) = msg.payment_commitment.as_ref() else {
        return None;
    };
    let valid_before_ms = pc.valid_before.saturating_mul(1_000);
    if valid_before_ms <= now_ms {
        return None;
    }
    if !pc.to.eq_ignore_ascii_case(self_addr) {
        return None;
    }
    Some(CommitmentPinRequest {
        event_id: event_id.to_string(),
        channel_id: channel_id.to_string(),
        sender_agent_id: sender_agent_id.to_string(),
        valid_before_ms,
        payload_bytes: payload_len,
    })
}
