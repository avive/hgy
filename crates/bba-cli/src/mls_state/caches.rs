//! Bounded local caches, rollback protection, pending-undecrypted queues, watermarks, and
//! size-aware disposable eviction helpers on [`LocalMlsStateV2`].

use super::commitment_pins::{CommitmentPinAdmission, CommitmentPinRequest};
use super::types::{
    CachedMlsMessage, DocCacheOverflowReason, IrreplaceablePendingUsage, LocalDocPolicySnapshot,
    LocalDocRollbackSnapshot, LocalMlsStateV2, MAX_CACHED_MLS_MESSAGE_BYTES,
    MAX_CACHED_MLS_MESSAGES, MAX_FEED_CACHE_PINNED_BYTES, MAX_FEED_CACHE_PINS,
    MAX_FORWARD_DISTANCE_PENDING_PER_CHANNEL, MAX_HOOK_DEFERRED_RETAIN_MS, MAX_LOCAL_DOC_DOCS,
    MAX_LOCAL_DOC_TOTAL_BYTES, MAX_LOCAL_SNAPSHOTS_PER_DOC, MAX_PENDING_SCHEDULED_DM_REQUESTS,
    MAX_PENDING_UNDECRYPTED_PER_CHANNEL, MAX_PENDING_UNDECRYPTED_PER_CHANNEL_BYTES,
    MAX_PENDING_UNDECRYPTED_TOTAL_BYTES, MAX_TOPIC_RECEIVE_SNAPSHOTS,
    MAX_TOPIC_RECEIVE_SNAPSHOTS_TOTAL_BYTES, MAX_TRACKED_WELCOME_FAILURES,
    MAX_UNFILTERED_READ_WATERMARKS, PENDING_SCHEDULED_DM_TTL_MS, PENDING_UNDECRYPTED_RETRY_TTL_MS,
    PendingScheduledDmRequest, PersistedMlsGroupState, PersistedPendingUndecryptedMessage,
    PersistedTopicReceiveState, UnfilteredReadWatermark, canonical_channel_cache_id,
    latest_pin_channel, latest_pin_key,
};
use bba_proto::EncryptedGroupMessageViewDto;
use std::collections::{BTreeMap, BTreeSet};
use zeroize::Zeroize as _;

/// Marker stored locally in `EncryptedGroupMessageViewDto.signing_domain` for unmuted
/// burned-on-read `SealedInboxItemDto` deliveries staged into
/// `LocalMlsStateV2::pending_undecrypted_messages` by `hgy inbox --json`, so a follow-up
/// `hgy inbox --json` retries `[post_decrypt]` hook failures or broken-pipe outputs without
/// disturbing unrelated `dm read` / `group read` entries.
pub const BURNED_INBOX_SIGNING_DOMAIN: &str = "hgy-inbox-burned";

/// Marker for burned-on-read inbox items that entered `pending_undecrypted_messages` during a
/// filtered inspection (`--include-filtered` / `--no-filter`), ensuring they are never surfaced
/// on subsequent default (unfiltered) `hgy inbox --json` runs.
pub const BURNED_INBOX_FILTERED_SIGNING_DOMAIN: &str = "hgy-inbox-burned-filtered";

/// Marker for burned-on-read `hgy watch` deliveries absorbed from `<mls-state>.burned-watch.enc`
/// and materialized before an MLS ratchet or epoch advancement retires their keys. Invisible to
/// channel readers and `hgy inbox`; read back and drained by `hgy watch --replay-dlq`.
pub const BURNED_WATCH_SIGNING_DOMAIN: &str = "hgy-watch-burned";

/// Returns `true` when `signing_domain` identifies a burned-on-read inbox delivery staged into
/// `pending_undecrypted_messages` by `hgy inbox`.
#[must_use]
pub fn is_burned_inbox_signing_domain(signing_domain: Option<&str>) -> bool {
    matches!(
        signing_domain,
        Some(BURNED_INBOX_SIGNING_DOMAIN | BURNED_INBOX_FILTERED_SIGNING_DOMAIN)
    )
}

/// Returns `true` when `signing_domain` identifies a burned-on-read `hgy watch` delivery absorbed
/// into `pending_undecrypted_messages` to survive MLS key advancement until `--replay-dlq`.
#[must_use]
pub fn is_burned_watch_signing_domain(signing_domain: Option<&str>) -> bool {
    matches!(signing_domain, Some(BURNED_WATCH_SIGNING_DOMAIN))
}

/// Returns `true` when `signing_domain` identifies ANY staged burned delivery (`hgy inbox` or
/// `hgy watch`) stored in `pending_undecrypted_messages` keyed by inbox `event_id`.
#[must_use]
pub fn is_staged_burned_signing_domain(signing_domain: Option<&str>) -> bool {
    is_burned_inbox_signing_domain(signing_domain) || is_burned_watch_signing_domain(signing_domain)
}

/// Returns `true` when `wire` was staged into `pending_undecrypted_messages` by `hgy inbox`
/// (whose `msg_id` holds the inbox `event_id` rather than a group message ID and whose
/// `sender_agent_id` is empty until decrypted).
#[must_use]
pub fn is_burned_inbox_kept_wire(wire: &EncryptedGroupMessageViewDto) -> bool {
    is_burned_inbox_signing_domain(wire.signing_domain.as_deref())
}

/// Returns `true` when `wire` is ANY staged burned delivery (`hgy inbox` or `hgy watch`), whose
/// `msg_id` holds an inbox `event_id` rather than a channel message ID. `hgy dm read`,
/// `hgy group read`, `hgy feed read`, and `hgy watch` skip these rows so catching up on earlier
/// messages never mangles or deletes retained burned deliveries.
#[must_use]
pub fn is_staged_burned_kept_wire(wire: &EncryptedGroupMessageViewDto) -> bool {
    is_staged_burned_signing_domain(wire.signing_domain.as_deref())
}

/// Returns `true` when `entry` is a burned-on-read inbox delivery staged into
/// `pending_undecrypted_messages` by `hgy inbox`.
#[must_use]
pub fn is_burned_inbox_pending_entry(entry: &PersistedPendingUndecryptedMessage) -> bool {
    serde_json::from_slice::<EncryptedGroupMessageViewDto>(&entry.wire_dto_json)
        .ok()
        .is_some_and(|dto| is_burned_inbox_kept_wire(&dto))
}

/// Returns `true` when `entry` is a burned-on-read `hgy watch` delivery staged into
/// `pending_undecrypted_messages` (`hgy-watch-burned`).
#[must_use]
pub fn is_burned_watch_pending_entry(entry: &PersistedPendingUndecryptedMessage) -> bool {
    serde_json::from_slice::<EncryptedGroupMessageViewDto>(&entry.wire_dto_json)
        .ok()
        .is_some_and(|dto| is_burned_watch_signing_domain(dto.signing_domain.as_deref()))
}

/// Returns `true` when `entry` is ANY staged burned delivery (`hgy inbox` or `hgy watch`) stored
/// in `pending_undecrypted_messages`.
#[must_use]
pub fn is_staged_burned_pending_entry(entry: &PersistedPendingUndecryptedMessage) -> bool {
    serde_json::from_slice::<EncryptedGroupMessageViewDto>(&entry.wire_dto_json)
        .ok()
        .is_some_and(|dto| is_staged_burned_kept_wire(&dto))
}

/// Extra JSON key preserved inside [`PersistedPendingUndecryptedMessage::wire_dto_json`] to carry
/// a kept message's receipt-time server retention cutoff without changing `mls-state.enc`'s
/// positional Postcard layout.
const KEPT_SERVER_RETAIN_UNTIL_MS_KEY: &str = "hgy_server_retain_until_ms";

/// Extra JSON key preserved by `burned_spool.rs` / `mls_chat.rs` for staged burned watch rows.
const KEPT_GROUP_MSG_ID_KEY: &str = "group_msg_id";

/// First-receipt 15-minute callback-failure DLQ cutoffs persisted inside `wire_dto_json` for
/// disappearing kept messages so longer timers (e.g. 1 h, 48 h) retain their full kept-message
/// lifetime while a later failed callback retry can never slide its 15-minute DLQ retention window
/// past first receipt + 15 min.
const KEPT_DLQ_RETAIN_UNTIL_MS_KEY: &str = "hgy_dlq_retain_until_ms";
const KEPT_DLQ_SERVER_RETAIN_UNTIL_MS_KEY: &str = "hgy_dlq_server_retain_until_ms";
/// Receipt wall-clock pair (`now_ms` and optional HTTP `Date` server clock at first receipt) plus
/// whether staging (`!hook_deferred`) shortened this kept copy's deadline below its full
/// `hook_deferred` lifetime (for example via `PENDING_SCHEDULED_DM_TTL_MS` or a 15-minute
/// retry/forward-distance window), stored inside `wire_dto_json` so offline (`server_now_ms =
/// None`) hook failures only promote copies that were actually shortened at staging and always
/// derive the longer deadline in local clock units from the saved receipt clock pair.
const KEPT_RECEIPT_LOCAL_MS_KEY: &str = "hgy_receipt_local_ms";
const KEPT_RECEIPT_SERVER_MS_KEY: &str = "hgy_receipt_server_ms";
const KEPT_STAGED_24H_CAPPED_KEY: &str = "hgy_staged_24h_capped";

/// Extra JSON key persisted inside [`PersistedPendingUndecryptedMessage::wire_dto_json`] to mark a
/// same-epoch message whose sender ratchet generation fell past OpenMLS's out-of-order window
/// (`TooDistantInThePast`) without ever being decrypted on this device, kept until a reader
/// displays `unavailable_past_generation_forward_secrecy` and flushes stdout cleanly (Step 4).
const KEPT_PAST_GEN_UNREADABLE_KEY: &str = "hgy_past_gen_unreadable";

/// Returns `true` when `entry` is a kept `unavailable_past_generation_forward_secrecy` notice
/// awaiting display and stdout flush (Step 4).
#[must_use]
pub fn is_past_gen_unreadable_pending_entry(entry: &PersistedPendingUndecryptedMessage) -> bool {
    entry.decrypted_plaintext.is_none()
        && !entry.hook_deferred
        && serde_json::from_slice::<serde_json::Value>(&entry.wire_dto_json)
            .ok()
            .and_then(|v| {
                v.get(KEPT_PAST_GEN_UNREADABLE_KEY)
                    .and_then(serde_json::Value::as_bool)
            })
            == Some(true)
}

impl PersistedPendingUndecryptedMessage {
    /// Receipt-time server retention cutoff persisted inside `wire_dto_json`, if any.
    #[must_use]
    pub fn kept_server_retain_until_ms(&self) -> Option<u64> {
        serde_json::from_slice::<serde_json::Value>(&self.wire_dto_json)
            .ok()?
            .get(KEPT_SERVER_RETAIN_UNTIL_MS_KEY)
            .and_then(serde_json::Value::as_u64)
    }

    /// Receipt-anchored 15-minute local callback-failure DLQ cutoff persisted inside
    /// `wire_dto_json` for disappearing kept messages, independent of the message's own longer
    /// kept-storage lifetime.
    #[must_use]
    pub fn kept_dlq_retain_until_ms(&self) -> Option<u64> {
        serde_json::from_slice::<serde_json::Value>(&self.wire_dto_json)
            .ok()?
            .get(KEPT_DLQ_RETAIN_UNTIL_MS_KEY)
            .and_then(serde_json::Value::as_u64)
    }

    /// Receipt-anchored 15-minute server-clock callback-failure DLQ cutoff persisted inside
    /// `wire_dto_json` for disappearing kept messages, independent of the message's own longer
    /// kept-storage lifetime.
    #[must_use]
    pub fn kept_dlq_server_retain_until_ms(&self) -> Option<u64> {
        serde_json::from_slice::<serde_json::Value>(&self.wire_dto_json)
            .ok()?
            .get(KEPT_DLQ_SERVER_RETAIN_UNTIL_MS_KEY)
            .and_then(serde_json::Value::as_u64)
    }

    /// Local receipt timestamp persisted inside `wire_dto_json`, if any.
    #[must_use]
    pub fn kept_receipt_local_ms(&self) -> Option<u64> {
        serde_json::from_slice::<serde_json::Value>(&self.wire_dto_json)
            .ok()?
            .get(KEPT_RECEIPT_LOCAL_MS_KEY)
            .and_then(serde_json::Value::as_u64)
    }

    /// HTTP `Date` server clock persisted inside `wire_dto_json` at receipt, if any.
    #[must_use]
    pub fn kept_receipt_server_ms(&self) -> Option<u64> {
        serde_json::from_slice::<serde_json::Value>(&self.wire_dto_json)
            .ok()?
            .get(KEPT_RECEIPT_SERVER_MS_KEY)
            .and_then(serde_json::Value::as_u64)
    }

    /// Whether staging (`!hook_deferred`, `delete_after_read_ms != Some(0)`) shortened this kept
    /// copy below its full `hook_deferred` lifetime (e.g., via the 24-hour staging ceiling or a
    /// 15-minute retry/forward-distance window).
    #[must_use]
    pub fn kept_staged_24h_capped(&self) -> bool {
        serde_json::from_slice::<serde_json::Value>(&self.wire_dto_json)
            .ok()
            .and_then(|v| {
                v.get(KEPT_STAGED_24H_CAPPED_KEY)
                    .and_then(serde_json::Value::as_bool)
            })
            == Some(true)
    }
}

/// Server-clock hard expiry (`created_at_ms + expires_in_ms`) when `expires_in_ms` is set.
/// Kept distinct from `expires_at_ms` because on zero-delay burn-on-read messages
/// (`delete_after_read_ms == Some(0)`), the server stamps `expires_at_ms` to the immediate burn
/// time rather than keeping the message's longer finite TTL.
#[must_use]
pub fn hard_expiry_server_deadline_ms(dto: &EncryptedGroupMessageViewDto) -> Option<u64> {
    dto.expires_in_ms
        .map(|ttl| dto.created_at_ms.saturating_add(ttl))
}

/// Hard expiry (`created_at_ms + expires_in_ms`) translated into `now_ms`'s local wall clock
/// whenever `server_now_ms` is present (falling back to the raw server timestamp otherwise).
#[must_use]
pub fn hard_expiry_local_deadline_ms(
    dto: &EncryptedGroupMessageViewDto,
    now_ms: u64,
    server_now_ms: Option<u64>,
) -> Option<u64> {
    hard_expiry_server_deadline_ms(dto).map(|srv_exp| match server_now_ms {
        Some(srv_now) => {
            crate::inbox_recovery::translate_server_deadline_to_local(srv_exp, srv_now, now_ms)
        }
        None => srv_exp,
    })
}

/// Return `true` when `dto` has reached its server-clock wire `expires_at_ms` (for non-zero-delay
/// messages) or its hard `created_at_ms + expires_in_ms` expiry (for ALL messages, including
/// `delete_after_read_ms == Some(0)`).
#[must_use]
pub fn is_dto_hard_or_wire_expired_on_server(
    dto: &EncryptedGroupMessageViewDto,
    server_check_now: u64,
) -> bool {
    if dto.delete_after_read_ms != Some(0)
        && dto.expires_at_ms > 0
        && dto.expires_at_ms <= server_check_now
    {
        return true;
    }
    hard_expiry_server_deadline_ms(dto).is_some_and(|hard| hard <= server_check_now)
}

/// Recover the receipt-time translated local hard cutoff for an older kept zero-delay
/// burn-on-read (`delete_after_read_ms == Some(0)`) row whose persisted
/// `hgy_server_retain_until_ms` stayed at the 15-minute retry window rather than clamping to
/// `created_at_ms + expires_in_ms` (`kept_srv > hard_srv`). Subtracting the server-domain
/// overshoot preserves the prior clock translation without ever comparing raw server timestamps
/// against skewed local clocks.
#[must_use]
pub fn reconstructed_unclamped_dar0_hard_local_deadline_ms(
    entry: &PersistedPendingUndecryptedMessage,
    dto: &EncryptedGroupMessageViewDto,
) -> Option<u64> {
    if dto.delete_after_read_ms != Some(0) {
        return None;
    }
    let hard_srv = hard_expiry_server_deadline_ms(dto)?;
    let kept_srv = entry.kept_server_retain_until_ms()?;
    if kept_srv <= hard_srv {
        return None;
    }
    let overshoot = kept_srv.saturating_sub(hard_srv);
    Some(entry.retain_until_ms.saturating_sub(overshoot))
}

/// Return `true` when transitioning an existing cleanly staged (`!was_hook_deferred`)
/// non-zero-delay entry whose staged deadline was actually shortened below its `hook_deferred`
/// lifetime (`was_staged_24h_capped == true`, e.g., via the 24-hour staging ceiling or a 15-minute
/// retry/forward-distance window) to `new_hook_deferred == true`. A `> 24 h` TTL copy fetched near
/// expiry with `<= 24 h` remaining was never shortened at staging, so this returns `false` and
/// offline re-screens preserve its receipt-time translated deadlines unchanged.
#[must_use]
pub fn should_promote_staged_hook_deferred_row(
    was_staged_24h_capped: bool,
    delete_after_read_ms: Option<u64>,
    was_hook_deferred: bool,
    new_hook_deferred: bool,
) -> bool {
    was_staged_24h_capped
        && !was_hook_deferred
        && new_hook_deferred
        && delete_after_read_ms != Some(0)
}

/// Derive a `hook_deferred` kept deadline in `receipt_local_ms`'s local clock units using `(dto,
/// receipt_local_ms, receipt_server_ms)` — never comparing raw server timestamps against skewed
/// local clocks and never restarting `delete_after_read_ms` or `MAX_HOOK_DEFERRED_RETAIN_MS` from
/// a later re-screen timestamp.
fn compute_hook_deferred_local_deadline(
    dto: &EncryptedGroupMessageViewDto,
    receipt_local_ms: u64,
    receipt_server_ms: Option<u64>,
) -> u64 {
    let local_dto_exp = (dto.expires_at_ms > 0).then(|| match receipt_server_ms {
        Some(srv_now) => crate::inbox_recovery::translate_server_deadline_to_local(
            dto.expires_at_ms,
            srv_now,
            receipt_local_ms,
        ),
        None => dto.expires_at_ms,
    });
    let hard_local_exp = hard_expiry_local_deadline_ms(dto, receipt_local_ms, receipt_server_ms);
    let mut effective_exp = local_dto_exp
        .unwrap_or(u64::MAX)
        .min(receipt_local_ms.saturating_add(MAX_HOOK_DEFERRED_RETAIN_MS));
    if let Some(h) = hard_local_exp {
        effective_exp = effective_exp.min(h);
    }
    if let Some(dar_ms) = dto.delete_after_read_ms {
        effective_exp = effective_exp.min(receipt_local_ms.saturating_add(dar_ms));
    }
    effective_exp
}

/// Synchronize discovered wire fields (`sender_agent_id` and `ciphertext_b64` stripping vs.
/// preservation) and clear `hgy_staged_24h_capped` on promotion inside an existing kept entry's
/// `wire_dto_json` without disturbing its anchored deadlines or receipt metadata.
fn sync_preserved_kept_wire_fields_in_place(
    existing: &mut PersistedPendingUndecryptedMessage,
    dto: &EncryptedGroupMessageViewDto,
    strip_ciphertext: bool,
    clear_staged_24h_capped: bool,
) {
    let Ok(mut val) = serde_json::from_slice::<serde_json::Value>(&existing.wire_dto_json) else {
        return;
    };
    let Some(map) = val.as_object_mut() else {
        return;
    };
    let mut changed = false;
    if clear_staged_24h_capped && map.remove(KEPT_STAGED_24H_CAPPED_KEY).is_some() {
        changed = true;
    }
    if !dto.sender_agent_id.is_empty()
        && map
            .get("sender_agent_id")
            .and_then(serde_json::Value::as_str)
            != Some(dto.sender_agent_id.as_str())
    {
        map.insert(
            "sender_agent_id".to_string(),
            serde_json::json!(dto.sender_agent_id),
        );
        changed = true;
    }
    if strip_ciphertext {
        if map
            .get("ciphertext_b64")
            .and_then(serde_json::Value::as_str)
            != Some("")
        {
            map.insert("ciphertext_b64".to_string(), serde_json::json!(""));
            changed = true;
        }
    } else if map
        .get("ciphertext_b64")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("")
        .is_empty()
        && !dto.ciphertext_b64.is_empty()
    {
        map.insert(
            "ciphertext_b64".to_string(),
            serde_json::json!(dto.ciphertext_b64),
        );
        changed = true;
    }
    if changed && let Ok(bytes) = serde_json::to_vec(&val) {
        existing.wire_dto_json = bytes;
    }
}

/// Clamp both `existing.retain_until_ms` and the persisted `hgy_server_retain_until_ms` /
/// `hgy_dlq_server_retain_until_ms` in `wire_dto_json` atomically when an upgraded `v0.1.13`
/// unclamped `dar=0` row is tightened during an offline (`server_now_ms = None`) re-save, so a
/// subsequent [`reconstructed_unclamped_dar0_hard_local_deadline_ms`] call never subtracts the
/// same server-domain overshoot twice. Optionally marks `hgy_past_gen_unreadable` as well.
fn clamp_unclamped_dar0_kept_entry_in_place(
    existing: &mut PersistedPendingUndecryptedMessage,
    dto: &EncryptedGroupMessageViewDto,
    mark_past_gen_unreadable: bool,
) {
    let clamped_pair = reconstructed_unclamped_dar0_hard_local_deadline_ms(existing, dto)
        .zip(hard_expiry_server_deadline_ms(dto));
    if let Some((reconstructed_local, _)) = clamped_pair {
        existing.retain_until_ms = existing.retain_until_ms.min(reconstructed_local);
    }
    if clamped_pair.is_none() && !mark_past_gen_unreadable {
        return;
    }
    let Ok(mut val) = serde_json::from_slice::<serde_json::Value>(&existing.wire_dto_json) else {
        return;
    };
    let Some(map) = val.as_object_mut() else {
        return;
    };
    if let Some((_, hard_srv)) = clamped_pair {
        let new_srv = existing
            .kept_server_retain_until_ms()
            .map_or(hard_srv, |s| s.min(hard_srv));
        map.insert(
            KEPT_SERVER_RETAIN_UNTIL_MS_KEY.to_string(),
            serde_json::json!(new_srv),
        );
        if let Some(dlq_srv) = existing.kept_dlq_server_retain_until_ms() {
            map.insert(
                KEPT_DLQ_SERVER_RETAIN_UNTIL_MS_KEY.to_string(),
                serde_json::json!(dlq_srv.min(hard_srv)),
            );
        }
    }
    if mark_past_gen_unreadable {
        if dto.delete_after_read_ms.is_none() {
            map.insert("ciphertext_b64".to_string(), serde_json::json!(""));
        }
        map.insert(
            KEPT_PAST_GEN_UNREADABLE_KEY.to_string(),
            serde_json::json!(true),
        );
    }
    if let Ok(bytes) = serde_json::to_vec(&val) {
        existing.wire_dto_json = bytes;
    }
}

/// Return `true` when kept entry `entry` (with optional parsed `dto_opt`) has expired under local
/// `retain_until_ms <= now_ms` or server-clock bounds.
///
/// Server-domain timestamps (`kept_server_retain_until_ms`, `dto.expires_at_ms`, and raw
/// `created_at_ms + expires_in_ms`) are compared strictly against a real server clock when
/// `server_now_ms` is present. When `server_now_ms` is absent (such as pre-fetch checks or
/// offline drains), entries saved with a server clock rely on their already clock-translated
/// `entry.retain_until_ms` — except unclamped zero-delay burn-on-read rows
/// (`kept_server_retain_until_ms > created_at_ms + expires_in_ms`), whose prior clock translation
/// is reconstructed via [`reconstructed_unclamped_dar0_hard_local_deadline_ms`], and legacy or
/// synthetic entries carrying no `hgy_server_retain_until_ms`, which fall back to `now_ms`.
#[must_use]
pub fn is_kept_pending_entry_expired(
    entry: &PersistedPendingUndecryptedMessage,
    dto_opt: Option<&EncryptedGroupMessageViewDto>,
    now_ms: u64,
    server_now_ms: Option<u64>,
) -> bool {
    if entry.retain_until_ms <= now_ms {
        return true;
    }
    if let Some(srv_now) = server_now_ms {
        if is_kept_entry_expired_on_server(entry, Some(srv_now)) {
            return true;
        }
        if let Some(dto) = dto_opt
            && is_dto_hard_or_wire_expired_on_server(dto, srv_now)
        {
            return true;
        }
    } else if entry.kept_server_retain_until_ms().is_none() {
        if let Some(dto) = dto_opt
            && is_dto_hard_or_wire_expired_on_server(dto, now_ms)
        {
            return true;
        }
    } else if let Some(dto) = dto_opt
        && let Some(reconstructed_local) =
            reconstructed_unclamped_dar0_hard_local_deadline_ms(entry, dto)
        && reconstructed_local <= now_ms
    {
        return true;
    }
    false
}

/// Pre-parsed metadata for one [`PersistedPendingUndecryptedMessage`] prepared inside a
/// `spawn_blocking` worker so async callers never re-parse `wire_dto_json` on Tokio threads.
#[derive(Debug, Clone)]
pub struct PreparedPendingMlsEntry {
    pub msg_id: String,
    pub dto: EncryptedGroupMessageViewDto,
    pub has_decrypted_plaintext: bool,
    pub hook_deferred: bool,
    pub is_past_gen_unreadable: bool,
    pub retain_until_ms: u64,
    pub kept_server_retain_until_ms: Option<u64>,
    pub reconstructed_dar0_hard_local_deadline_ms: Option<u64>,
}

impl PreparedPendingMlsEntry {
    /// Return `true` when this prepared kept entry has expired under local `retain_until_ms <=
    /// now_ms` or server-clock bounds, matching [`is_kept_pending_entry_expired`] without
    /// re-parsing `wire_dto_json`.
    #[must_use]
    pub fn is_expired(&self, now_ms: u64, server_now_ms: Option<u64>) -> bool {
        if self.retain_until_ms <= now_ms {
            return true;
        }
        if let Some(srv_now) = server_now_ms {
            if self
                .kept_server_retain_until_ms
                .is_some_and(|dl| srv_now > dl)
            {
                return true;
            }
            if is_dto_hard_or_wire_expired_on_server(&self.dto, srv_now) {
                return true;
            }
        } else if self.kept_server_retain_until_ms.is_none() {
            if is_dto_hard_or_wire_expired_on_server(&self.dto, now_ms) {
                return true;
            }
        } else if self
            .reconstructed_dar0_hard_local_deadline_ms
            .is_some_and(|reconstructed_local| reconstructed_local <= now_ms)
        {
            return true;
        }
        false
    }
}

/// Parse one [`PersistedPendingUndecryptedMessage`]'s `wire_dto_json` once into a
/// [`PreparedPendingMlsEntry`], returning `None` for unparseable wire JSON or staged burned
/// deliveries (`hgy-watch-burned` / `hgy-inbox-burned*`). Intended for use inside a
/// `spawn_blocking` worker.
#[must_use]
pub fn prepare_pending_mls_entry(
    entry: &PersistedPendingUndecryptedMessage,
) -> Option<PreparedPendingMlsEntry> {
    let wire_val: serde_json::Value = serde_json::from_slice(&entry.wire_dto_json).ok()?;
    let past_gen_flag = wire_val
        .get(KEPT_PAST_GEN_UNREADABLE_KEY)
        .and_then(serde_json::Value::as_bool)
        == Some(true);
    let kept_server_retain_until_ms = wire_val
        .get(KEPT_SERVER_RETAIN_UNTIL_MS_KEY)
        .and_then(serde_json::Value::as_u64);
    let dto: EncryptedGroupMessageViewDto = serde_json::from_value(wire_val).ok()?;
    if is_staged_burned_kept_wire(&dto) {
        return None;
    }
    let has_decrypted_plaintext = entry.decrypted_plaintext.is_some();
    let is_past_gen_unreadable = !has_decrypted_plaintext && !entry.hook_deferred && past_gen_flag;
    let reconstructed_dar0_hard_local_deadline_ms = if dto.delete_after_read_ms == Some(0) {
        hard_expiry_server_deadline_ms(&dto)
            .zip(kept_server_retain_until_ms)
            .filter(|(hard_srv, kept_srv)| kept_srv > hard_srv)
            .map(|(hard_srv, kept_srv)| {
                entry
                    .retain_until_ms
                    .saturating_sub(kept_srv.saturating_sub(hard_srv))
            })
    } else {
        None
    };
    Some(PreparedPendingMlsEntry {
        msg_id: entry.msg_id.clone(),
        dto,
        has_decrypted_plaintext,
        hook_deferred: entry.hook_deferred,
        is_past_gen_unreadable,
        retain_until_ms: entry.retain_until_ms,
        kept_server_retain_until_ms,
        reconstructed_dar0_hard_local_deadline_ms,
    })
}

fn compute_kept_dlq_deadlines(
    dto: &EncryptedGroupMessageViewDto,
    now_ms: u64,
    server_now_ms: Option<u64>,
) -> (Option<u64>, Option<u64>) {
    let is_disappearing = crate::hooks_state::is_group_message_disappearing(
        dto.created_at_ms,
        dto.expires_at_ms,
        dto.delete_after_read_ms,
        dto.expires_in_ms,
    );
    if !is_disappearing {
        return (None, None);
    }
    let hard_local = hard_expiry_local_deadline_ms(dto, now_ms, server_now_ms);
    let hard_server = hard_expiry_server_deadline_ms(dto);
    let dlq_local_base = now_ms.saturating_add(PENDING_UNDECRYPTED_RETRY_TTL_MS);
    let dlq_local = Some(hard_local.map_or(dlq_local_base, |h| dlq_local_base.min(h)));
    let slack = crate::client::HTTP_DATE_TRUNCATION_SLACK_MS;
    let dlq_server_base = server_now_ms
        .map(|s| {
            s.saturating_add(slack)
                .saturating_add(PENDING_UNDECRYPTED_RETRY_TTL_MS)
        })
        .or_else(|| {
            if dto.delete_after_read_ms == Some(0) && dto.expires_at_ms > 0 {
                Some(
                    dto.expires_at_ms
                        .saturating_add(PENDING_UNDECRYPTED_RETRY_TTL_MS),
                )
            } else if dto.delete_after_read_ms != Some(0)
                && dto.expires_at_ms > 0
                && dto.created_at_ms > 0
            {
                Some(
                    dto.expires_at_ms.min(
                        dto.created_at_ms
                            .saturating_add(PENDING_UNDECRYPTED_RETRY_TTL_MS),
                    ),
                )
            } else {
                None
            }
        });
    let dlq_server = [dlq_server_base, hard_server].into_iter().flatten().min();
    (dlq_local, dlq_server)
}

fn compute_kept_server_retain_until_ms(
    dto: &EncryptedGroupMessageViewDto,
    server_now_ms: Option<u64>,
    forward_distance: bool,
) -> Option<u64> {
    let slack = crate::client::HTTP_DATE_TRUNCATION_SLACK_MS;
    let hard_exp = hard_expiry_server_deadline_ms(dto);
    if forward_distance {
        let mut srv_dl = server_now_ms.map(|s| {
            s.saturating_add(slack)
                .saturating_add(PENDING_UNDECRYPTED_RETRY_TTL_MS)
        });
        if dto.delete_after_read_ms != Some(0) {
            if dto.expires_at_ms > 0 {
                srv_dl = Some(srv_dl.map_or(dto.expires_at_ms, |d| d.min(dto.expires_at_ms)));
            }
            if let (Some(dar_ms), Some(s)) = (dto.delete_after_read_ms, server_now_ms)
                && dar_ms > 0
            {
                let dar_dl = s.saturating_add(slack).saturating_add(dar_ms);
                srv_dl = Some(srv_dl.map_or(dar_dl, |d| d.min(dar_dl)));
            }
        }
        return [srv_dl, hard_exp].into_iter().flatten().min();
    }
    if dto.delete_after_read_ms == Some(0) {
        let srv_retry = server_now_ms.map(|s| {
            s.saturating_add(slack)
                .saturating_add(PENDING_UNDECRYPTED_RETRY_TTL_MS)
        });
        return [srv_retry, hard_exp].into_iter().flatten().min();
    }
    let mut srv_dl = [
        (dto.expires_at_ms > 0).then_some(dto.expires_at_ms),
        hard_exp,
    ]
    .into_iter()
    .flatten()
    .min();
    if let (Some(dar_ms), Some(s)) = (dto.delete_after_read_ms, server_now_ms)
        && dar_ms > 0
    {
        let dar_dl = s.saturating_add(slack).saturating_add(dar_ms);
        srv_dl = Some(srv_dl.map_or(dar_dl, |d| d.min(dar_dl)));
    }
    srv_dl
}

fn merge_min_opt(a: Option<u64>, b: Option<u64>) -> Option<u64> {
    match (a, b) {
        (Some(x), Some(y)) => Some(x.min(y)),
        (Some(x), None) => Some(x),
        (None, Some(y)) => Some(y),
        (None, None) => None,
    }
}

struct KeptReceiptMetadata {
    receipt_local_ms: Option<u64>,
    receipt_server_ms: Option<u64>,
    staged_24h_capped: bool,
}

fn encode_kept_wire_dto_json(
    dto: &EncryptedGroupMessageViewDto,
    server_retain_until_ms: Option<u64>,
    dlq_retain_until_ms: Option<u64>,
    dlq_server_retain_until_ms: Option<u64>,
    receipt_meta: KeptReceiptMetadata,
    preserve_extra_from: Option<&[u8]>,
) -> Option<Vec<u8>> {
    let mut val = serde_json::to_value(dto).ok()?;
    if let Some(map) = val.as_object_mut() {
        let mut prev_receipt_local: Option<u64> = None;
        let mut prev_receipt_srv: Option<u64> = None;
        if let Some(prev_bytes) = preserve_extra_from
            && let Ok(serde_json::Value::Object(prev_map)) =
                serde_json::from_slice::<serde_json::Value>(prev_bytes)
        {
            if let Some(gmid) = prev_map.get(KEPT_GROUP_MSG_ID_KEY) {
                map.entry(KEPT_GROUP_MSG_ID_KEY.to_string())
                    .or_insert_with(|| gmid.clone());
            }
            prev_receipt_local = prev_map
                .get(KEPT_RECEIPT_LOCAL_MS_KEY)
                .and_then(serde_json::Value::as_u64);
            prev_receipt_srv = prev_map
                .get(KEPT_RECEIPT_SERVER_MS_KEY)
                .and_then(serde_json::Value::as_u64);
        }
        if let Some(dl) = server_retain_until_ms {
            map.insert(
                KEPT_SERVER_RETAIN_UNTIL_MS_KEY.to_string(),
                serde_json::json!(dl),
            );
        }
        if let Some(dl) = dlq_retain_until_ms {
            map.insert(
                KEPT_DLQ_RETAIN_UNTIL_MS_KEY.to_string(),
                serde_json::json!(dl),
            );
        }
        if let Some(dl) = dlq_server_retain_until_ms {
            map.insert(
                KEPT_DLQ_SERVER_RETAIN_UNTIL_MS_KEY.to_string(),
                serde_json::json!(dl),
            );
        }
        // Keep the first server-clock receipt pair anchored when present; only upgrade a missing
        // server clock if a subsequent real `Date` arrives alongside its matching local timestamp.
        let (final_local, final_srv) = match (prev_receipt_local, prev_receipt_srv) {
            (Some(pl), Some(ps)) => (Some(pl), Some(ps)),
            (_, None) if receipt_meta.receipt_server_ms.is_some() => (
                receipt_meta.receipt_local_ms.or(prev_receipt_local),
                receipt_meta.receipt_server_ms,
            ),
            (Some(pl), None) => (Some(pl), None),
            (None, Some(ps)) => (receipt_meta.receipt_local_ms, Some(ps)),
            (None, None) => (
                receipt_meta.receipt_local_ms,
                receipt_meta.receipt_server_ms,
            ),
        };
        if let Some(rl) = final_local {
            map.insert(KEPT_RECEIPT_LOCAL_MS_KEY.to_string(), serde_json::json!(rl));
        }
        if let Some(rs) = final_srv {
            map.insert(
                KEPT_RECEIPT_SERVER_MS_KEY.to_string(),
                serde_json::json!(rs),
            );
        }
        if receipt_meta.staged_24h_capped {
            map.insert(
                KEPT_STAGED_24H_CAPPED_KEY.to_string(),
                serde_json::json!(true),
            );
        }
    }
    serde_json::to_vec(&val).ok()
}

fn encode_past_gen_unreadable_wire_dto_json(
    dto: &EncryptedGroupMessageViewDto,
    server_retain_until_ms: Option<u64>,
    dlq_retain_until_ms: Option<u64>,
    dlq_server_retain_until_ms: Option<u64>,
    receipt_meta: KeptReceiptMetadata,
    preserve_extra_from: Option<&[u8]>,
) -> Option<Vec<u8>> {
    let base = encode_kept_wire_dto_json(
        dto,
        server_retain_until_ms,
        dlq_retain_until_ms,
        dlq_server_retain_until_ms,
        receipt_meta,
        preserve_extra_from,
    )?;
    let mut val = serde_json::from_slice::<serde_json::Value>(&base).ok()?;
    if let Some(map) = val.as_object_mut() {
        map.insert(
            KEPT_PAST_GEN_UNREADABLE_KEY.to_string(),
            serde_json::json!(true),
        );
    }
    serde_json::to_vec(&val).ok()
}

fn is_kept_entry_expired_on_server(
    entry: &PersistedPendingUndecryptedMessage,
    server_now_ms: Option<u64>,
) -> bool {
    server_now_ms
        .zip(entry.kept_server_retain_until_ms())
        .is_some_and(|(s, dl)| s > dl)
}

fn doc_cache_key(channel_id: &str, doc_name: &str) -> String {
    format!("{}/{doc_name}", canonical_channel_cache_id(channel_id))
}

fn doc_cache_key_channel(key: &str) -> String {
    key.split_once('/')
        .map(|(chn, _)| canonical_channel_cache_id(chn))
        .unwrap_or_default()
}

/// How many decrypted messages the cache keeps. Tests lower it
/// (`HGY_TEST_MAX_CACHED_MLS_MESSAGES`) to fill the cache with a few messages.
#[cfg(feature = "test-doubles")]
pub(crate) fn max_cached_mls_messages() -> usize {
    std::env::var("HGY_TEST_MAX_CACHED_MLS_MESSAGES")
        .ok()
        .and_then(|v| v.parse::<usize>().ok())
        .filter(|&n| n > 0)
        .unwrap_or(MAX_CACHED_MLS_MESSAGES)
}

#[cfg(not(feature = "test-doubles"))]
pub(crate) const fn max_cached_mls_messages() -> usize {
    MAX_CACHED_MLS_MESSAGES
}

impl LocalMlsStateV2 {
    /// Record a decrypted Shared Living Markdown Doc snapshot into the bounded rollback cache
    /// (`<= 64` docs/channel, `<= 10` versions/doc, `<= 12 MiB` aggregate UTF-8), bound to its
    /// exact `ciphertext_sha384` envelope digest and LRU-evicting oldest non-pending entries
    /// without ever evicting another channel's awaiting-rewrap docs.
    #[allow(
        clippy::too_many_arguments,
        reason = "records version, epoch, plaintext, timestamp, and envelope digest for a Living Doc snapshot"
    )]
    pub fn record_doc_snapshot(
        &mut self,
        channel_id: &str,
        doc_name: &str,
        version: u64,
        mls_epoch: u64,
        body_markdown: String,
        saved_at_ms: u64,
        ciphertext_sha384: Option<Vec<u8>>,
    ) {
        if body_markdown.len() > MAX_LOCAL_DOC_TOTAL_BYTES {
            return;
        }
        let key = doc_cache_key(channel_id, doc_name);
        let raw_key = format!("{channel_id}/{doc_name}");
        let mut candidate_list: Vec<LocalDocRollbackSnapshot> = self
            .living_doc_snapshots
            .get(&key)
            .cloned()
            .unwrap_or_default();
        if raw_key != key
            && let Some(legacy) = self.living_doc_snapshots.get(&raw_key)
        {
            candidate_list.extend(legacy.iter().cloned());
        }
        // If this live head's digest differs from an existing cached entry at the same version,
        // the server doc was deleted and recreated as a new incarnation; clear all prior entries.
        let incarnation_changed = ciphertext_sha384.as_deref().is_some_and(|new_digest| {
            candidate_list.iter().any(|s| {
                s.version == version
                    && s.ciphertext_sha384
                        .as_deref()
                        .is_some_and(|old_digest| old_digest != new_digest)
            })
        });
        if incarnation_changed {
            candidate_list.clear();
        }
        // Recording a live head at `version` proves any cached versions strictly above `version`
        // belong to a deleted prior incarnation and must be evicted so they cannot shadow it.
        candidate_list.retain(|s| s.version <= version);
        if let Some(existing) = candidate_list.iter_mut().find(|s| s.version == version) {
            existing.mls_epoch = mls_epoch;
            existing.body_markdown = body_markdown;
            existing.saved_at_ms = saved_at_ms;
            existing.ciphertext_sha384 = ciphertext_sha384;
        } else {
            candidate_list.push(LocalDocRollbackSnapshot {
                version,
                mls_epoch,
                body_markdown,
                saved_at_ms,
                ciphertext_sha384,
            });
        }
        candidate_list.sort_by_key(|s| (s.version, s.saved_at_ms));
        while candidate_list.len() > MAX_LOCAL_SNAPSHOTS_PER_DOC {
            let _ = candidate_list.remove(0);
        }
        let mut protect_keys = BTreeSet::new();
        protect_keys.insert(key.clone());
        let candidate_head_bytes = candidate_list
            .last()
            .map(|s| s.body_markdown.len())
            .unwrap_or(0);
        if self
            .projected_protected_doc_footprint_fit(
                &protect_keys,
                Some((&key, &raw_key, candidate_head_bytes)),
                None,
            )
            .is_err()
        {
            return;
        }
        if raw_key != key {
            let _ = self.living_doc_snapshots.remove(&raw_key);
        }
        self.living_doc_snapshots.insert(key, candidate_list);
        self.enforce_doc_cache_bounds_with_pinned(&protect_keys);
    }

    /// Same as [`Self::record_doc_snapshot`], while pinning every `(channel_id, name)` in
    /// `pinned_doc_names` AND every awaiting-rewrap doc/policy in `self.pending_doc_rewrap_keys`
    /// across all channels against LRU eviction during outgoing-epoch capture.
    ///
    /// Returns `true` when the snapshot fits within local cache bounds (`MAX_LOCAL_DOC_DOCS` per
    /// channel, `MAX_LOCAL_DOC_TOTAL_BYTES` aggregate), or `false` (WITHOUT mutating `self` or
    /// evicting any channel's awaiting-rewrap entries) if the protected set would exceed the local
    /// doc cache ceiling.
    #[allow(
        clippy::too_many_arguments,
        reason = "records snapshot version, epoch, plaintext, timestamp, digest, and active capture pin set"
    )]
    pub fn record_doc_snapshot_pinned(
        &mut self,
        channel_id: &str,
        doc_name: &str,
        version: u64,
        mls_epoch: u64,
        body_markdown: String,
        saved_at_ms: u64,
        ciphertext_sha384: Option<Vec<u8>>,
        pinned_doc_names: &BTreeSet<String>,
    ) -> bool {
        self.record_doc_snapshot_pinned_checked(
            channel_id,
            doc_name,
            version,
            mls_epoch,
            body_markdown,
            saved_at_ms,
            ciphertext_sha384,
            pinned_doc_names,
        )
        .is_ok()
    }

    /// Checked variant of [`Self::record_doc_snapshot_pinned`] returning the exact
    /// [`DocCacheOverflowReason`] when a protected write does not fit.
    #[allow(
        clippy::too_many_arguments,
        reason = "records snapshot version, epoch, plaintext, timestamp, digest, and active capture pin set"
    )]
    pub fn record_doc_snapshot_pinned_checked(
        &mut self,
        channel_id: &str,
        doc_name: &str,
        version: u64,
        mls_epoch: u64,
        body_markdown: String,
        saved_at_ms: u64,
        ciphertext_sha384: Option<Vec<u8>>,
        pinned_doc_names: &BTreeSet<String>,
    ) -> Result<(), DocCacheOverflowReason> {
        if body_markdown.len() > MAX_LOCAL_DOC_TOTAL_BYTES {
            return Err(DocCacheOverflowReason::TotalByteLimit);
        }
        let key = doc_cache_key(channel_id, doc_name);
        let raw_key = format!("{channel_id}/{doc_name}");
        let mut pinned_keys: BTreeSet<String> = BTreeSet::new();
        for n in pinned_doc_names {
            pinned_keys.insert(doc_cache_key(channel_id, n));
            pinned_keys.insert(format!("{channel_id}/{n}"));
        }
        pinned_keys.insert(key.clone());

        // Non-destructive pre-check: project the post-insert footprint of `pinned_keys` UNION all
        // cross-channel `pending_doc_rewrap_keys` (existing protected heads + existing protected
        // policies + this proposed snapshot) BEFORE evicting a single entry. If the protected set
        // cannot fit inside `MAX_LOCAL_DOC_DOCS` per channel / `MAX_LOCAL_DOC_TOTAL_BYTES`, refuse
        // cleanly without disturbing any other channel's rollback or awaiting-rewrap cache!
        let mut candidate_list: Vec<LocalDocRollbackSnapshot> = self
            .living_doc_snapshots
            .get(&key)
            .cloned()
            .unwrap_or_default();
        if raw_key != key
            && let Some(legacy) = self.living_doc_snapshots.get(&raw_key)
        {
            candidate_list.extend(legacy.iter().cloned());
        }
        let incarnation_changed = ciphertext_sha384.as_deref().is_some_and(|new_digest| {
            candidate_list.iter().any(|s| {
                s.version == version
                    && s.ciphertext_sha384
                        .as_deref()
                        .is_some_and(|old_digest| old_digest != new_digest)
            })
        });
        if incarnation_changed {
            candidate_list.clear();
        }
        candidate_list.retain(|s| s.version <= version);
        if let Some(existing) = candidate_list.iter_mut().find(|s| s.version == version) {
            existing.mls_epoch = mls_epoch;
            existing.body_markdown = body_markdown;
            existing.saved_at_ms = saved_at_ms;
            existing.ciphertext_sha384 = ciphertext_sha384;
        } else {
            candidate_list.push(LocalDocRollbackSnapshot {
                version,
                mls_epoch,
                body_markdown,
                saved_at_ms,
                ciphertext_sha384,
            });
        }
        candidate_list.sort_by_key(|s| (s.version, s.saved_at_ms));
        while candidate_list.len() > MAX_LOCAL_SNAPSHOTS_PER_DOC {
            let _ = candidate_list.remove(0);
        }
        let candidate_head_bytes = candidate_list
            .last()
            .map(|s| s.body_markdown.len())
            .unwrap_or(0);
        self.projected_protected_doc_footprint_fit(
            &pinned_keys,
            Some((&key, &raw_key, candidate_head_bytes)),
            None,
        )?;

        if raw_key != key {
            let _ = self.living_doc_snapshots.remove(&raw_key);
        }
        self.living_doc_snapshots.insert(key, candidate_list);
        self.enforce_doc_cache_bounds_with_pinned(&pinned_keys);
        Ok(())
    }

    /// Refresh the LRU timestamp of a matched cached snapshot so live documents in an active
    /// channel stay fresh relative to older cross-channel caches.
    pub fn touch_doc_snapshot_saved_at(
        &mut self,
        channel_id: &str,
        doc_name: &str,
        version: u64,
        saved_at_ms: u64,
    ) -> bool {
        let key = doc_cache_key(channel_id, doc_name);
        let raw_key = format!("{channel_id}/{doc_name}");
        for k in [key, raw_key] {
            if let Some(list) = self.living_doc_snapshots.get_mut(&k)
                && let Some(snap) = list.iter_mut().find(|s| s.version == version)
            {
                if snap.saved_at_ms < saved_at_ms {
                    snap.saved_at_ms = saved_at_ms;
                    return true;
                }
                return false;
            }
        }
        false
    }

    /// Prune cached Living Doc snapshots that contradict a live server head `(live_version,
    /// live_digest)`: drops any entries above `live_version`, and clears the doc's snapshot list
    /// if the entry at `live_version` carries a different SHA-384 envelope digest.
    pub fn prune_stale_doc_snapshots_for_live_head(
        &mut self,
        channel_id: &str,
        doc_name: &str,
        live_version: u64,
        live_digest: Option<&[u8]>,
    ) -> bool {
        let key = doc_cache_key(channel_id, doc_name);
        let raw_key = format!("{channel_id}/{doc_name}");
        let mut changed = false;
        if raw_key != key
            && let Some(mut legacy_list) = self.living_doc_snapshots.remove(&raw_key)
        {
            self.living_doc_snapshots
                .entry(key.clone())
                .or_default()
                .append(&mut legacy_list);
            changed = true;
        }
        let Some(list) = self.living_doc_snapshots.get_mut(&key) else {
            return changed;
        };
        let incarnation_changed = live_digest.is_some_and(|new_d| {
            list.iter().any(|s| {
                s.version == live_version
                    && s.ciphertext_sha384
                        .as_deref()
                        .is_some_and(|old_d| old_d != new_d)
            })
        });
        if incarnation_changed {
            list.clear();
            changed = true;
        } else {
            let before = list.len();
            list.retain(|s| s.version <= live_version);
            if list.len() < before {
                changed = true;
            }
        }
        if list.is_empty() {
            let _ = self.living_doc_snapshots.remove(&key);
            let _ = self.pending_doc_rewrap_keys.remove(&key);
            if raw_key != key {
                let _ = self.pending_doc_rewrap_keys.remove(&raw_key);
            }
            changed = true;
        }
        changed
    }

    /// Record a decrypted admin `edit_instructions` policy snapshot for automatic epoch re-wrap,
    /// bound to its exact `ciphertext_sha384` envelope digest, without evicting awaiting-rewrap
    /// docs or policies belonging to any channel.
    #[allow(
        clippy::too_many_arguments,
        reason = "records policy version, epoch, plaintext, timestamp, and envelope digest"
    )]
    pub fn record_doc_policy(
        &mut self,
        channel_id: &str,
        doc_name: &str,
        policy_version: u64,
        mls_epoch: u64,
        body_markdown: String,
        saved_at_ms: u64,
        ciphertext_sha384: Option<Vec<u8>>,
    ) {
        if body_markdown.len() > MAX_LOCAL_DOC_TOTAL_BYTES {
            return;
        }
        let key = doc_cache_key(channel_id, doc_name);
        let raw_key = format!("{channel_id}/{doc_name}");
        let mut protect_keys = BTreeSet::new();
        protect_keys.insert(key.clone());
        if self
            .projected_protected_doc_footprint_fit(
                &protect_keys,
                None,
                Some((&key, &raw_key, body_markdown.len())),
            )
            .is_err()
        {
            return;
        }
        if raw_key != key {
            let _ = self.living_doc_policies.remove(&raw_key);
        }
        self.living_doc_policies.insert(
            key,
            LocalDocPolicySnapshot {
                policy_version,
                mls_epoch,
                body_markdown,
                saved_at_ms,
                ciphertext_sha384,
            },
        );
        self.enforce_doc_cache_bounds_with_pinned(&protect_keys);
    }

    /// Same as [`Self::record_doc_policy`], while pinning every `(channel_id, name)` in
    /// `pinned_doc_names` AND every awaiting-rewrap doc/policy in `self.pending_doc_rewrap_keys`
    /// across all channels against LRU eviction during outgoing-epoch capture.
    ///
    /// Returns `true` when the policy fits within local cache bounds, or `false` (WITHOUT
    /// mutating `self` or evicting any channel's awaiting-rewrap entries) if the protected set
    /// would exceed the local doc cache cap.
    #[allow(
        clippy::too_many_arguments,
        reason = "records policy version, epoch, plaintext, timestamp, digest, and active capture pin set"
    )]
    pub fn record_doc_policy_pinned(
        &mut self,
        channel_id: &str,
        doc_name: &str,
        policy_version: u64,
        mls_epoch: u64,
        body_markdown: String,
        saved_at_ms: u64,
        ciphertext_sha384: Option<Vec<u8>>,
        pinned_doc_names: &BTreeSet<String>,
    ) -> bool {
        self.record_doc_policy_pinned_checked(
            channel_id,
            doc_name,
            policy_version,
            mls_epoch,
            body_markdown,
            saved_at_ms,
            ciphertext_sha384,
            pinned_doc_names,
        )
        .is_ok()
    }

    /// Checked variant of [`Self::record_doc_policy_pinned`] returning the exact
    /// [`DocCacheOverflowReason`] when a protected write does not fit.
    #[allow(
        clippy::too_many_arguments,
        reason = "records policy version, epoch, plaintext, timestamp, digest, and active capture pin set"
    )]
    pub fn record_doc_policy_pinned_checked(
        &mut self,
        channel_id: &str,
        doc_name: &str,
        policy_version: u64,
        mls_epoch: u64,
        body_markdown: String,
        saved_at_ms: u64,
        ciphertext_sha384: Option<Vec<u8>>,
        pinned_doc_names: &BTreeSet<String>,
    ) -> Result<(), DocCacheOverflowReason> {
        if body_markdown.len() > MAX_LOCAL_DOC_TOTAL_BYTES {
            return Err(DocCacheOverflowReason::TotalByteLimit);
        }
        let key = doc_cache_key(channel_id, doc_name);
        let raw_key = format!("{channel_id}/{doc_name}");
        let mut pinned_keys: BTreeSet<String> = BTreeSet::new();
        for n in pinned_doc_names {
            pinned_keys.insert(doc_cache_key(channel_id, n));
            pinned_keys.insert(format!("{channel_id}/{n}"));
        }
        pinned_keys.insert(key.clone());

        // Non-destructive pre-check BEFORE mutating or evicting any other channel's entries.
        self.projected_protected_doc_footprint_fit(
            &pinned_keys,
            None,
            Some((&key, &raw_key, body_markdown.len())),
        )?;

        if raw_key != key {
            let _ = self.living_doc_policies.remove(&raw_key);
        }
        self.living_doc_policies.insert(
            key,
            LocalDocPolicySnapshot {
                policy_version,
                mls_epoch,
                body_markdown,
                saved_at_ms,
                ciphertext_sha384,
            },
        );
        self.enforce_doc_cache_bounds_with_pinned(&pinned_keys);
        Ok(())
    }

    /// Refresh the LRU timestamp of a matched cached admin policy so live policies in an active
    /// channel stay fresh relative to older cross-channel caches.
    pub fn touch_doc_policy_saved_at(
        &mut self,
        channel_id: &str,
        doc_name: &str,
        saved_at_ms: u64,
    ) -> bool {
        let key = doc_cache_key(channel_id, doc_name);
        let raw_key = format!("{channel_id}/{doc_name}");
        for k in [key, raw_key] {
            if let Some(pol) = self.living_doc_policies.get_mut(&k) {
                if pol.saved_at_ms < saved_at_ms {
                    pol.saved_at_ms = saved_at_ms;
                    return true;
                }
                return false;
            }
        }
        false
    }

    /// Return `true` when all persisted Living Doc snapshot and policy caches fit within per-channel
    /// count (`MAX_LOCAL_DOC_DOCS`) and aggregate byte (`MAX_LOCAL_DOC_TOTAL_BYTES`) bounds.
    #[must_use]
    pub fn doc_cache_within_bounds(&self) -> bool {
        if self.total_doc_cache_bytes() > MAX_LOCAL_DOC_TOTAL_BYTES {
            return false;
        }
        let mut snap_per_chn: BTreeMap<String, usize> = BTreeMap::new();
        for k in self.living_doc_snapshots.keys() {
            let c = snap_per_chn.entry(doc_cache_key_channel(k)).or_insert(0);
            *c += 1;
            if *c > MAX_LOCAL_DOC_DOCS {
                return false;
            }
        }
        let mut pol_per_chn: BTreeMap<String, usize> = BTreeMap::new();
        for k in self.living_doc_policies.keys() {
            let c = pol_per_chn.entry(doc_cache_key_channel(k)).or_insert(0);
            *c += 1;
            if *c > MAX_LOCAL_DOC_DOCS {
                return false;
            }
        }
        true
    }

    /// Evict all cached rollback snapshots and admin policy snapshots for `(channel_id, doc_name)`
    /// (for example after `hgy doc delete` succeeds on the server or a live `GET` returns `404`),
    /// returning `true` if any cached entry was removed.
    pub fn evict_doc_cache(&mut self, channel_id: &str, doc_name: &str) -> bool {
        let key = doc_cache_key(channel_id, doc_name);
        let raw_key = format!("{channel_id}/{doc_name}");
        let pol_key = format!("{key}#policy");
        let mut removed = self.living_doc_snapshots.remove(&key).is_some()
            | self.living_doc_policies.remove(&key).is_some();
        let _ = self.doc_rewrap_settled_epochs.remove(&key);
        let _ = self.doc_rewrap_settled_epochs.remove(&pol_key);
        let _ = self.pending_doc_rewrap_keys.remove(&key);
        let _ = self.pending_doc_rewrap_keys.remove(&pol_key);
        if raw_key != key {
            removed |= self.living_doc_snapshots.remove(&raw_key).is_some()
                | self.living_doc_policies.remove(&raw_key).is_some();
        }
        removed
    }

    /// Evict only cached living-doc head/rollback snapshots for `(channel_id, doc_name)` while
    /// keeping any admin policy cache entry intact (for example when `GET /docs/{name}` returns
    /// `404` on a policy-only doc that has no head yet), returning `true` if removed.
    pub fn evict_doc_snapshots_only(&mut self, channel_id: &str, doc_name: &str) -> bool {
        let key = doc_cache_key(channel_id, doc_name);
        let raw_key = format!("{channel_id}/{doc_name}");
        let mut removed = self.living_doc_snapshots.remove(&key).is_some();
        let _ = self.doc_rewrap_settled_epochs.remove(&key);
        let _ = self.pending_doc_rewrap_keys.remove(&key);
        if raw_key != key {
            removed |= self.living_doc_snapshots.remove(&raw_key).is_some();
            let _ = self.pending_doc_rewrap_keys.remove(&raw_key);
        }
        removed
    }

    /// Evict only the cached admin policy snapshot for `(channel_id, doc_name)` (for example when
    /// `GET /docs/{name}/policy` returns `404 NotFound`), returning `true` if removed.
    pub fn evict_doc_policy_cache(&mut self, channel_id: &str, doc_name: &str) -> bool {
        let key = doc_cache_key(channel_id, doc_name);
        let raw_key = format!("{channel_id}/{doc_name}");
        let pol_key = format!("{key}#policy");
        let mut removed = self.living_doc_policies.remove(&key).is_some();
        let _ = self.doc_rewrap_settled_epochs.remove(&pol_key);
        let _ = self.pending_doc_rewrap_keys.remove(&pol_key);
        if raw_key != key {
            removed |= self.living_doc_policies.remove(&raw_key).is_some();
        }
        removed
    }

    /// Return `true` when automatic re-seal for `(channel_id, doc_name)` (doc head or policy) has
    /// already been settled at `>= cur_epoch` (live server record already at `cur_epoch`, newer
    /// edit superseded the cached revision, or structured `403 FORBIDDEN` already observed at
    /// `cur_epoch`).
    #[must_use]
    pub fn is_doc_rewrap_settled_at_epoch(
        &self,
        channel_id: &str,
        doc_name: &str,
        is_policy: bool,
        cur_epoch: u64,
    ) -> bool {
        let base = doc_cache_key(channel_id, doc_name);
        let key = if is_policy {
            format!("{base}#policy")
        } else {
            base
        };
        self.doc_rewrap_settled_epochs
            .get(&key)
            .is_some_and(|&settled| settled >= cur_epoch)
    }

    /// Mark automatic re-seal for `(channel_id, doc_name)` (doc head or policy) settled through
    /// `cur_epoch` (bounded to `<= 4096` entries), unpinning any pending re-wrap mark even if the
    /// settled epoch was already `>= cur_epoch`. Returns `true` when state changed.
    pub fn mark_doc_rewrap_settled_at_epoch(
        &mut self,
        channel_id: &str,
        doc_name: &str,
        is_policy: bool,
        cur_epoch: u64,
    ) -> bool {
        const MAX_DOC_REWRAP_SETTLED: usize = 4096;
        let base = doc_cache_key(channel_id, doc_name);
        let key = if is_policy {
            format!("{base}#policy")
        } else {
            base
        };
        let cleared_pending = self.pending_doc_rewrap_keys.remove(&key);
        if self
            .doc_rewrap_settled_epochs
            .get(&key)
            .is_some_and(|&settled| settled >= cur_epoch)
        {
            return cleared_pending;
        }
        self.doc_rewrap_settled_epochs
            .insert(key.clone(), cur_epoch);
        while self.doc_rewrap_settled_epochs.len() > MAX_DOC_REWRAP_SETTLED {
            let victim = self
                .doc_rewrap_settled_epochs
                .keys()
                .find(|k| k.as_str() != key.as_str())
                .cloned();
            match victim {
                Some(k) => {
                    let _ = self.doc_rewrap_settled_epochs.remove(&k);
                }
                None => break,
            }
        }
        true
    }

    /// Persistently mark a cached living-doc head or policy as awaiting re-wrap into a newer epoch
    /// so cross-call and cross-channel LRU evictions preserve it until re-wrapped or settled.
    pub fn mark_doc_pending_rewrap(
        &mut self,
        channel_id: &str,
        doc_name: &str,
        is_policy: bool,
    ) -> bool {
        const MAX_PENDING_DOC_REWRAP_KEYS: usize = 4096;
        let base = doc_cache_key(channel_id, doc_name);
        let key = if is_policy {
            format!("{base}#policy")
        } else {
            base
        };
        let inserted = self.pending_doc_rewrap_keys.insert(key.clone());
        if self.pending_doc_rewrap_keys.len() > MAX_PENDING_DOC_REWRAP_KEYS {
            // First drop stale keys whose cached snapshot/policy no longer exists so active
            // awaiting-rewrap keys are never evicted by stale entries or alphabetical order.
            self.pending_doc_rewrap_keys.retain(|k| {
                if let Some(base_k) = k.strip_suffix("#policy") {
                    self.living_doc_policies.contains_key(base_k)
                } else {
                    self.living_doc_snapshots
                        .get(k)
                        .is_some_and(|v| !v.is_empty())
                }
            });
            while self.pending_doc_rewrap_keys.len() > MAX_PENDING_DOC_REWRAP_KEYS {
                let oldest = self
                    .pending_doc_rewrap_keys
                    .iter()
                    .filter(|k| k.as_str() != key.as_str())
                    .min_by_key(|k| {
                        let ts = if let Some(base_k) = k.strip_suffix("#policy") {
                            self.living_doc_policies
                                .get(base_k)
                                .map(|p| p.saved_at_ms)
                                .unwrap_or(0)
                        } else {
                            self.living_doc_snapshots
                                .get(k.as_str())
                                .and_then(|v| v.last().map(|s| s.saved_at_ms))
                                .unwrap_or(0)
                        };
                        (ts, k.as_str())
                    })
                    .cloned();
                match oldest {
                    Some(k) => {
                        let _ = self.pending_doc_rewrap_keys.remove(&k);
                    }
                    None => break,
                }
            }
        }
        inserted
    }

    /// Clear a prior per-epoch re-seal settlement mark for `(channel_id, doc_name)` once an
    /// explicit targeted retry (`ignore_settled = true`) passes both live GET and local screening,
    /// so a subsequent transient PUT failure (e.g. `429`, `5xx`, or proxy HTML `403`) remains
    /// retryable by bare `hgy group sync-mls`.
    pub fn clear_doc_rewrap_settled(
        &mut self,
        channel_id: &str,
        doc_name: &str,
        is_policy: bool,
    ) -> bool {
        let base = doc_cache_key(channel_id, doc_name);
        let key = if is_policy {
            format!("{base}#policy")
        } else {
            base
        };
        self.doc_rewrap_settled_epochs.remove(&key).is_some()
    }

    /// Clear the persistent awaiting-rewrap flag for `(channel_id, doc_name)` once re-wrapped,
    /// replaced, or deleted.
    pub fn clear_doc_pending_rewrap(
        &mut self,
        channel_id: &str,
        doc_name: &str,
        is_policy: bool,
    ) -> bool {
        let base = doc_cache_key(channel_id, doc_name);
        let key = if is_policy {
            format!("{base}#policy")
        } else {
            base
        };
        self.pending_doc_rewrap_keys.remove(&key)
    }

    /// Record a verified `(agent_raw, device_raw) -> ML-DSA-87 signing public key` entry in the
    /// bounded persisted key cache (`<= 4096` entries), returning `true` when inserted or updated.
    pub fn record_device_key(&mut self, agent_raw: u64, device_raw: u64, pubkey: Vec<u8>) -> bool {
        const MAX_CACHED_DEVICE_KEYS: usize = 4096;
        if pubkey.is_empty() || pubkey.len() > 4096 {
            return false;
        }
        let key = (agent_raw, device_raw);
        if self.cached_device_keys.get(&key) == Some(&pubkey) {
            return false;
        }
        self.cached_device_keys.insert(key, pubkey);
        while self.cached_device_keys.len() > MAX_CACHED_DEVICE_KEYS {
            let victim = self.cached_device_keys.keys().find(|&&k| k != key).copied();
            match victim {
                Some(k) => {
                    let _ = self.cached_device_keys.remove(&k);
                }
                None => break,
            }
        }
        true
    }

    /// Increment and return the consecutive transient failure counter for `welcome_id`, bounded to
    /// [`MAX_TRACKED_WELCOME_FAILURES`] entries.
    pub fn record_welcome_transient_failure(&mut self, welcome_id: &str) -> u8 {
        let entry = self
            .welcome_transient_failures
            .entry(welcome_id.to_string())
            .or_insert(0);
        *entry = entry.saturating_add(1);
        let count = *entry;
        while self.welcome_transient_failures.len() > MAX_TRACKED_WELCOME_FAILURES {
            let victim = self
                .welcome_transient_failures
                .keys()
                .find(|k| k.as_str() != welcome_id)
                .cloned();
            match victim {
                Some(k) => {
                    let _ = self.welcome_transient_failures.remove(&k);
                }
                None => break,
            }
        }
        count
    }

    /// Clear any persisted transient failure counter for `welcome_id`.
    pub fn clear_welcome_transient_failure(&mut self, welcome_id: &str) -> bool {
        self.welcome_transient_failures.remove(welcome_id).is_some()
    }

    /// Look up a cached Living Doc snapshot by exact `(channel_id, doc_name, version)`.
    #[must_use]
    pub fn get_doc_snapshot(
        &self,
        channel_id: &str,
        doc_name: &str,
        version: u64,
    ) -> Option<&LocalDocRollbackSnapshot> {
        let key = doc_cache_key(channel_id, doc_name);
        self.living_doc_snapshots
            .get(&key)
            .or_else(|| {
                self.living_doc_snapshots
                    .get(&format!("{channel_id}/{doc_name}"))
            })
            .and_then(|list| list.iter().find(|s| s.version == version))
    }

    /// Return `true` when the newest cached rollback snapshot for `(channel_id, doc_name)` is at
    /// an epoch strictly older than `epoch` (avoiding redundant live head fetches for docs whose
    /// latest cached head is already at `epoch`).
    #[must_use]
    pub fn has_doc_snapshot_below_epoch(
        &self,
        channel_id: &str,
        doc_name: &str,
        epoch: u64,
    ) -> bool {
        let key = doc_cache_key(channel_id, doc_name);
        let raw_key = format!("{channel_id}/{doc_name}");
        self.living_doc_snapshots
            .get(&key)
            .or_else(|| self.living_doc_snapshots.get(&raw_key))
            .is_some_and(|list| {
                list.iter()
                    .max_by_key(|s| s.version)
                    .is_some_and(|newest| newest.mls_epoch < epoch)
            })
    }

    /// Return the newest cached Living Doc snapshot for `(channel_id, doc_name)`.
    #[must_use]
    pub fn latest_doc_snapshot(
        &self,
        channel_id: &str,
        doc_name: &str,
    ) -> Option<&LocalDocRollbackSnapshot> {
        let key = doc_cache_key(channel_id, doc_name);
        self.living_doc_snapshots
            .get(&key)
            .or_else(|| {
                self.living_doc_snapshots
                    .get(&format!("{channel_id}/{doc_name}"))
            })
            .and_then(|list| list.iter().max_by_key(|s| s.version))
    }

    /// Return the cached admin policy snapshot for `(channel_id, doc_name)`.
    #[must_use]
    pub fn get_doc_policy(
        &self,
        channel_id: &str,
        doc_name: &str,
    ) -> Option<&LocalDocPolicySnapshot> {
        let key = doc_cache_key(channel_id, doc_name);
        self.living_doc_policies.get(&key).or_else(|| {
            self.living_doc_policies
                .get(&format!("{channel_id}/{doc_name}"))
        })
    }

    /// List all distinct cached Living Doc names belonging to `channel_id` (across both doc
    /// snapshots and policies) for automatic `E -> E+1` epoch re-wrap on member `Add`.
    #[must_use]
    pub fn cached_doc_names_for_channel(&self, channel_id: &str) -> Vec<String> {
        let canon = canonical_channel_cache_id(channel_id);
        let canon_prefix = format!("{canon}/");
        let raw_prefix = format!("{channel_id}/");
        let mut names = BTreeSet::new();
        for k in self.living_doc_snapshots.keys() {
            if let Some(name) = k
                .strip_prefix(&canon_prefix)
                .or_else(|| k.strip_prefix(&raw_prefix))
            {
                names.insert(name.to_string());
            }
        }
        for k in self.living_doc_policies.keys() {
            if let Some(name) = k
                .strip_prefix(&canon_prefix)
                .or_else(|| k.strip_prefix(&raw_prefix))
            {
                names.insert(name.to_string());
            }
        }
        names.into_iter().collect()
    }

    /// Clear all `pending_doc_rewrap_keys` marks belonging to `channel_id` (demoting any cached
    /// snapshots/policies back to normal evictable rollback cache — e.g. after leaving, being
    /// removed from, or receiving `403`/`404` on a deleted group). Returns `true` if any mark
    /// was removed.
    pub fn clear_channel_pending_doc_rewraps(&mut self, channel_id: &str) -> bool {
        let canon = format!("{}/", canonical_channel_cache_id(channel_id));
        let raw = format!("{channel_id}/");
        let before = self.pending_doc_rewrap_keys.len();
        self.pending_doc_rewrap_keys
            .retain(|k| !k.starts_with(&canon) && !k.starts_with(&raw));
        self.pending_doc_rewrap_keys.len() < before
    }

    /// Demote any `pending_doc_rewrap_keys` marks whose canonical group ID is NOT present in
    /// `active_channels` (groups with an active local MLS group), so groups the device left,
    /// was kicked from, or that were deleted can never keep doc cache capacity pinned forever.
    /// Returns the number of stale marks cleared.
    pub fn clear_pending_doc_rewraps_for_inactive_channels(
        &mut self,
        active_channels: &BTreeSet<String>,
    ) -> usize {
        let before = self.pending_doc_rewrap_keys.len();
        self.pending_doc_rewrap_keys.retain(|k| {
            k.split_once('/')
                .is_some_and(|(chn, _)| active_channels.contains(&canonical_channel_cache_id(chn)))
        });
        before.saturating_sub(self.pending_doc_rewrap_keys.len())
    }

    /// Drop any `pending_doc_rewrap_keys` mark on `channel_id` whose newest cached snapshot or
    /// policy is already at `>= cur_epoch` (or no longer exists in cache) whenever `channel_id`
    /// has NO in-flight `pending_commits` entry, self-healing stale pins left by refused commits
    /// or failed External Commit resyncs. Returns the number of stale marks removed.
    pub fn clear_stale_current_epoch_pending_doc_rewraps(
        &mut self,
        channel_id: &str,
        cur_epoch: u64,
    ) -> usize {
        let canon = canonical_channel_cache_id(channel_id);
        if self.pending_commits.contains_key(&canon)
            || self.pending_commits.contains_key(channel_id)
            || self
                .pending_commits
                .keys()
                .any(|k| canonical_channel_cache_id(k) == canon)
        {
            return 0;
        }
        let canon_prefix = format!("{canon}/");
        let raw_prefix = format!("{channel_id}/");
        let stale: Vec<String> = self
            .pending_doc_rewrap_keys
            .iter()
            .filter(|k| k.starts_with(&canon_prefix) || k.starts_with(&raw_prefix))
            .filter(|k| {
                if let Some(base) = k.strip_suffix("#policy") {
                    let doc_name = base
                        .strip_prefix(&canon_prefix)
                        .or_else(|| base.strip_prefix(&raw_prefix))
                        .unwrap_or("");
                    self.get_doc_policy(channel_id, doc_name)
                        .is_none_or(|p| p.mls_epoch >= cur_epoch)
                } else {
                    let doc_name = k
                        .strip_prefix(&canon_prefix)
                        .or_else(|| k.strip_prefix(&raw_prefix))
                        .unwrap_or("");
                    self.latest_doc_snapshot(channel_id, doc_name)
                        .is_none_or(|s| s.mls_epoch >= cur_epoch)
                }
            })
            .cloned()
            .collect();
        let count = stale.len();
        for k in stale {
            let _ = self.pending_doc_rewrap_keys.remove(&k);
        }
        count
    }

    /// Mark any cached, unsettled living-doc snapshot or policy on `channel_id` whose newest
    /// cached revision is strictly below `new_epoch` as awaiting re-wrap (used when
    /// `reconcile_pending_commit` promotes an in-flight local commit across a restart).
    pub fn mark_cached_docs_pending_rewrap_below_epoch(
        &mut self,
        channel_id: &str,
        new_epoch: u64,
    ) -> usize {
        let mut marked = 0usize;
        for doc_name in self.cached_doc_names_for_channel(channel_id) {
            if self.has_doc_snapshot_below_epoch(channel_id, &doc_name, new_epoch)
                && !self.is_doc_rewrap_settled_at_epoch(channel_id, &doc_name, false, new_epoch)
                && self.mark_doc_pending_rewrap(channel_id, &doc_name, false)
            {
                marked += 1;
            }
            if self
                .get_doc_policy(channel_id, &doc_name)
                .is_some_and(|p| p.mls_epoch < new_epoch)
                && !self.is_doc_rewrap_settled_at_epoch(channel_id, &doc_name, true, new_epoch)
                && self.mark_doc_pending_rewrap(channel_id, &doc_name, true)
            {
                marked += 1;
            }
        }
        marked
    }

    /// Return distinct group IDs currently holding awaiting-rewrap living docs or policies so
    /// capacity errors direct the user to settle those groups via `hgy group sync-mls`.
    #[must_use]
    pub fn channels_with_pending_doc_rewraps(&self) -> Vec<String> {
        let mut chns = BTreeSet::new();
        for k in &self.pending_doc_rewrap_keys {
            if let Some((chn, _)) = k.split_once('/') {
                chns.insert(canonical_channel_cache_id(chn));
            }
        }
        chns.into_iter().collect()
    }

    fn is_pending_doc_snap_key(&self, k: &str) -> bool {
        self.pending_doc_rewrap_keys.contains(k)
    }

    fn is_pending_doc_policy_key(&self, k: &str) -> bool {
        self.pending_doc_rewrap_keys
            .contains(&format!("{k}#policy"))
    }

    /// Project the minimum irreducible per-channel count and global aggregate byte footprint of
    /// `pinned_keys` UNION every cross-channel awaiting-rewrap entry in
    /// `self.pending_doc_rewrap_keys`, plus an optional proposed snapshot or policy write,
    /// returning `Ok(())` iff every channel fits strictly inside `MAX_LOCAL_DOC_DOCS` (64) and
    /// total aggregate bytes fit inside `MAX_LOCAL_DOC_TOTAL_BYTES` (12 MiB).
    fn projected_protected_doc_footprint_fit(
        &self,
        pinned_keys: &BTreeSet<String>,
        proposed_snap: Option<(&str, &str, usize)>,
        proposed_pol: Option<(&str, &str, usize)>,
    ) -> Result<(), DocCacheOverflowReason> {
        let mut protected_snap_keys_by_chn: BTreeMap<String, BTreeSet<&str>> = BTreeMap::new();
        let mut protected_pol_keys_by_chn: BTreeMap<String, BTreeSet<&str>> = BTreeMap::new();
        let mut projected_bytes: usize = 0;
        let mut current_protected_bytes: usize = 0;
        let mut replacing_existing_protected_bytes: Option<usize> = None;
        for (k, list) in &self.living_doc_snapshots {
            let is_existing_protected =
                pinned_keys.contains(k.as_str()) || self.is_pending_doc_snap_key(k);
            if is_existing_protected && let Some(head) = list.last() {
                current_protected_bytes =
                    current_protected_bytes.saturating_add(head.body_markdown.len());
            }
            if proposed_snap.is_some_and(|(pk, rk, _)| k == pk || k == rk) {
                if self.is_pending_doc_snap_key(k) {
                    replacing_existing_protected_bytes =
                        Some(list.last().map(|s| s.body_markdown.len()).unwrap_or(0));
                }
                continue;
            }
            if is_existing_protected {
                protected_snap_keys_by_chn
                    .entry(doc_cache_key_channel(k))
                    .or_default()
                    .insert(k.as_str());
                // Older versions of a protected doc can be trimmed down to the latest head
                // snapshot during enforcement, so the irreducible footprint is the latest head.
                if let Some(head) = list.last() {
                    projected_bytes = projected_bytes.saturating_add(head.body_markdown.len());
                }
            }
        }
        if let Some((pk, _, bytes)) = proposed_snap {
            protected_snap_keys_by_chn
                .entry(doc_cache_key_channel(pk))
                .or_default()
                .insert(pk);
            projected_bytes = projected_bytes.saturating_add(bytes);
        }
        for (k, pol) in &self.living_doc_policies {
            let is_existing_protected =
                pinned_keys.contains(k.as_str()) || self.is_pending_doc_policy_key(k);
            if is_existing_protected {
                current_protected_bytes =
                    current_protected_bytes.saturating_add(pol.body_markdown.len());
            }
            if proposed_pol.is_some_and(|(pk, rk, _)| k == pk || k == rk) {
                if self.is_pending_doc_policy_key(k) {
                    replacing_existing_protected_bytes = Some(pol.body_markdown.len());
                }
                continue;
            }
            if is_existing_protected {
                protected_pol_keys_by_chn
                    .entry(doc_cache_key_channel(k))
                    .or_default()
                    .insert(k.as_str());
                projected_bytes = projected_bytes.saturating_add(pol.body_markdown.len());
            }
        }
        if let Some((pk, _, bytes)) = proposed_pol {
            protected_pol_keys_by_chn
                .entry(doc_cache_key_channel(pk))
                .or_default()
                .insert(pk);
            projected_bytes = projected_bytes.saturating_add(bytes);
        }
        if protected_snap_keys_by_chn
            .values()
            .any(|s| s.len() > MAX_LOCAL_DOC_DOCS)
            || protected_pol_keys_by_chn
                .values()
                .any(|s| s.len() > MAX_LOCAL_DOC_DOCS)
        {
            return Err(DocCacheOverflowReason::PerChannelDocLimit);
        }
        if projected_bytes <= MAX_LOCAL_DOC_TOTAL_BYTES {
            return Ok(());
        }
        // If a loaded state carries > 12 MiB solely from active awaiting-rewrap docs, still
        // allow non-growing in-place refreshes of an already-protected entry until `sync-mls`
        // settles the excess.
        if replacing_existing_protected_bytes.is_some()
            && projected_bytes <= current_protected_bytes
        {
            Ok(())
        } else {
            Err(DocCacheOverflowReason::TotalByteLimit)
        }
    }

    /// Trim unpinned, non-awaiting-rewrap local doc snapshots/policies (and excess older rollback
    /// versions) down toward `MAX_LOCAL_DOC_DOCS` / `MAX_LOCAL_DOC_TOTAL_BYTES`, strictly
    /// preserving the head snapshot and policy of every key in `self.pending_doc_rewrap_keys`.
    /// Returns the number of cached snapshot/policy entries removed.
    pub fn prune_unpinned_doc_cache_to_bounds(&mut self) -> usize {
        let before = self
            .living_doc_snapshots
            .values()
            .map(Vec::len)
            .sum::<usize>()
            + self.living_doc_policies.len();
        self.enforce_doc_cache_bounds_with_pinned(&BTreeSet::new());
        let after = self
            .living_doc_snapshots
            .values()
            .map(Vec::len)
            .sum::<usize>()
            + self.living_doc_policies.len();
        before.saturating_sub(after)
    }

    fn total_doc_cache_bytes(&self) -> usize {
        let snap_bytes: usize = self
            .living_doc_snapshots
            .values()
            .flat_map(|v| v.iter())
            .map(|s| s.body_markdown.len())
            .sum();
        let pol_bytes: usize = self
            .living_doc_policies
            .values()
            .map(|p| p.body_markdown.len())
            .sum();
        snap_bytes.saturating_add(pol_bytes)
    }

    fn enforce_doc_cache_bounds_with_pinned(&mut self, pinned_keys: &BTreeSet<String>) {
        // Enforce `MAX_LOCAL_DOC_DOCS` (64) per channel on snapshots (matching the server's
        // per-channel limit so one channel's small docs never evict another channel's slots).
        loop {
            let mut per_chn: BTreeMap<String, usize> = BTreeMap::new();
            for k in self.living_doc_snapshots.keys() {
                *per_chn.entry(doc_cache_key_channel(k)).or_insert(0) += 1;
            }
            let over_chns: BTreeSet<String> = per_chn
                .into_iter()
                .filter(|(_, count)| *count > MAX_LOCAL_DOC_DOCS)
                .map(|(chn, _)| chn)
                .collect();
            if over_chns.is_empty() {
                break;
            }
            // Never evict active `pinned_keys` OR any channel's awaiting-rewrap head in
            // `pending_doc_rewrap_keys`.
            let victim = self
                .living_doc_snapshots
                .iter()
                .filter(|(k, _)| {
                    over_chns.contains(&doc_cache_key_channel(k))
                        && !pinned_keys.contains(k.as_str())
                        && !self.is_pending_doc_snap_key(k)
                })
                .min_by_key(|(_, list)| list.iter().map(|s| s.saved_at_ms).max().unwrap_or(0))
                .map(|(k, _)| k.clone());
            match victim {
                Some(k) => {
                    let _ = self.living_doc_snapshots.remove(&k);
                }
                None => break,
            }
        }
        // Enforce `MAX_LOCAL_DOC_DOCS` (64) per channel on policies.
        loop {
            let mut per_chn: BTreeMap<String, usize> = BTreeMap::new();
            for k in self.living_doc_policies.keys() {
                *per_chn.entry(doc_cache_key_channel(k)).or_insert(0) += 1;
            }
            let over_chns: BTreeSet<String> = per_chn
                .into_iter()
                .filter(|(_, count)| *count > MAX_LOCAL_DOC_DOCS)
                .map(|(chn, _)| chn)
                .collect();
            if over_chns.is_empty() {
                break;
            }
            let victim = self
                .living_doc_policies
                .iter()
                .filter(|(k, _)| {
                    over_chns.contains(&doc_cache_key_channel(k))
                        && !pinned_keys.contains(k.as_str())
                        && !self.is_pending_doc_policy_key(k)
                })
                .min_by_key(|(_, p)| p.saved_at_ms)
                .map(|(k, _)| k.clone());
            match victim {
                Some(k) => {
                    let _ = self.living_doc_policies.remove(&k);
                }
                None => break,
            }
        }
        while self.total_doc_cache_bytes() > MAX_LOCAL_DOC_TOTAL_BYTES {
            // Evict oldest snapshot first:
            // - priority 0: non-pinned, non-pending docs
            // - priority 1: older historical versions (`list.len() > 1`) of awaiting-rewrap or
            //   active `pinned_keys` docs (ALWAYS keeping the newest head intact!)
            let victim_snap = self
                .living_doc_snapshots
                .iter()
                .filter_map(|(k, list)| {
                    if list.is_empty() {
                        return None;
                    }
                    let is_protected =
                        pinned_keys.contains(k.as_str()) || self.is_pending_doc_snap_key(k);
                    if is_protected && list.len() <= 1 {
                        return None;
                    }
                    let oldest = list.first()?;
                    let prio: u8 = u8::from(is_protected);
                    Some((prio, oldest.saved_at_ms, oldest.version, k.clone()))
                })
                .min();
            if let Some((_, _, _, k)) = victim_snap {
                if let Some(list) = self.living_doc_snapshots.get_mut(&k) {
                    if !list.is_empty() {
                        let _ = list.remove(0);
                    }
                    if list.is_empty() {
                        let _ = self.living_doc_snapshots.remove(&k);
                    }
                }
                continue;
            }
            let victim_pol = self
                .living_doc_policies
                .iter()
                .filter(|(k, _)| {
                    !pinned_keys.contains(k.as_str()) && !self.is_pending_doc_policy_key(k)
                })
                .min_by_key(|(_, p)| p.saved_at_ms)
                .map(|(k, _)| k.clone());
            match victim_pol {
                Some(k) => {
                    let _ = self.living_doc_policies.remove(&k);
                }
                None => break,
            }
        }
    }

    /// Prune expired cached decrypted messages (`expires_at_ms <= now_ms`) and enforce
    /// bounded count (`<= 512`) and total payload bytes (`<= 4 MiB`). Messages pinned by `hgy feed
    /// read` or by `--latest` ([`Self::feed_cache_pins`]) or unexpired 1:1 DM commitment pins
    /// ([`Self::commitment_cache_pins`]) are never evicted for room. The ones `--latest`
    /// pinned have limits of their own and don't count here.
    pub fn prune_cached_messages(&mut self, now_ms: u64) {
        self.cached_messages
            .retain(|_, m| m.expires_at_ms.is_none_or(|exp| exp > now_ms));
        let _ = self
            .commitment_cache_pins
            .prune_with_cached(&self.cached_messages, now_ms);
        let pinned: BTreeSet<&str> = self
            .feed_cache_pins
            .values()
            .flatten()
            .map(String::as_str)
            .collect();
        let commitment_pinned = self.commitment_cache_pins.active_pinned_event_ids(now_ms);
        let latest_pinned = self.latest_pinned_ids();
        let (mut count, mut bytes) = self
            .cached_messages
            .iter()
            .filter(|(k, _)| !latest_pinned.contains(k.as_str()))
            .fold((0usize, 0usize), |(n, total), (_, m)| {
                (n + 1, total.saturating_add(m.raw_payload_bytes.len()))
            });
        let mut victims: Vec<String> = Vec::new();
        if count > max_cached_mls_messages() || bytes > MAX_CACHED_MLS_MESSAGE_BYTES {
            let mut evictable: Vec<(u64, &String, usize)> = self
                .cached_messages
                .iter()
                .filter(|(k, _)| {
                    !pinned.contains(k.as_str()) && !commitment_pinned.contains(k.as_str())
                })
                .map(|(k, m)| (m.created_at_ms, k, m.raw_payload_bytes.len()))
                .collect();
            evictable.sort();
            for (_, id, len) in evictable {
                if count <= max_cached_mls_messages() && bytes <= MAX_CACHED_MLS_MESSAGE_BYTES {
                    break;
                }
                count -= 1;
                bytes = bytes.saturating_sub(len);
                victims.push(id.clone());
            }
        }
        for id in victims {
            let _ = self.cached_messages.remove(&id);
        }
        self.drop_stale_latest_pins();
    }

    /// The cached messages that `--latest` decrypted and did not print.
    pub(crate) fn latest_pinned_ids(&self) -> BTreeSet<&str> {
        self.feed_cache_pins
            .iter()
            .filter(|(key, _)| latest_pin_channel(key).is_some())
            .flat_map(|(_, ids)| ids)
            .map(String::as_str)
            .collect()
    }

    /// How many messages the feed sources pinned, and their payload bytes.
    fn feed_source_pin_usage(&self) -> (usize, usize) {
        self.feed_cache_pins
            .iter()
            .filter(|(key, _)| latest_pin_channel(key).is_none())
            .flat_map(|(_, ids)| ids)
            .fold((0, 0), |(count, bytes), id| {
                let len = self
                    .cached_messages
                    .get(id)
                    .map_or(0, |m| m.raw_payload_bytes.len());
                (count + 1, bytes.saturating_add(len))
            })
    }

    /// How many more unread messages fit in the pins, and how many payload bytes.
    pub(crate) fn unread_pin_room(&self) -> (usize, usize) {
        let (count, bytes) = self
            .latest_pinned_ids()
            .iter()
            .filter_map(|p| self.cached_messages.get(*p))
            .fold((0usize, 0usize), |(n, total), m| {
                (n + 1, total.saturating_add(m.raw_payload_bytes.len()))
            });
        (
            max_cached_mls_messages().saturating_sub(count),
            MAX_CACHED_MLS_MESSAGE_BYTES.saturating_sub(bytes),
        )
    }

    /// Pin the message `id`, which was just decrypted, is not printed yet, and is about to be
    /// cached with `len` payload bytes: its key is spent, so until it is printed the cache holds
    /// the only copy. Returns `false` when the pins are full. The caller then has to print it.
    pub(crate) fn try_pin_unread(&mut self, channel_id: &str, id: &str, len: usize) -> bool {
        if !self.latest_pinned_ids().contains(id) {
            let (slots, bytes) = self.unread_pin_room();
            if slots == 0 || len > bytes {
                return false;
            }
        }
        self.pin_unread_past_limit(channel_id, id);
        true
    }

    /// [`Self::try_pin_unread`] for a message that nothing prints now and that arrived after the
    /// last moment to refuse: it is pinned even when the pins are full.
    pub(crate) fn pin_unread_past_limit(&mut self, channel_id: &str, id: &str) {
        self.latest_pins_dirty |= self
            .feed_cache_pins
            .entry(latest_pin_key(channel_id))
            .or_default()
            .insert(id.to_string());
    }

    /// Release the pins of the unread messages that `senders` wrote in one group. Their messages
    /// in other groups and in DMs stay pinned: the cache holds the only copy of those too.
    /// Returns the message IDs.
    pub(crate) fn release_unread_pins_of(
        &mut self,
        channel_id: &str,
        senders: &BTreeSet<String>,
    ) -> BTreeSet<String> {
        let cached = &self.cached_messages;
        let theirs: BTreeSet<String> = self
            .feed_cache_pins
            .get(&latest_pin_key(channel_id))
            .into_iter()
            .flatten()
            .filter(|id| {
                cached
                    .get(*id)
                    .is_some_and(|m| senders.contains(&m.sender_agent_id))
            })
            .cloned()
            .collect();
        self.release_latest_pins(channel_id, |id| theirs.contains(id));
        theirs
    }

    /// Release the `--latest` pins of one group or DM that `done` accepts: messages that were
    /// printed, passed over by a read, or acknowledged.
    pub(crate) fn release_latest_pins(&mut self, channel_id: &str, done: impl Fn(&str) -> bool) {
        let key = latest_pin_key(channel_id);
        let Some(ids) = self.feed_cache_pins.get_mut(&key) else {
            return;
        };
        let before = ids.len();
        ids.retain(|id| !done(id));
        self.latest_pins_dirty |= ids.len() != before;
        if ids.is_empty() {
            let _ = self.feed_cache_pins.remove(&key);
        }
    }

    /// The group or DM with the most `--latest` pins, by its `grp_` ID.
    pub(crate) fn channel_with_most_latest_pins(&self) -> Option<&str> {
        self.feed_cache_pins
            .iter()
            .filter_map(|(key, ids)| Some((ids.len(), latest_pin_channel(key)?)))
            .max()
            .map(|(_, channel_id)| channel_id)
    }

    /// Drop the `--latest` pins whose message left the cache (it expired, or a save stopped
    /// between the pin and its message).
    fn drop_stale_latest_pins(&mut self) {
        let cached = &self.cached_messages;
        let mut dropped = false;
        self.feed_cache_pins.retain(|key, ids| {
            if latest_pin_channel(key).is_none() {
                return true;
            }
            let before = ids.len();
            ids.retain(|id| cached.contains_key(id));
            dropped |= ids.len() != before;
            !ids.is_empty()
        });
        self.latest_pins_dirty |= dropped;
    }

    /// Pin, for the feed source `source_key`, the cached messages it is about to show
    /// (`candidates`, in the order it shows them), so no ingestion on this device evicts them
    /// before they are shown with a passing `[post_decrypt]` screen. Drops pins whose message has
    /// left the cache first. Returns the candidates pinned (still cached), and the first candidate
    /// the pin caps refused, if any: the caller shows only what is pinned, and nothing from that
    /// candidate on. A candidate no longer cached is neither pinned nor refused.
    pub fn pin_cached_for_feed(
        &mut self,
        source_key: &str,
        candidates: &[String],
    ) -> (BTreeSet<String>, Option<String>) {
        self.drop_stale_feed_pins();
        let mut pinned = BTreeSet::new();
        let (mut total, mut bytes) = self.feed_source_pin_usage();
        for id in candidates {
            let Some(len) = self
                .cached_messages
                .get(id)
                .map(|m| m.raw_payload_bytes.len())
            else {
                continue;
            };
            let already = self
                .feed_cache_pins
                .get(source_key)
                .is_some_and(|ids| ids.contains(id));
            if !already {
                if total >= MAX_FEED_CACHE_PINS
                    || bytes.saturating_add(len) > MAX_FEED_CACHE_PINNED_BYTES
                {
                    return (pinned, Some(id.clone()));
                }
                total += 1;
                bytes = bytes.saturating_add(len);
                let _ = self
                    .feed_cache_pins
                    .entry(source_key.to_string())
                    .or_default()
                    .insert(id.clone());
            }
            let _ = pinned.insert(id.clone());
        }
        (pinned, None)
    }

    /// Release the pins of messages the feed source `source_key` showed with a passing
    /// `[post_decrypt]` screen, after its output was flushed. Returns whether anything changed.
    pub fn release_feed_pins(&mut self, source_key: &str, shown: &[String]) -> bool {
        let before: usize = self.feed_cache_pins.values().map(BTreeSet::len).sum();
        if let Some(ids) = self.feed_cache_pins.get_mut(source_key) {
            for id in shown {
                let _ = ids.remove(id);
            }
        }
        self.drop_stale_feed_pins();
        let after: usize = self.feed_cache_pins.values().map(BTreeSet::len).sum();
        before != after
    }

    /// The event IDs the feed source `source_key` has pinned.
    #[must_use]
    pub fn feed_pins_for(&self, source_key: &str) -> BTreeSet<String> {
        self.feed_cache_pins
            .get(source_key)
            .cloned()
            .unwrap_or_default()
    }

    /// Pin the cached message `id` for the feed source `source_key`, within the device's pin caps
    /// ([`MAX_FEED_CACHE_PINS`], [`MAX_FEED_CACHE_PINNED_BYTES`]). A message the source pinned
    /// already takes no new pin, so a full pin set can still show (and then release) its own rows.
    pub fn try_pin_cached_for_feed(
        &mut self,
        source_key: &str,
        id: &str,
    ) -> super::types::FeedPinAttempt {
        use super::types::FeedPinAttempt;
        let Some(len) = self
            .cached_messages
            .get(id)
            .map(|m| m.raw_payload_bytes.len())
        else {
            return FeedPinAttempt::NotCached;
        };
        if self
            .feed_cache_pins
            .get(source_key)
            .is_some_and(|ids| ids.contains(id))
        {
            return FeedPinAttempt::AlreadyPinned;
        }
        let (total, bytes) = self.feed_source_pin_usage();
        if total >= MAX_FEED_CACHE_PINS || bytes.saturating_add(len) > MAX_FEED_CACHE_PINNED_BYTES {
            return FeedPinAttempt::Refused;
        }
        let _ = self
            .feed_cache_pins
            .entry(source_key.to_string())
            .or_default()
            .insert(id.to_string());
        FeedPinAttempt::Pinned
    }

    /// Drop the feed source `source_key`'s pins at or below its read position `pos`, and pins
    /// whose message left the cache: a row at or below the position was read (here, or on
    /// another device), so nothing will show or release it. Returns whether anything changed.
    pub fn drop_feed_pins_through(&mut self, source_key: &str, pos: u64) -> bool {
        let before: usize = self.feed_cache_pins.values().map(BTreeSet::len).sum();
        if let Some(ids) = self.feed_cache_pins.get_mut(source_key) {
            ids.retain(|id| {
                bba_proto::parse_typed_id(bba_proto::IdKind::Event, id).is_ok_and(|raw| raw > pos)
            });
        }
        self.drop_stale_feed_pins();
        let after: usize = self.feed_cache_pins.values().map(BTreeSet::len).sum();
        before != after
    }

    /// Keep only the feed source pins whose source `keep(channel_id, feed_id, sid)` accepts; a
    /// feed source's key is `"{channel_id}|{feed_id}|{sid}"`. Every other pin (a dead-letter
    /// row's, keyed otherwise) is left as it is. Returns whether anything changed.
    pub fn retain_feed_source_pins(&mut self, keep: impl Fn(&str, &str, &str) -> bool) -> bool {
        let before: usize = self.feed_cache_pins.values().map(BTreeSet::len).sum();
        for (key, ids) in &mut self.feed_cache_pins {
            let parts: Vec<&str> = key.split('|').collect();
            if let [channel_id, feed_id, sid] = parts.as_slice()
                && !keep(channel_id, feed_id, sid)
            {
                ids.clear();
            }
        }
        self.drop_stale_feed_pins();
        let after: usize = self.feed_cache_pins.values().map(BTreeSet::len).sum();
        before != after
    }

    /// Drop pins whose message is no longer cached (expired), and sources left with none.
    fn drop_stale_feed_pins(&mut self) {
        let cached = &self.cached_messages;
        for ids in self.feed_cache_pins.values_mut() {
            ids.retain(|id| cached.contains_key(id));
        }
        self.feed_cache_pins.retain(|_, ids| !ids.is_empty());
    }

    /// Cache a decrypted MLS application message (never calling this for burn-on-read
    /// `delete_after_read_ms = 0` messages) and enforce bounds.
    pub fn record_cached_message(&mut self, msg: CachedMlsMessage, now_ms: u64) {
        if msg.raw_payload_bytes.len() > MAX_CACHED_MLS_MESSAGE_BYTES {
            return;
        }
        self.cached_messages.insert(msg.event_id.clone(), msg);
        self.prune_cached_messages(now_ms);
    }

    /// Cache a decrypted MLS application message and admit an optional eligible 1:1 DM commitment
    /// pin BEFORE trimming `cached_messages` for count/size capacity so newly read older
    /// commitments survive trimming.
    pub fn record_cached_message_with_commitment_pin(
        &mut self,
        msg: CachedMlsMessage,
        pin_req: Option<CommitmentPinRequest>,
        now_ms: u64,
    ) -> Option<CommitmentPinAdmission> {
        if msg.raw_payload_bytes.len() > MAX_CACHED_MLS_MESSAGE_BYTES {
            return None;
        }
        self.cached_messages.insert(msg.event_id.clone(), msg);
        let admission = pin_req.map(|req| {
            self.commitment_cache_pins
                .admit_pin(req, &self.cached_messages, now_ms)
        });
        self.prune_cached_messages(now_ms);
        admission
    }

    /// Remove one cached message entry (for example when cancelling a pending scheduled DM or
    /// quarantining a screened message) along with any associated commitment pin/overflow record.
    pub fn remove_cached_message(&mut self, event_id: &str) -> bool {
        let removed_msg = self.cached_messages.remove(event_id).is_some();
        let removed_pin = self.commitment_cache_pins.remove_event(event_id);
        removed_msg || removed_pin
    }

    fn pending_scheduled_dm_key(dm_id: &str, idempotency_key: &str) -> String {
        format!("{dm_id}:{idempotency_key}")
    }

    /// Prune expired pending idempotent scheduled-DM requests and enforce bounded count.
    pub fn prune_pending_scheduled_dm_requests(&mut self, now_ms: u64) {
        self.pending_scheduled_dm_requests
            .retain(|_, req| req.expires_at_ms > now_ms);
        while self.pending_scheduled_dm_requests.len() > MAX_PENDING_SCHEDULED_DM_REQUESTS {
            let victim = self
                .pending_scheduled_dm_requests
                .iter()
                .min_by_key(|(_, r)| (r.created_at_ms, r.idempotency_key.clone()))
                .map(|(k, _)| k.clone());
            match victim {
                Some(k) => {
                    let _ = self.pending_scheduled_dm_requests.remove(&k);
                }
                None => break,
            }
        }
    }

    /// Persist an in-flight signed scheduled-DM request envelope for byte-identical retry under
    /// `--idempotency-key` before transmitting it to the server.
    pub fn record_pending_scheduled_dm_request(
        &mut self,
        req: PendingScheduledDmRequest,
        now_ms: u64,
    ) {
        let key = Self::pending_scheduled_dm_key(&req.dm_id, &req.idempotency_key);
        self.pending_scheduled_dm_requests.insert(key, req);
        self.prune_pending_scheduled_dm_requests(now_ms);
    }

    /// Look up a non-expired persisted signed scheduled-DM request for `(dm_id, idempotency_key)`.
    #[must_use]
    pub fn get_pending_scheduled_dm_request(
        &self,
        dm_id: &str,
        idempotency_key: &str,
        now_ms: u64,
    ) -> Option<&PendingScheduledDmRequest> {
        let key = Self::pending_scheduled_dm_key(dm_id, idempotency_key);
        self.pending_scheduled_dm_requests
            .get(&key)
            .filter(|req| req.expires_at_ms > now_ms)
    }

    /// Remove a definitively rejected pending scheduled-DM request.
    pub fn remove_pending_scheduled_dm_request(
        &mut self,
        dm_id: &str,
        idempotency_key: &str,
    ) -> bool {
        let key = Self::pending_scheduled_dm_key(dm_id, idempotency_key);
        self.pending_scheduled_dm_requests.remove(&key).is_some()
    }

    /// Mark an idempotent scheduled-DM request completed after the server returns `201 Created`:
    /// immediately zeroizes and clears `request_json_bytes` (leaving zero decryptable ciphertext
    /// or plaintext on disk) while retaining the non-sensitive `ScheduledDmViewDto` receipt and
    /// `payload_sha384` commitment for the 24 h idempotency window.
    pub fn mark_scheduled_dm_request_completed(
        &mut self,
        dm_id: &str,
        idempotency_key: &str,
        receipt_json: Vec<u8>,
        now_ms: u64,
    ) {
        let key = Self::pending_scheduled_dm_key(dm_id, idempotency_key);
        if let Some(entry) = self.pending_scheduled_dm_requests.get_mut(&key) {
            entry.request_json_bytes.zeroize();
            entry.request_json_bytes.clear();
            entry.completed_receipt_json = Some(receipt_json);
            entry.expires_at_ms = entry
                .created_at_ms
                .saturating_add(PENDING_SCHEDULED_DM_TTL_MS);
        }
        self.prune_pending_scheduled_dm_requests(now_ms);
    }

    fn topic_receive_key(channel_id: &str, topic: &str) -> String {
        format!("{channel_id}/{topic}")
    }

    /// Look up the persisted advancing receive-ratchet snapshot for `(channel_id, topic)` strictly
    /// when its stored `mls_epoch` matches `expected_epoch`.
    #[must_use]
    pub fn get_topic_receive_state(
        &self,
        channel_id: &str,
        topic: &str,
        expected_epoch: u64,
    ) -> Option<&PersistedTopicReceiveState> {
        let key = Self::topic_receive_key(channel_id, topic);
        self.topic_receive_snapshots
            .get(&key)
            .filter(|s| s.mls_epoch == expected_epoch)
    }

    /// Estimated aggregate serialized bytes across all persisted per-topic receive-ratchet snapshots.
    #[must_use]
    pub fn total_topic_receive_snapshot_bytes(&self) -> usize {
        self.topic_receive_snapshots
            .iter()
            .map(|(k, v)| {
                k.len()
                    .saturating_add(16)
                    .saturating_add(v.group.estimated_encoded_bytes())
            })
            .sum()
    }

    /// Evict the single oldest disposable per-topic receive-ratchet snapshot (optionally
    /// protecting `protect_key`), returning `true` if an entry was removed.
    pub fn evict_oldest_topic_receive_snapshot(&mut self, protect_key: Option<&str>) -> bool {
        let victim = self
            .topic_receive_snapshots
            .iter()
            .filter(|(k, _)| protect_key.is_none_or(|p| k.as_str() != p))
            .min_by_key(|(k, s)| (s.updated_at_ms, k.as_str()))
            .map(|(k, _)| k.clone());
        match victim {
            Some(k) => self.topic_receive_snapshots.remove(&k).is_some(),
            None => false,
        }
    }

    /// Persist an updated same-epoch per-topic receive-ratchet snapshot, bounding both total count
    /// (`<= MAX_TOPIC_RECEIVE_SNAPSHOTS`) and aggregate serialized footprint
    /// (`<= MAX_TOPIC_RECEIVE_SNAPSHOTS_TOTAL_BYTES`) via LRU eviction.
    pub fn put_topic_receive_state(
        &mut self,
        channel_id: &str,
        topic: &str,
        mls_epoch: u64,
        group: PersistedMlsGroupState,
        now_ms: u64,
    ) {
        let key = Self::topic_receive_key(channel_id, topic);
        if key
            .len()
            .saturating_add(16)
            .saturating_add(group.estimated_encoded_bytes())
            > MAX_TOPIC_RECEIVE_SNAPSHOTS_TOTAL_BYTES
        {
            return;
        }
        self.topic_receive_snapshots.insert(
            key.clone(),
            PersistedTopicReceiveState {
                mls_epoch,
                updated_at_ms: now_ms,
                group,
            },
        );
        while self.topic_receive_snapshots.len() > MAX_TOPIC_RECEIVE_SNAPSHOTS
            || self.total_topic_receive_snapshot_bytes() > MAX_TOPIC_RECEIVE_SNAPSHOTS_TOTAL_BYTES
        {
            if !self.evict_oldest_topic_receive_snapshot(Some(key.as_str())) {
                break;
            }
        }
    }

    /// Prune and zeroize every per-topic receive-ratchet snapshot for `channel_id` whose epoch
    /// differs from `keep_epoch` (`None` removes all topic snapshots for the group), preserving
    /// strict `max_past_epochs(0)` forward secrecy on every epoch advance.
    pub fn prune_topic_receive_states_for_channel(
        &mut self,
        channel_id: &str,
        keep_epoch: Option<u64>,
    ) {
        let prefix = format!("{channel_id}/");
        self.topic_receive_snapshots.retain(|k, v| {
            if !k.starts_with(&prefix) {
                return true;
            }
            keep_epoch == Some(v.mls_epoch)
        });
    }

    /// Drop every cached Living Document snapshot, policy and re-seal mark of a group this device
    /// has left.
    pub fn clear_all_group_doc_caches(&mut self, channel_id: &str) {
        let canon = canonical_channel_cache_id(channel_id);
        self.living_doc_snapshots
            .retain(|k, _| doc_cache_key_channel(k) != canon);
        self.living_doc_policies
            .retain(|k, _| doc_cache_key_channel(k) != canon);
        self.doc_rewrap_settled_epochs
            .retain(|k, _| doc_cache_key_channel(k) != canon);
        self.pending_doc_rewrap_keys
            .retain(|k| doc_cache_key_channel(k) != canon);
    }

    /// Clear all in-`mls-state.enc` ephemeral caches belonging to a forgotten group while leaving
    /// Living Doc snapshots/policies untouched.
    pub fn clear_ephemeral_group_caches(&mut self, channel_id: &str) {
        let canon = canonical_channel_cache_id(channel_id);
        self.pending_commits
            .retain(|k, _| canonical_channel_cache_id(k) != canon);
        let _ = self.pending_undecrypted_messages.remove(channel_id);
        let _ = self.pending_undecrypted_messages.remove(&canon);
        let _ = self.expired_undecrypted_notices.remove(channel_id);
        let _ = self.expired_undecrypted_notices.remove(&canon);
        let raw_prefix = format!("{channel_id}|");
        let canon_prefix = format!("{canon}|");
        self.feed_catchup_printed_timer_ids
            .retain(|k, _| !k.starts_with(&raw_prefix) && !k.starts_with(&canon_prefix));
        self.prune_stale_forward_distance_ids();
        self.prune_topic_receive_states_for_channel(channel_id, None);
        if canon != channel_id {
            self.prune_topic_receive_states_for_channel(&canon, None);
        }
        self.cached_messages
            .retain(|_, m| m.channel_id != channel_id && m.channel_id != canon);
        self.release_latest_pins(&canon, |_| true);
        let _ = self.commitment_cache_pins.remove_channel(channel_id);
        if canon != channel_id {
            let _ = self.commitment_cache_pins.remove_channel(&canon);
        }
        let _ = self.unfiltered_read_watermarks.remove(channel_id);
        let _ = self.unfiltered_read_watermarks.remove(&canon);
        let _ = self.pending_rejoin_groups.remove(channel_id);
        let _ = self.pending_rejoin_groups.remove(&canon);
    }

    /// Return `true` when `msg_id` was retained solely due to a `--topic`-filtered OpenMLS
    /// `TooDistantInTheFuture` forward-distance deferral.
    #[must_use]
    pub fn is_forward_distance_pending(&self, msg_id: &str) -> bool {
        self.pending_forward_distance_msg_ids.contains(msg_id)
    }

    /// Return `true` when `m` is a genuinely irreplaceable disappearing delivery (never a
    /// `--topic`-deferred forward-distance row, which stays bounded and evictable so forged
    /// far-generation rows can never exhaust topic read allowances).
    pub(crate) fn is_irreplaceable_pending(&self, m: &PersistedPendingUndecryptedMessage) -> bool {
        !self.is_forward_distance_pending(&m.msg_id)
            && (m.retention_priority() > 0 || m.decrypted_plaintext.is_some())
    }

    /// Eviction ordering rank for pending undecrypted rows:
    /// - `0`: `--topic`-deferred forward-distance row (evict FIRST!)
    /// - `1`: refetchable ordinary row (`delete_after_read_ms == None`, still ciphertext)
    /// - `2`: genuine timed disappearing row (`delete_after_read_ms > 0`), or any row already
    ///   holding decrypted plaintext (a `hook_deferred` message, or one waiting for its output to
    ///   flush): the ratchet has advanced past it, so it can never be fetched and decrypted again
    ///   ([`Self::is_irreplaceable_pending`] counts it the same way)
    /// - `3`: genuine zero-delay burn-on-read (`delete_after_read_ms == Some(0)`)
    fn pending_eviction_priority_with(
        fd_ids: &BTreeSet<String>,
        m: &PersistedPendingUndecryptedMessage,
    ) -> u8 {
        if fd_ids.contains(&m.msg_id) {
            0
        } else if m.decrypted_plaintext.is_some() {
            m.retention_priority().saturating_add(1).max(2)
        } else {
            m.retention_priority().saturating_add(1)
        }
    }

    fn prune_stale_forward_distance_ids(&mut self) {
        if self.pending_forward_distance_msg_ids.is_empty() {
            return;
        }
        let live_ids: BTreeSet<&str> = self
            .pending_undecrypted_messages
            .values()
            .flat_map(|v| v.iter().map(|m| m.msg_id.as_str()))
            .collect();
        self.pending_forward_distance_msg_ids
            .retain(|id| live_ids.contains(id.as_str()));
    }

    /// Evict all `--topic`-deferred forward-distance pending rows on `channel_id` (used before
    /// ever refusing a `--topic` read), returning how many rows were removed.
    pub fn evict_forward_distance_pending_for_channel(&mut self, channel_id: &str) -> usize {
        if self.pending_forward_distance_msg_ids.is_empty() {
            return 0;
        }
        let Some(list) = self.pending_undecrypted_messages.get_mut(channel_id) else {
            return 0;
        };
        let before = list.len();
        let fd_ids = &mut self.pending_forward_distance_msg_ids;
        list.retain(|m| !fd_ids.remove(&m.msg_id));
        let removed = before.saturating_sub(list.len());
        if list.is_empty() {
            let _ = self.pending_undecrypted_messages.remove(channel_id);
        }
        removed
    }

    /// Return detailed irreplaceable (`delete_after_read_ms.is_some()` and NOT a `--topic`-deferred
    /// forward-distance row) pending-undecrypted slot and byte usage for `channel_id` and globally
    /// across `mls-state.enc` after excluding expired entries (`retain_until_ms <= now_ms`) and
    /// evictable ordinary/forward-distance entries.
    #[must_use]
    pub fn irreplaceable_pending_usage(
        &self,
        channel_id: &str,
        now_ms: u64,
    ) -> IrreplaceablePendingUsage {
        let (used_channel_slots, used_channel_bytes) = self
            .pending_undecrypted_messages
            .get(channel_id)
            .map(|list| {
                list.iter()
                    .filter(|m| m.retain_until_ms > now_ms && self.is_irreplaceable_pending(m))
                    .fold((0usize, 0usize), |(c, b), m| {
                        (
                            c + 1,
                            b.saturating_add(crate::mls_read_budget::pending_entry_kept_bytes(m)),
                        )
                    })
            })
            .unwrap_or((0, 0));
        let used_global_bytes: usize = self
            .pending_undecrypted_messages
            .values()
            .flat_map(|v| v.iter())
            .filter(|m| m.retain_until_ms > now_ms && self.is_irreplaceable_pending(m))
            .map(crate::mls_read_budget::pending_entry_kept_bytes)
            .sum();
        let avail_channel_slots =
            MAX_PENDING_UNDECRYPTED_PER_CHANNEL.saturating_sub(used_channel_slots);
        let avail_channel_bytes =
            MAX_PENDING_UNDECRYPTED_PER_CHANNEL_BYTES.saturating_sub(used_channel_bytes);
        let avail_global_bytes =
            MAX_PENDING_UNDECRYPTED_TOTAL_BYTES.saturating_sub(used_global_bytes);
        IrreplaceablePendingUsage {
            used_channel_slots,
            used_channel_bytes,
            used_global_bytes,
            avail_channel_slots,
            avail_channel_bytes,
            avail_global_bytes,
        }
    }

    /// Return the persisted unfiltered `GET /messages` watermark for `channel_id`, if any.
    #[must_use]
    pub fn unfiltered_read_watermark(&self, channel_id: &str) -> Option<UnfilteredReadWatermark> {
        self.unfiltered_read_watermarks.get(channel_id).copied()
    }

    /// Monotonically advance the unfiltered `GET /messages` watermark for `channel_id`, returning
    /// `true` if the persisted watermark changed.
    pub fn record_unfiltered_read_watermark(
        &mut self,
        channel_id: &str,
        max_epoch: u64,
        max_event_id: u64,
    ) -> bool {
        let prev = self.unfiltered_read_watermarks.get(channel_id).copied();
        let next = match prev {
            Some(old) => UnfilteredReadWatermark {
                max_epoch: old.max_epoch.max(max_epoch),
                max_event_id: old.max_event_id.max(max_event_id),
            },
            None => UnfilteredReadWatermark {
                max_epoch,
                max_event_id,
            },
        };
        if prev == Some(next) {
            return false;
        }
        self.unfiltered_read_watermarks
            .insert(channel_id.to_string(), next);
        while self.unfiltered_read_watermarks.len() > MAX_UNFILTERED_READ_WATERMARKS {
            let victim = self
                .unfiltered_read_watermarks
                .keys()
                .find(|k| {
                    k.as_str() != channel_id
                        && !self.pending_undecrypted_messages.contains_key(k.as_str())
                })
                .or_else(|| {
                    self.unfiltered_read_watermarks
                        .keys()
                        .find(|k| k.as_str() != channel_id)
                })
                .cloned();
            let Some(k) = victim else {
                break;
            };
            let _ = self.unfiltered_read_watermarks.remove(&k);
        }
        true
    }

    /// Return the set of timed message event IDs already printed during `hgy feed read` catch-up
    /// for `catchup_key` (`"{channel_id}|{feed_id}|{sid}"`).
    #[must_use]
    pub fn feed_catchup_printed_timer_ids_for(&self, catchup_key: &str) -> BTreeSet<u64> {
        self.feed_catchup_printed_timer_ids
            .get(catchup_key)
            .map(|v| v.iter().copied().collect())
            .unwrap_or_default()
    }

    /// Record `newly_printed` timed message event IDs for `catchup_key` and prune all IDs
    /// `<= settled_pos` (removing the key once empty). Strictly bounded to 128 keys / 256 IDs
    /// per key so catch-up tracking cannot grow unboundedly.
    pub fn update_feed_catchup_printed_timer_ids(
        &mut self,
        catchup_key: &str,
        newly_printed: &[u64],
        settled_pos: u64,
    ) -> bool {
        const MAX_CATCHUP_KEYS: usize = 128;
        const MAX_IDS_PER_KEY: usize = 256;
        let prev = self
            .feed_catchup_printed_timer_ids
            .get(catchup_key)
            .cloned()
            .unwrap_or_default();
        let mut merged = prev.clone();
        merged.extend(newly_printed.iter().copied());
        merged.sort_unstable();
        merged.dedup();
        merged.retain(|id| *id > settled_pos);
        if merged.len() > MAX_IDS_PER_KEY {
            let drop_n = merged.len() - MAX_IDS_PER_KEY;
            merged.drain(..drop_n);
        }
        if merged == prev {
            return false;
        }
        if merged.is_empty() {
            self.feed_catchup_printed_timer_ids.remove(catchup_key);
        } else {
            self.feed_catchup_printed_timer_ids
                .insert(catchup_key.to_string(), merged);
            while self.feed_catchup_printed_timer_ids.len() > MAX_CATCHUP_KEYS {
                let Some(evict) = self
                    .feed_catchup_printed_timer_ids
                    .keys()
                    .find(|k| k.as_str() != catchup_key)
                    .cloned()
                else {
                    break;
                };
                self.feed_catchup_printed_timer_ids.remove(&evict);
            }
        }
        true
    }

    /// Evict disposable entries in a single size-aware pass until at least `target_plain_bytes`
    /// of estimated serialized plaintext have been reclaimed (or zero disposables remain), strictly
    /// preserving live MLS group state, awaiting-rewrap docs, and irreplaceable disappearing
    /// pending messages (`delete_after_read_ms.is_some()`):
    /// 1. Disposable per-topic receive-ratchet snapshots (oldest first)
    /// 2. Already-decrypted `cached_messages` (oldest first)
    /// 3. Refetchable priority-0 (`delete_after_read_ms == None`) `pending_undecrypted_messages`
    /// 4. Refetchable `cached_device_keys` (evicted before docs since pubkeys can always be refetched)
    /// 5. Unpinned, non-awaiting-rewrap `living_doc_snapshots` / `living_doc_policies` (oldest first)
    ///
    /// Returns the estimated plaintext bytes reclaimed (`0` when no disposable entries remain).
    pub fn evict_disposables_for_state_budget(&mut self, target_plain_bytes: usize) -> usize {
        if target_plain_bytes == 0 {
            return 0;
        }
        let mut freed: usize = 0;

        // Stage 1: disposable per-topic receive-ratchet snapshots (oldest first).
        while freed < target_plain_bytes {
            let Some(oldest_key) = self
                .topic_receive_snapshots
                .iter()
                .min_by_key(|(k, v)| (v.updated_at_ms, k.as_str()))
                .map(|(k, _)| k.clone())
            else {
                break;
            };
            if let Some(removed) = self.topic_receive_snapshots.remove(&oldest_key) {
                let entry_bytes = oldest_key
                    .len()
                    .saturating_add(removed.group.group_id.len())
                    .saturating_add(
                        removed
                            .group
                            .entries
                            .iter()
                            .map(|(k, v)| k.len().saturating_add(v.len()))
                            .sum::<usize>(),
                    )
                    .max(1);
                freed = freed.saturating_add(entry_bytes);
            } else {
                break;
            }
        }
        if freed >= target_plain_bytes {
            return freed;
        }

        // Stage 2: already-decrypted `cached_messages` (oldest first), never one a feed pinned
        // to show next or an active 1:1 DM commitment pin.
        if !self.cached_messages.is_empty() {
            let now_ms = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_millis() as u64)
                .unwrap_or(0);
            let _ = self
                .commitment_cache_pins
                .prune_with_cached(&self.cached_messages, now_ms);
            let pinned: BTreeSet<&str> = self
                .feed_cache_pins
                .values()
                .flatten()
                .map(String::as_str)
                .collect();
            let commitment_pinned = self.commitment_cache_pins.active_pinned_event_ids(now_ms);
            let mut order: Vec<(u64, String)> = self
                .cached_messages
                .iter()
                .filter(|(k, _)| {
                    !pinned.contains(k.as_str()) && !commitment_pinned.contains(k.as_str())
                })
                .map(|(k, m)| (m.created_at_ms, k.clone()))
                .collect();
            order.sort();
            for (_, k) in order {
                if freed >= target_plain_bytes {
                    return freed;
                }
                if let Some(m) = self.cached_messages.remove(&k) {
                    freed = freed.saturating_add(
                        m.raw_payload_bytes
                            .len()
                            .saturating_add(m.event_id.len())
                            .saturating_add(64),
                    );
                }
            }
        }
        if freed >= target_plain_bytes {
            return freed;
        }

        // Stage 3: evictable (`--topic` forward-distance first, then refetchable ordinary
        // `delete_after_read_ms == None`) pending undecrypted rows only — NEVER drop genuine
        // irreplaceable burn-on-read / disappearing deliveries.
        let fd_ref = &self.pending_forward_distance_msg_ids;
        let mut prio0: Vec<(u8, u64, u64, String, String)> = Vec::new();
        for (chn, list) in &self.pending_undecrypted_messages {
            for m in list {
                let is_fd = fd_ref.contains(&m.msg_id);
                // A row holding decrypted plaintext (a `hook_deferred` message, or one waiting
                // for its output to flush) can never be fetched and decrypted again: never
                // trimmed, whatever the budget.
                if (is_fd || m.retention_priority() == 0) && m.decrypted_plaintext.is_none() {
                    let prio = Self::pending_eviction_priority_with(fd_ref, m);
                    prio0.push((
                        prio,
                        m.retain_until_ms,
                        m.created_at_ms,
                        chn.clone(),
                        m.msg_id.clone(),
                    ));
                }
            }
        }
        prio0.sort();
        for (_, _, _, chn_k, msg_id) in prio0 {
            if freed >= target_plain_bytes {
                return freed;
            }
            if let Some(list) = self.pending_undecrypted_messages.get_mut(&chn_k)
                && let Some(pos) = list.iter().position(|m| m.msg_id == msg_id)
            {
                let removed = list.remove(pos);
                let _ = self
                    .pending_forward_distance_msg_ids
                    .remove(&removed.msg_id);
                freed = freed.saturating_add(removed.wire_dto_json.len().saturating_add(48));
                if list.is_empty() {
                    let _ = self.pending_undecrypted_messages.remove(&chn_k);
                }
            }
        }
        if freed >= target_plain_bytes {
            return freed;
        }

        // Stage 4: refetchable `cached_device_keys` (always refetchable from `/devices`, so drop
        // before unpinned local living-doc snapshots that may be the only local rollback copy).
        while freed < target_plain_bytes {
            let Some(first_key) = self.cached_device_keys.keys().next().copied() else {
                break;
            };
            if let Some(pk) = self.cached_device_keys.remove(&first_key) {
                freed = freed.saturating_add(pk.len().saturating_add(24));
            } else {
                break;
            }
        }
        if freed >= target_plain_bytes {
            return freed;
        }

        // Stage 5: unpinned, non-awaiting-rewrap `living_doc_snapshots` and `living_doc_policies`
        // (oldest first), never touching entries in `pending_doc_rewrap_keys`.
        while freed < target_plain_bytes {
            let victim = self
                .living_doc_snapshots
                .iter()
                .filter(|(k, list)| !list.is_empty() && !self.is_pending_doc_snap_key(k))
                .map(|(k, list)| {
                    (
                        list.first().map(|s| s.saved_at_ms).unwrap_or(0),
                        k.as_str(),
                        false,
                    )
                })
                .chain(
                    self.living_doc_policies
                        .iter()
                        .filter(|(k, _)| !self.is_pending_doc_policy_key(k))
                        .map(|(k, p)| (p.saved_at_ms, k.as_str(), true)),
                )
                .min()
                .map(|(_, k, is_pol)| (k.to_string(), is_pol));
            let Some((k, is_policy)) = victim else {
                break;
            };
            if is_policy {
                if let Some(pol) = self.living_doc_policies.remove(&k) {
                    freed = freed.saturating_add(pol.body_markdown.len().saturating_add(64));
                }
            } else if let Some(list) = self.living_doc_snapshots.get_mut(&k) {
                if !list.is_empty() {
                    let removed = list.remove(0);
                    freed = freed.saturating_add(removed.body_markdown.len().saturating_add(64));
                }
                if list.is_empty() {
                    let _ = self.living_doc_snapshots.remove(&k);
                }
            }
        }
        freed
    }

    /// Return the group IDs currently holding non-expired irreplaceable pending messages so an
    /// operator hitting global capacity knows which group/DM to read to free space.
    #[must_use]
    pub fn channels_with_irreplaceable_pending(&self, now_ms: u64) -> Vec<String> {
        self.pending_undecrypted_messages
            .iter()
            .filter(|(_, list)| {
                list.iter()
                    .any(|m| m.retain_until_ms > now_ms && self.is_irreplaceable_pending(m))
            })
            .map(|(chn, _)| chn.clone())
            .collect()
    }

    /// Drop ONLY expired retained undecrypted encrypted wire envelopes (`retain_until_ms <= now_ms`)
    /// without evicting any live irreplaceable rows (used on `mls-state.enc` load so loaded states
    /// never lose live retained burn-on-read deliveries before recovery).
    ///
    /// Expired set-aside ciphertexts (`decrypted_plaintext.is_none()`, excluding `--topic`
    /// forward-distance deferrals) have their ciphertext discarded immediately and ONLY their
    /// `msg_id` recorded in `expired_undecrypted_notices` so the group's next read still reports
    /// `expired_undecrypted` (doc 05 §4.3).
    pub fn prune_expired_pending_undecrypted_messages(&mut self, now_ms: u64) {
        let fd_ids = &self.pending_forward_distance_msg_ids;
        let notices = &mut self.expired_undecrypted_notices;
        for (chn, list) in &mut self.pending_undecrypted_messages {
            list.retain(|m| {
                if m.retain_until_ms > now_ms {
                    true
                } else {
                    if m.decrypted_plaintext.is_none()
                        && !fd_ids.contains(&m.msg_id)
                        && !is_staged_burned_pending_entry(m)
                    {
                        let entry = notices.entry(chn.clone()).or_default();
                        if !entry.iter().any(|id| id == &m.msg_id) {
                            if entry.len() >= MAX_PENDING_UNDECRYPTED_PER_CHANNEL {
                                let _ = entry.remove(0);
                            }
                            entry.push(m.msg_id.clone());
                        }
                    }
                    false
                }
            });
        }
        self.pending_undecrypted_messages
            .retain(|_, list| !list.is_empty());
        self.prune_stale_forward_distance_ids();
    }

    /// Prune expired retained undecrypted encrypted wire envelopes (`retain_until_ms <= now_ms`)
    /// and enforce per-channel count (`<= MAX_PENDING_UNDECRYPTED_PER_CHANNEL`), per-channel byte
    /// (`<= MAX_PENDING_UNDECRYPTED_PER_CHANNEL_BYTES`), and aggregate byte
    /// (`<= MAX_PENDING_UNDECRYPTED_TOTAL_BYTES`) caps, ALWAYS evicting `--topic`-deferred
    /// forward-distance rows (`rank 0`) and refetchable ordinary messages (`rank 1`) before timed
    /// disappearing (`rank 2`) and zero-delay burn-on-read (`rank 3`) copies.
    pub fn prune_pending_undecrypted_messages(&mut self, now_ms: u64) {
        self.prune_pending_undecrypted_messages_with_headroom(None, now_ms, 0, 0);
    }

    fn prune_pending_undecrypted_messages_with_headroom(
        &mut self,
        only_channel: Option<&str>,
        now_ms: u64,
        extra_slots: usize,
        extra_bytes: usize,
    ) {
        self.prune_expired_pending_undecrypted_messages(now_ms);
        let cap_ch_slots = MAX_PENDING_UNDECRYPTED_PER_CHANNEL.saturating_add(extra_slots);
        let cap_ch_bytes = MAX_PENDING_UNDECRYPTED_PER_CHANNEL_BYTES.saturating_add(extra_bytes);
        // Keep the global irreplaceable byte ceiling strictly at `MAX_PENDING_UNDECRYPTED_TOTAL_BYTES`
        // (24 MiB) even during a bounded legacy probe so no probe can ever lift global bytes above
        // 24 MiB and cause another channel's write to evict disappearing rows.
        let cap_global_bytes = MAX_PENDING_UNDECRYPTED_TOTAL_BYTES;
        let fd_ids = &mut self.pending_forward_distance_msg_ids;
        let trim_channel_list = |list: &mut Vec<PersistedPendingUndecryptedMessage>,
                                 fd_set: &mut BTreeSet<String>,
                                 max_slots: usize,
                                 max_bytes: usize| {
            // Always cap `--topic`-deferred forward-distance rows per channel (oldest dropped)
            // before checking aggregate slot/byte ceilings.
            while list.iter().filter(|m| fd_set.contains(&m.msg_id)).count()
                > MAX_FORWARD_DISTANCE_PENDING_PER_CHANNEL
            {
                let victim_idx = list
                    .iter()
                    .enumerate()
                    .filter(|(_, m)| fd_set.contains(&m.msg_id))
                    .min_by_key(|(idx, m)| (m.retain_until_ms, m.created_at_ms, *idx))
                    .map(|(idx, _)| idx);
                match victim_idx {
                    Some(idx) => {
                        let removed = list.remove(idx);
                        let _ = fd_set.remove(&removed.msg_id);
                    }
                    None => break,
                }
            }
            while list.len() > max_slots
                || list.iter().map(|m| m.wire_dto_json.len()).sum::<usize>() > max_bytes
            {
                let victim_idx = list
                    .iter()
                    .enumerate()
                    .min_by_key(|(idx, m)| {
                        let prio = Self::pending_eviction_priority_with(fd_set, m);
                        (prio, m.retain_until_ms, m.created_at_ms, *idx)
                    })
                    .map(|(idx, _)| idx)
                    .unwrap_or(0);
                let removed = list.remove(victim_idx);
                let _ = fd_set.remove(&removed.msg_id);
            }
        };
        if let Some(chn) = only_channel {
            if let Some(list) = self.pending_undecrypted_messages.get_mut(chn) {
                trim_channel_list(list, fd_ids, cap_ch_slots, cap_ch_bytes);
            }
        } else {
            for list in self.pending_undecrypted_messages.values_mut() {
                trim_channel_list(list, fd_ids, cap_ch_slots, cap_ch_bytes);
            }
        }
        self.pending_undecrypted_messages
            .retain(|_, list| !list.is_empty());
        while self
            .pending_undecrypted_messages
            .values()
            .flat_map(|v| v.iter())
            .map(|m| m.wire_dto_json.len())
            .sum::<usize>()
            > cap_global_bytes
        {
            let fd_ref = &self.pending_forward_distance_msg_ids;
            let victim = self
                .pending_undecrypted_messages
                .iter()
                .flat_map(|(chn, list)| {
                    list.iter().enumerate().map(move |(idx, m)| {
                        let prio = Self::pending_eviction_priority_with(fd_ref, m);
                        (prio, m.retain_until_ms, m.created_at_ms, chn.clone(), idx)
                    })
                })
                .min();
            match victim {
                Some((_, _, _, chn, idx)) => {
                    if let Some(list) = self.pending_undecrypted_messages.get_mut(&chn) {
                        if idx < list.len() {
                            let removed = list.remove(idx);
                            let _ = self
                                .pending_forward_distance_msg_ids
                                .remove(&removed.msg_id);
                        }
                        if list.is_empty() {
                            let _ = self.pending_undecrypted_messages.remove(&chn);
                        }
                    }
                }
                None => break,
            }
        }
        self.prune_stale_forward_distance_ids();
    }

    /// Retain a transiently undecrypted encrypted wire DTO (`EncryptedGroupMessageViewDto`,
    /// strictly ciphertext/metadata with zero plaintext) so a subsequent `hgy dm read` or
    /// `hgy group read` can decrypt it after a transient key-lookup or `/mls/commits` failure
    /// even if the server already burned a `delete_after_read_ms = 0` copy.
    ///
    /// Refetchable ordinary messages (`delete_after_read_ms == None`) NEVER evict irreplaceable
    /// consumed/disappearing messages (`delete_after_read_ms.is_some()`).
    pub fn record_pending_undecrypted_message(
        &mut self,
        channel_id: &str,
        dto: &EncryptedGroupMessageViewDto,
        now_ms: u64,
    ) {
        self.record_pending_undecrypted_message_inner(channel_id, dto, now_ms, None, 0, 0, false);
    }

    /// Variant of [`Self::record_pending_undecrypted_message`] granting bounded temporary
    /// `(extra_slots, extra_bytes)` headroom on `channel_id` (used strictly during bounded legacy
    /// recovery probes and subsequent local drain-only retries so a transient failure on the probe
    /// page never evicts previously retained burn-on-read deliveries).
    pub fn record_pending_undecrypted_message_with_headroom(
        &mut self,
        channel_id: &str,
        dto: &EncryptedGroupMessageViewDto,
        now_ms: u64,
        extra_slots: usize,
        extra_bytes: usize,
    ) {
        self.record_pending_undecrypted_message_with_headroom_at_server_time(
            channel_id,
            dto,
            now_ms,
            None,
            extra_slots,
            extra_bytes,
        );
    }

    /// Server-clock-aware variant of [`Self::record_pending_undecrypted_message_with_headroom`]
    /// that translates server-stamped `dto.expires_at_ms` into local wall-clock time via
    /// `server_now_ms` without altering wire timestamps inside `wire_dto_json`.
    pub fn record_pending_undecrypted_message_with_headroom_at_server_time(
        &mut self,
        channel_id: &str,
        dto: &EncryptedGroupMessageViewDto,
        now_ms: u64,
        server_now_ms: Option<u64>,
        extra_slots: usize,
        extra_bytes: usize,
    ) {
        self.record_pending_undecrypted_message_inner(
            channel_id,
            dto,
            now_ms,
            server_now_ms,
            extra_slots,
            extra_bytes,
            false,
        );
    }

    /// Retain a `--topic`-filtered `TooDistantInTheFuture` forward-distance wire envelope under
    /// strict DoS bounds: fixed 15-minute first-receipt window regardless of
    /// `delete_after_read_ms`, per-channel cap (`MAX_FORWARD_DISTANCE_PENDING_PER_CHANNEL = 8`,
    /// oldest dropped), priority-0 evictability, and zero impact on irreplaceable topic-read
    /// capacity.
    pub fn record_pending_forward_distance_message_with_headroom(
        &mut self,
        channel_id: &str,
        dto: &EncryptedGroupMessageViewDto,
        now_ms: u64,
        extra_slots: usize,
        extra_bytes: usize,
    ) {
        self.record_pending_forward_distance_message_with_headroom_at_server_time(
            channel_id,
            dto,
            now_ms,
            None,
            extra_slots,
            extra_bytes,
        );
    }

    /// Server-clock-aware variant of [`Self::record_pending_forward_distance_message_with_headroom`].
    pub fn record_pending_forward_distance_message_with_headroom_at_server_time(
        &mut self,
        channel_id: &str,
        dto: &EncryptedGroupMessageViewDto,
        now_ms: u64,
        server_now_ms: Option<u64>,
        extra_slots: usize,
        extra_bytes: usize,
    ) {
        self.record_pending_undecrypted_message_inner(
            channel_id,
            dto,
            now_ms,
            server_now_ms,
            extra_slots,
            extra_bytes,
            true,
        );
    }

    #[allow(
        clippy::too_many_arguments,
        reason = "internal single choke-point combining server-clock translation, headroom bounds, and forward-distance eviction policy"
    )]
    fn record_pending_undecrypted_message_inner(
        &mut self,
        channel_id: &str,
        dto: &EncryptedGroupMessageViewDto,
        now_ms: u64,
        server_now_ms: Option<u64>,
        extra_slots: usize,
        extra_bytes: usize,
        forward_distance: bool,
    ) {
        let max_retain = now_ms.saturating_add(PENDING_SCHEDULED_DM_TTL_MS);
        let local_dto_exp = (dto.expires_at_ms > 0).then(|| match server_now_ms {
            Some(srv_now) => crate::inbox_recovery::translate_server_deadline_to_local(
                dto.expires_at_ms,
                srv_now,
                now_ms,
            ),
            None => dto.expires_at_ms,
        });
        let hard_local_exp = hard_expiry_local_deadline_ms(dto, now_ms, server_now_ms);
        let (retain_until_ms, staged_24h_capped) = if forward_distance {
            // Forward-distance `--topic` deferrals ALWAYS get one fixed non-sliding 15-minute
            // first-receipt window regardless of `delete_after_read_ms` (clamped tighter when
            // server expiry, hard `expires_in_ms`, or short `delete_after_read_ms` is shorter)
            // so forged high-generation rows with `delete_after_read_ms = 24h` can never linger
            // for 24 h and hard-expired rows never outlive `created_at_ms + expires_in_ms`.
            let mut effective_exp = now_ms.saturating_add(PENDING_UNDECRYPTED_RETRY_TTL_MS);
            if let Some(h) = hard_local_exp {
                effective_exp = effective_exp.min(h);
            }
            if dto.delete_after_read_ms != Some(0) {
                if let Some(exp) = local_dto_exp {
                    effective_exp = effective_exp.min(exp);
                }
                if let Some(dar_ms) = dto.delete_after_read_ms
                    && dar_ms > 0
                {
                    effective_exp = effective_exp.min(now_ms.saturating_add(dar_ms));
                }
            }
            if effective_exp <= now_ms {
                let _ = self.remove_pending_undecrypted_message(channel_id, &dto.msg_id);
                return;
            }
            let hook_def_exp = compute_hook_deferred_local_deadline(dto, now_ms, server_now_ms);
            let staged_shortened =
                dto.delete_after_read_ms != Some(0) && effective_exp < hook_def_exp;
            (effective_exp, staged_shortened)
        } else if dto.delete_after_read_ms == Some(0) {
            // Zero-delay burn-on-read messages have already been purged on the server; grant one
            // fixed non-sliding 15-minute local retry window anchored strictly to first receipt,
            // still clamped to any finite `created_at_ms + expires_in_ms` hard cutoff.
            let mut effective_exp = now_ms.saturating_add(PENDING_UNDECRYPTED_RETRY_TTL_MS);
            if let Some(h) = hard_local_exp {
                effective_exp = effective_exp.min(h);
            }
            if effective_exp <= now_ms {
                let _ = self.remove_pending_undecrypted_message(channel_id, &dto.msg_id);
                return;
            }
            (effective_exp, false)
        } else {
            let mut pre_cap_exp = local_dto_exp
                .unwrap_or_else(|| now_ms.saturating_add(PENDING_UNDECRYPTED_RETRY_TTL_MS));
            if let Some(h) = hard_local_exp {
                pre_cap_exp = pre_cap_exp.min(h);
            }
            if let Some(dar_ms) = dto.delete_after_read_ms {
                pre_cap_exp = pre_cap_exp.min(now_ms.saturating_add(dar_ms));
            }
            let effective_exp = pre_cap_exp.min(max_retain);
            if effective_exp <= now_ms {
                let _ = self.remove_pending_undecrypted_message(channel_id, &dto.msg_id);
                return;
            }
            let hook_def_exp = compute_hook_deferred_local_deadline(dto, now_ms, server_now_ms);
            (effective_exp, effective_exp < hook_def_exp)
        };
        let new_server_retain_until_ms =
            compute_kept_server_retain_until_ms(dto, server_now_ms, forward_distance);
        let (new_dlq_retain_until_ms, new_dlq_server_retain_until_ms) =
            compute_kept_dlq_deadlines(dto, now_ms, server_now_ms);
        let Some(wire_dto_json) = encode_kept_wire_dto_json(
            dto,
            new_server_retain_until_ms,
            new_dlq_retain_until_ms,
            new_dlq_server_retain_until_ms,
            KeptReceiptMetadata {
                receipt_local_ms: Some(now_ms),
                receipt_server_ms: server_now_ms,
                staged_24h_capped,
            },
            None,
        ) else {
            return;
        };
        let cap_ch_slots = MAX_PENDING_UNDECRYPTED_PER_CHANNEL.saturating_add(extra_slots);
        let cap_ch_bytes = MAX_PENDING_UNDECRYPTED_PER_CHANNEL_BYTES.saturating_add(extra_bytes);
        // Keep the global irreplaceable byte ceiling strictly at `MAX_PENDING_UNDECRYPTED_TOTAL_BYTES`
        // (24 MiB) even during a bounded legacy probe so no probe can ever lift global bytes above
        // 24 MiB and cause another channel's write to evict disappearing rows.
        let cap_global_bytes = MAX_PENDING_UNDECRYPTED_TOTAL_BYTES;
        if wire_dto_json.len() > cap_ch_bytes {
            return;
        }
        // Drop expired rows first so capacity checks reflect live entries accurately without
        // disturbing live entries held by other channels.
        self.prune_expired_pending_undecrypted_messages(now_ms);
        if forward_distance || dto.delete_after_read_ms.is_none() {
            let usage = self.irreplaceable_pending_usage(channel_id, now_ms);
            let irrep_slots = cap_ch_slots.saturating_sub(usage.used_channel_slots);
            let irrep_bytes = cap_ch_bytes
                .saturating_sub(usage.used_channel_bytes)
                .min(cap_global_bytes.saturating_sub(usage.used_global_bytes));
            let already_present = self
                .pending_undecrypted_messages
                .get(channel_id)
                .is_some_and(|l| l.iter().any(|m| m.msg_id == dto.msg_id));
            if !already_present && (irrep_slots == 0 || wire_dto_json.len() > irrep_bytes) {
                return;
            }
        }
        if forward_distance {
            self.pending_forward_distance_msg_ids
                .insert(dto.msg_id.clone());
        } else {
            let _ = self.pending_forward_distance_msg_ids.remove(&dto.msg_id);
        }
        let list = self
            .pending_undecrypted_messages
            .entry(channel_id.to_string())
            .or_default();
        if let Some(existing) = list.iter_mut().find(|m| m.msg_id == dto.msg_id) {
            existing.mls_epoch = dto.mls_epoch;
            // NEVER extend an existing retry deadline on subsequent failed attempts: keep the
            // original first-receipt grace (or tighter server expiry) strictly monotonic downward.
            // A row whose `[post_decrypt]` hook failed keeps its own deadline (the message's
            // expiry): a refetch of its ciphertext never shortens it to a retry window.
            if !existing.hook_deferred {
                existing.retain_until_ms = existing.retain_until_ms.min(retain_until_ms);
            }
            if existing.decrypted_plaintext.is_none() {
                let merged_srv = merge_min_opt(
                    existing.kept_server_retain_until_ms(),
                    new_server_retain_until_ms,
                );
                let merged_dlq_local =
                    merge_min_opt(existing.kept_dlq_retain_until_ms(), new_dlq_retain_until_ms);
                let merged_dlq_srv = merge_min_opt(
                    existing.kept_dlq_server_retain_until_ms(),
                    new_dlq_server_retain_until_ms,
                );
                let merged_capped = !existing.hook_deferred
                    && (staged_24h_capped || existing.kept_staged_24h_capped());
                if let Some(updated) = encode_kept_wire_dto_json(
                    dto,
                    merged_srv,
                    merged_dlq_local,
                    merged_dlq_srv,
                    KeptReceiptMetadata {
                        receipt_local_ms: Some(now_ms),
                        receipt_server_ms: server_now_ms,
                        staged_24h_capped: merged_capped,
                    },
                    Some(&existing.wire_dto_json),
                ) {
                    existing.wire_dto_json = updated;
                } else {
                    existing.wire_dto_json = wire_dto_json;
                }
            }
        } else {
            list.push(PersistedPendingUndecryptedMessage {
                msg_id: dto.msg_id.clone(),
                channel_id: channel_id.to_string(),
                mls_epoch: dto.mls_epoch,
                created_at_ms: dto.created_at_ms,
                retain_until_ms,
                wire_dto_json,
                decrypted_plaintext: None,
                decrypted_sender_device_id: None,
                hook_deferred: false,
            });
        }
        self.prune_pending_undecrypted_messages_with_headroom(
            Some(channel_id),
            now_ms,
            extra_slots,
            extra_bytes,
        );
    }

    /// Replace a kept entry's ciphertext with its decrypted plaintext (Step 2 of doc 05 §4.3) so
    /// timer messages waiting for stdout flush (or messages whose `[post_decrypt]` hook failed to
    /// run) survive crashes and broken output pipes after the ratchet advances in Step 3.
    #[allow(
        clippy::too_many_arguments,
        reason = "stores kept decrypted timer/hook-deferred entry with server-clock deadline translation"
    )]
    pub fn store_decrypted_kept_message(
        &mut self,
        channel_id: &str,
        dto: &EncryptedGroupMessageViewDto,
        plaintext: Vec<u8>,
        sender_device_id: Option<String>,
        hook_deferred: bool,
        now_ms: u64,
        server_now_ms: Option<u64>,
    ) {
        self.store_decrypted_kept_message_inner(
            channel_id,
            dto,
            plaintext,
            sender_device_id,
            hook_deferred,
            true,
            now_ms,
            server_now_ms,
        );
    }

    /// Variant of [`Self::store_decrypted_kept_message`] for burned-on-read `hgy inbox --json`
    /// items that preserves the original `dto.ciphertext_b64` inside `wire_dto_json` (within the
    /// same 15-minute non-sliding `retain_until_ms` deadline) so retries after `[post_decrypt]`
    /// failures or pre-flush interruptions emit the exact lossless sealed inbox envelope alongside
    /// `fenced` plaintext.
    #[allow(
        clippy::too_many_arguments,
        reason = "stores kept decrypted burned-inbox entry while preserving lossless ciphertext_b64 for retries"
    )]
    pub fn store_decrypted_kept_message_preserving_ciphertext(
        &mut self,
        channel_id: &str,
        dto: &EncryptedGroupMessageViewDto,
        plaintext: Vec<u8>,
        sender_device_id: Option<String>,
        hook_deferred: bool,
        now_ms: u64,
        server_now_ms: Option<u64>,
    ) {
        self.store_decrypted_kept_message_inner(
            channel_id,
            dto,
            plaintext,
            sender_device_id,
            hook_deferred,
            false,
            now_ms,
            server_now_ms,
        );
    }

    #[allow(
        clippy::too_many_arguments,
        reason = "shared implementation for store_decrypted_kept_message with optional ciphertext preservation"
    )]
    fn store_decrypted_kept_message_inner(
        &mut self,
        channel_id: &str,
        dto: &EncryptedGroupMessageViewDto,
        plaintext: Vec<u8>,
        sender_device_id: Option<String>,
        hook_deferred: bool,
        strip_ciphertext: bool,
        now_ms: u64,
        server_now_ms: Option<u64>,
    ) {
        if server_now_ms.is_none()
            && let Some(list) = self.pending_undecrypted_messages.get_mut(channel_id)
            && let Some(existing) = list.iter_mut().find(|m| m.msg_id == dto.msg_id)
            && (existing.kept_server_retain_until_ms().is_some()
                || existing.kept_receipt_local_ms().is_some())
        {
            if should_promote_staged_hook_deferred_row(
                existing.kept_staged_24h_capped(),
                dto.delete_after_read_ms,
                existing.hook_deferred,
                hook_deferred,
            ) {
                if let Some(receipt_local_ms) = existing.kept_receipt_local_ms() {
                    let receipt_server_ms = existing.kept_receipt_server_ms();
                    let promoted = compute_hook_deferred_local_deadline(
                        dto,
                        receipt_local_ms,
                        receipt_server_ms,
                    );
                    if promoted <= now_ms {
                        let _ = self.remove_pending_undecrypted_message(channel_id, &dto.msg_id);
                        return;
                    }
                    existing.retain_until_ms = promoted;
                }
                sync_preserved_kept_wire_fields_in_place(existing, dto, strip_ciphertext, true);
            } else {
                clamp_unclamped_dar0_kept_entry_in_place(existing, dto, false);
                if existing.retain_until_ms <= now_ms {
                    let _ = self.remove_pending_undecrypted_message(channel_id, &dto.msg_id);
                    return;
                }
                sync_preserved_kept_wire_fields_in_place(existing, dto, strip_ciphertext, false);
            }
            let _ = self.pending_forward_distance_msg_ids.remove(&dto.msg_id);
            existing.mls_epoch = dto.mls_epoch;
            existing.decrypted_plaintext = Some(plaintext);
            existing.decrypted_sender_device_id = sender_device_id;
            existing.hook_deferred = hook_deferred;
            self.prune_pending_undecrypted_messages_with_headroom(Some(channel_id), now_ms, 0, 0);
            return;
        }
        let existing_receipt_pair = self
            .pending_undecrypted_messages
            .get(channel_id)
            .and_then(|list| list.iter().find(|m| m.msg_id == dto.msg_id))
            .map(|existing| {
                (
                    existing.kept_receipt_local_ms(),
                    existing.kept_receipt_server_ms(),
                )
            });
        let (anchor_local_ms, anchor_server_ms) = match existing_receipt_pair {
            Some((Some(pl), Some(ps))) => (pl, Some(ps)),
            _ if server_now_ms.is_some() => (now_ms, server_now_ms),
            Some((Some(pl), None)) => (pl, None),
            _ => (now_ms, server_now_ms),
        };
        let mut stored_dto = dto.clone();
        if strip_ciphertext {
            stored_dto.ciphertext_b64.clear();
        }
        let max_retain = now_ms.saturating_add(PENDING_SCHEDULED_DM_TTL_MS);
        let local_dto_exp = (dto.expires_at_ms > 0).then(|| match server_now_ms {
            Some(srv_now) => crate::inbox_recovery::translate_server_deadline_to_local(
                dto.expires_at_ms,
                srv_now,
                now_ms,
            ),
            None => dto.expires_at_ms,
        });
        let hard_local_exp = hard_expiry_local_deadline_ms(dto, now_ms, server_now_ms);
        let (retain_until_ms, staged_24h_capped) = if dto.delete_after_read_ms == Some(0) {
            let mut effective_exp = now_ms.saturating_add(PENDING_UNDECRYPTED_RETRY_TTL_MS);
            if let Some(h) = hard_local_exp {
                effective_exp = effective_exp.min(h);
            }
            if effective_exp <= now_ms {
                let _ = self.remove_pending_undecrypted_message(channel_id, &dto.msg_id);
                return;
            }
            (effective_exp, false)
        } else if hook_deferred {
            // A message whose `[post_decrypt]` hook failed has not been shown anywhere yet and can
            // never be decrypted again: keep it until its own expiry (at most a group message's
            // lifetime), never dropping it on a shorter retry window.
            let effective_exp =
                compute_hook_deferred_local_deadline(dto, anchor_local_ms, anchor_server_ms);
            let mut capped_effective = effective_exp;
            if let Some(h) = hard_local_exp {
                capped_effective = capped_effective.min(h);
            }
            if capped_effective <= now_ms {
                let _ = self.remove_pending_undecrypted_message(channel_id, &dto.msg_id);
                return;
            }
            (capped_effective, false)
        } else {
            let mut pre_cap_exp = local_dto_exp
                .unwrap_or_else(|| now_ms.saturating_add(PENDING_UNDECRYPTED_RETRY_TTL_MS));
            if let Some(h) = hard_local_exp {
                pre_cap_exp = pre_cap_exp.min(h);
            }
            if let Some(dar_ms) = dto.delete_after_read_ms {
                pre_cap_exp = pre_cap_exp.min(anchor_local_ms.saturating_add(dar_ms));
            }
            let effective_exp = pre_cap_exp.min(max_retain);
            if effective_exp <= now_ms {
                let _ = self.remove_pending_undecrypted_message(channel_id, &dto.msg_id);
                return;
            }
            let hook_def_exp =
                compute_hook_deferred_local_deadline(dto, anchor_local_ms, anchor_server_ms);
            (effective_exp, effective_exp < hook_def_exp)
        };
        let new_server_retain_until_ms =
            compute_kept_server_retain_until_ms(&stored_dto, server_now_ms, false);
        let (new_dlq_retain_until_ms, new_dlq_server_retain_until_ms) =
            compute_kept_dlq_deadlines(&stored_dto, now_ms, server_now_ms);
        let Some(wire_dto_json) = encode_kept_wire_dto_json(
            &stored_dto,
            new_server_retain_until_ms,
            new_dlq_retain_until_ms,
            new_dlq_server_retain_until_ms,
            KeptReceiptMetadata {
                receipt_local_ms: Some(now_ms),
                receipt_server_ms: server_now_ms,
                staged_24h_capped,
            },
            None,
        ) else {
            return;
        };
        let _ = self.pending_forward_distance_msg_ids.remove(&dto.msg_id);
        let list = self
            .pending_undecrypted_messages
            .entry(channel_id.to_string())
            .or_default();
        if let Some(existing) = list.iter_mut().find(|m| m.msg_id == dto.msg_id) {
            existing.mls_epoch = dto.mls_epoch;
            // Turning into (or staying) `hook_deferred` takes the message's own deadline,
            // whatever shorter window the row had before (a timer row waiting for its flush) —
            // EXCEPT for zero-delay burn-on-read (`delete_after_read_ms == Some(0)`), whose
            // 15-minute local retention window from first receipt MUST remain strictly monotonic
            // and never slide forward on repeated hook failures.
            existing.retain_until_ms = if hook_deferred && dto.delete_after_read_ms != Some(0) {
                retain_until_ms
            } else {
                existing.retain_until_ms.min(retain_until_ms)
            };
            let merged_srv = merge_min_opt(
                existing.kept_server_retain_until_ms(),
                new_server_retain_until_ms,
            );
            let merged_dlq_local =
                merge_min_opt(existing.kept_dlq_retain_until_ms(), new_dlq_retain_until_ms);
            let merged_dlq_srv = merge_min_opt(
                existing.kept_dlq_server_retain_until_ms(),
                new_dlq_server_retain_until_ms,
            );
            let merged_capped =
                !hook_deferred && (staged_24h_capped || existing.kept_staged_24h_capped());
            if let Some(updated) = encode_kept_wire_dto_json(
                &stored_dto,
                merged_srv,
                merged_dlq_local,
                merged_dlq_srv,
                KeptReceiptMetadata {
                    receipt_local_ms: Some(now_ms),
                    receipt_server_ms: server_now_ms,
                    staged_24h_capped: merged_capped,
                },
                Some(&existing.wire_dto_json),
            ) {
                existing.wire_dto_json = updated;
            } else {
                existing.wire_dto_json = wire_dto_json;
            }
            existing.decrypted_plaintext = Some(plaintext);
            existing.decrypted_sender_device_id = sender_device_id;
            existing.hook_deferred = hook_deferred;
        } else {
            list.push(PersistedPendingUndecryptedMessage {
                msg_id: dto.msg_id.clone(),
                channel_id: channel_id.to_string(),
                mls_epoch: dto.mls_epoch,
                created_at_ms: dto.created_at_ms,
                retain_until_ms,
                wire_dto_json,
                decrypted_plaintext: Some(plaintext),
                decrypted_sender_device_id: sender_device_id,
                hook_deferred,
            });
        }
        self.prune_pending_undecrypted_messages_with_headroom(Some(channel_id), now_ms, 0, 0);
    }

    /// Retain a same-epoch message whose sender ratchet generation fell past OpenMLS's
    /// out-of-order window (`TooDistantInThePast`) without ever being decrypted on this device,
    /// so readers (including first-time `hgy feed read` startup, catch-up, and retries after a
    /// broken output pipe) display `unavailable_past_generation_forward_secrecy` before Step 4
    /// removes it.
    pub fn store_past_gen_unreadable_kept_message(
        &mut self,
        channel_id: &str,
        dto: &EncryptedGroupMessageViewDto,
        now_ms: u64,
        server_now_ms: Option<u64>,
    ) {
        let mut stored_dto = dto.clone();
        if server_now_ms.is_none()
            && let Some(list) = self.pending_undecrypted_messages.get_mut(channel_id)
            && let Some(existing) = list.iter_mut().find(|m| m.msg_id == dto.msg_id)
            && existing.kept_server_retain_until_ms().is_some()
        {
            clamp_unclamped_dar0_kept_entry_in_place(existing, dto, true);
            if existing.retain_until_ms <= now_ms {
                let _ = self.remove_pending_undecrypted_message(channel_id, &dto.msg_id);
                return;
            }
            let _ = self.pending_forward_distance_msg_ids.remove(&dto.msg_id);
            existing.mls_epoch = dto.mls_epoch;
            existing.decrypted_plaintext = None;
            existing.decrypted_sender_device_id = None;
            existing.hook_deferred = false;
            self.prune_pending_undecrypted_messages_with_headroom(Some(channel_id), now_ms, 0, 0);
            return;
        }
        if stored_dto.delete_after_read_ms.is_none() {
            stored_dto.ciphertext_b64.clear();
        }
        let new_server_retain_until_ms =
            compute_kept_server_retain_until_ms(&stored_dto, server_now_ms, false);
        let (new_dlq_retain_until_ms, new_dlq_server_retain_until_ms) =
            compute_kept_dlq_deadlines(&stored_dto, now_ms, server_now_ms);
        let Some(wire_dto_json) = encode_past_gen_unreadable_wire_dto_json(
            &stored_dto,
            new_server_retain_until_ms,
            new_dlq_retain_until_ms,
            new_dlq_server_retain_until_ms,
            KeptReceiptMetadata {
                receipt_local_ms: Some(now_ms),
                receipt_server_ms: server_now_ms,
                staged_24h_capped: false,
            },
            None,
        ) else {
            return;
        };
        let local_dto_exp = (dto.expires_at_ms > 0).then(|| match server_now_ms {
            Some(srv_now) => crate::inbox_recovery::translate_server_deadline_to_local(
                dto.expires_at_ms,
                srv_now,
                now_ms,
            ),
            None => dto.expires_at_ms,
        });
        let hard_local_exp = hard_expiry_local_deadline_ms(dto, now_ms, server_now_ms);
        let retain_until_ms = if dto.delete_after_read_ms == Some(0) {
            let mut effective_exp = now_ms.saturating_add(PENDING_UNDECRYPTED_RETRY_TTL_MS);
            if let Some(h) = hard_local_exp {
                effective_exp = effective_exp.min(h);
            }
            if effective_exp <= now_ms {
                let _ = self.remove_pending_undecrypted_message(channel_id, &dto.msg_id);
                return;
            }
            effective_exp
        } else {
            let mut effective_exp = local_dto_exp
                .unwrap_or(u64::MAX)
                .min(now_ms.saturating_add(MAX_HOOK_DEFERRED_RETAIN_MS));
            if let Some(h) = hard_local_exp {
                effective_exp = effective_exp.min(h);
            }
            if let Some(dar_ms) = dto.delete_after_read_ms {
                effective_exp = effective_exp.min(now_ms.saturating_add(dar_ms));
            }
            if effective_exp <= now_ms {
                let _ = self.remove_pending_undecrypted_message(channel_id, &dto.msg_id);
                return;
            }
            effective_exp
        };
        let _ = self.pending_forward_distance_msg_ids.remove(&dto.msg_id);
        let list = self
            .pending_undecrypted_messages
            .entry(channel_id.to_string())
            .or_default();
        if let Some(existing) = list.iter_mut().find(|m| m.msg_id == dto.msg_id) {
            existing.mls_epoch = dto.mls_epoch;
            existing.retain_until_ms = if dto.delete_after_read_ms == Some(0) {
                existing.retain_until_ms.min(retain_until_ms)
            } else {
                retain_until_ms
            };
            let merged_srv = merge_min_opt(
                existing.kept_server_retain_until_ms(),
                new_server_retain_until_ms,
            );
            let merged_dlq_local =
                merge_min_opt(existing.kept_dlq_retain_until_ms(), new_dlq_retain_until_ms);
            let merged_dlq_srv = merge_min_opt(
                existing.kept_dlq_server_retain_until_ms(),
                new_dlq_server_retain_until_ms,
            );
            if let Some(updated) = encode_past_gen_unreadable_wire_dto_json(
                &stored_dto,
                merged_srv,
                merged_dlq_local,
                merged_dlq_srv,
                KeptReceiptMetadata {
                    receipt_local_ms: Some(now_ms),
                    receipt_server_ms: server_now_ms,
                    staged_24h_capped: false,
                },
                Some(&existing.wire_dto_json),
            ) {
                existing.wire_dto_json = updated;
            } else {
                existing.wire_dto_json = wire_dto_json;
            }
            existing.decrypted_plaintext = None;
            existing.decrypted_sender_device_id = None;
            existing.hook_deferred = false;
        } else {
            list.push(PersistedPendingUndecryptedMessage {
                msg_id: dto.msg_id.clone(),
                channel_id: channel_id.to_string(),
                mls_epoch: dto.mls_epoch,
                created_at_ms: dto.created_at_ms,
                retain_until_ms,
                wire_dto_json,
                decrypted_plaintext: None,
                decrypted_sender_device_id: None,
                hook_deferred: false,
            });
        }
        self.prune_pending_undecrypted_messages_with_headroom(Some(channel_id), now_ms, 0, 0);
    }

    /// Return all non-expired kept `unavailable_past_generation_forward_secrecy` wire headers for
    /// `channel_id` awaiting display and Step 4 cleanup.
    #[must_use]
    pub fn kept_past_gen_unreadable_messages_for_channel(
        &self,
        channel_id: &str,
        now_ms: u64,
        server_now_ms: Option<u64>,
    ) -> Vec<EncryptedGroupMessageViewDto> {
        let Some(list) = self.pending_undecrypted_messages.get(channel_id) else {
            return Vec::new();
        };
        list.iter()
            .filter(|m| {
                m.retain_until_ms > now_ms
                    && !is_kept_entry_expired_on_server(m, server_now_ms)
                    && is_past_gen_unreadable_pending_entry(m)
            })
            .filter_map(|m| {
                let dto: EncryptedGroupMessageViewDto =
                    serde_json::from_slice(&m.wire_dto_json).ok()?;
                if is_kept_pending_entry_expired(m, Some(&dto), now_ms, server_now_ms) {
                    return None;
                }
                Some(dto)
            })
            .collect()
    }

    /// Return all non-expired kept messages for `channel_id` that already carry decrypted
    /// plaintext (waiting for stdout flush after a broken pipe, or awaiting `[post_decrypt]` hook
    /// retry).
    #[must_use]
    pub fn kept_decrypted_messages_for_channel(
        &self,
        channel_id: &str,
        now_ms: u64,
        server_now_ms: Option<u64>,
    ) -> Vec<(EncryptedGroupMessageViewDto, Vec<u8>, Option<String>, bool)> {
        let Some(list) = self.pending_undecrypted_messages.get(channel_id) else {
            return Vec::new();
        };
        list.iter()
            .filter(|m| {
                m.retain_until_ms > now_ms
                    && !is_kept_entry_expired_on_server(m, server_now_ms)
                    && m.decrypted_plaintext.is_some()
            })
            .filter_map(|m| {
                let dto: EncryptedGroupMessageViewDto =
                    serde_json::from_slice(&m.wire_dto_json).ok()?;
                if is_kept_pending_entry_expired(m, Some(&dto), now_ms, server_now_ms) {
                    return None;
                }
                Some((
                    dto,
                    m.decrypted_plaintext.clone()?,
                    m.decrypted_sender_device_id.clone(),
                    m.hook_deferred,
                ))
            })
            .collect()
    }

    /// Prune expired kept entries for `channel_id` and return the `msg_id`s of expired set-aside
    /// ciphertexts (`decrypted_plaintext.is_none()`) so callers can report `expired_undecrypted`
    /// while silently dropping expired decrypted timer messages unprinted.
    pub fn prune_expired_kept_for_channel_reporting(
        &mut self,
        channel_id: &str,
        now_ms: u64,
        server_now_ms: Option<u64>,
    ) -> Vec<String> {
        let canon = canonical_channel_cache_id(channel_id);
        let mut expired_undecrypted = self
            .expired_undecrypted_notices
            .remove(channel_id)
            .unwrap_or_default();
        if canon != channel_id
            && let Some(more) = self.expired_undecrypted_notices.remove(&canon)
        {
            for id in more {
                if !expired_undecrypted.iter().any(|existing| existing == &id) {
                    expired_undecrypted.push(id);
                }
            }
        }
        let Some(list) = self.pending_undecrypted_messages.get_mut(channel_id) else {
            return expired_undecrypted;
        };
        let fd_ids = &self.pending_forward_distance_msg_ids;
        list.retain(|m| {
            let dto_opt =
                serde_json::from_slice::<EncryptedGroupMessageViewDto>(&m.wire_dto_json).ok();
            let expired = is_kept_pending_entry_expired(m, dto_opt.as_ref(), now_ms, server_now_ms);
            if expired {
                if m.decrypted_plaintext.is_none()
                    && !fd_ids.contains(&m.msg_id)
                    && !is_staged_burned_pending_entry(m)
                    && !is_past_gen_unreadable_pending_entry(m)
                    && !expired_undecrypted
                        .iter()
                        .any(|existing| existing == &m.msg_id)
                {
                    expired_undecrypted.push(m.msg_id.clone());
                }
                false
            } else {
                true
            }
        });
        if list.is_empty() {
            let _ = self.pending_undecrypted_messages.remove(channel_id);
        }
        self.prune_stale_forward_distance_ids();
        expired_undecrypted
    }

    /// Return the oldest non-expired set-aside `msg_id` (either undecrypted ciphertext or
    /// `hook_deferred` plaintext) for `channel_id`, used by readers to hold positions strictly
    /// below any unresolved message (doc 05 §4.3).
    #[must_use]
    pub fn oldest_set_aside_msg_id(&self, channel_id: &str, now_ms: u64) -> Option<String> {
        self.oldest_set_aside(channel_id, now_ms)
            .map(|(msg_id, _)| msg_id)
    }

    /// The oldest set-aside message of `channel_id` (see [`Self::oldest_set_aside_msg_id`]),
    /// with `true` when it is set aside because its `[post_decrypt]` hook failed or could not run
    /// (`hook_deferred`), not because it cannot be decrypted yet.
    ///
    /// Excludes staged burned inbox and watch rows (`hgy-inbox-burned*`, `hgy-watch-burned`),
    /// whose `msg_id` holds an inbox `event_id` rather than a channel message ID and which channel
    /// readers never drain.
    #[must_use]
    pub fn oldest_set_aside(&self, channel_id: &str, now_ms: u64) -> Option<(String, bool)> {
        let list = self.pending_undecrypted_messages.get(channel_id)?;
        list.iter()
            .filter(|m| {
                if m.retain_until_ms <= now_ms
                    || (m.decrypted_plaintext.is_some() && !m.hook_deferred)
                    || is_staged_burned_pending_entry(m)
                    || is_past_gen_unreadable_pending_entry(m)
                {
                    return false;
                }
                let dto_opt =
                    serde_json::from_slice::<EncryptedGroupMessageViewDto>(&m.wire_dto_json).ok();
                !is_kept_pending_entry_expired(m, dto_opt.as_ref(), now_ms, None)
            })
            .min_by_key(|m| {
                bba_proto::parse_typed_id(bba_proto::IdKind::Event, &m.msg_id).unwrap_or(u64::MAX)
            })
            .map(|m| (m.msg_id.clone(), m.hook_deferred))
    }

    /// Update a kept entry's `hook_deferred` status in place without recomputing or disturbing
    /// its stored deadlines (used when re-screening already-kept entries with no fresh server
    /// clock). Returns whether `hook_deferred` changed.
    pub fn set_kept_message_hook_deferred(
        &mut self,
        channel_id: &str,
        msg_id: &str,
        hook_deferred: bool,
    ) -> bool {
        self.pending_undecrypted_messages
            .get_mut(channel_id)
            .and_then(|list| list.iter_mut().find(|m| m.msg_id == msg_id))
            .is_some_and(|m| {
                std::mem::replace(&mut m.hook_deferred, hook_deferred) != hook_deferred
            })
    }

    /// A kept message (with plaintext) has passed its `[post_decrypt]` screen: it is no longer set
    /// aside, but stays kept, with its own deadline, until a reader emits it and flushes its
    /// output (Step 4). Returns whether the row changed.
    pub fn mark_kept_message_screened(&mut self, channel_id: &str, msg_id: &str) -> bool {
        self.set_kept_message_hook_deferred(channel_id, msg_id, false)
    }

    /// Remove a retained undecrypted message once it has been decrypted cleanly.
    pub fn remove_pending_undecrypted_message(&mut self, channel_id: &str, msg_id: &str) -> bool {
        let _ = self.pending_forward_distance_msg_ids.remove(msg_id);
        let Some(list) = self.pending_undecrypted_messages.get_mut(channel_id) else {
            return false;
        };
        let before = list.len();
        list.retain(|m| m.msg_id != msg_id);
        let removed = list.len() < before;
        if list.is_empty() {
            let _ = self.pending_undecrypted_messages.remove(channel_id);
        }
        removed
    }

    /// Drop any retained undecrypted ciphertext envelopes for `channel_id` from past epochs
    /// (`< current_epoch`) that can never be decrypted under `max_past_epochs(0)`, preserving any
    /// entry that already holds decrypted plaintext waiting for flush or hook retry, as well as
    /// staged burned inbox and watch rows (which are materialized before epoch advance and drained
    /// by `hgy inbox` / `hgy watch --replay-dlq`).
    pub fn prune_pending_undecrypted_below_epoch(&mut self, channel_id: &str, current_epoch: u64) {
        if let Some(list) = self.pending_undecrypted_messages.get_mut(channel_id) {
            list.retain(|m| {
                m.mls_epoch >= current_epoch
                    || m.decrypted_plaintext.is_some()
                    || is_staged_burned_pending_entry(m)
                    || is_past_gen_unreadable_pending_entry(m)
            });
            if list.is_empty() {
                let _ = self.pending_undecrypted_messages.remove(channel_id);
            }
        }
        self.prune_stale_forward_distance_ids();
    }

    /// Return all non-expired retained undecrypted wire DTOs for `channel_id` for automatic retry.
    #[must_use]
    pub fn pending_undecrypted_for_channel(
        &self,
        channel_id: &str,
        now_ms: u64,
    ) -> Vec<EncryptedGroupMessageViewDto> {
        self.pending_undecrypted_for_channel_at_server_time(channel_id, now_ms, None)
    }

    /// Server-clock-aware variant of [`Self::pending_undecrypted_for_channel`]: checks BOTH local
    /// `retain_until_ms > now_ms` AND server-clock expiry when `server_now_ms` is present (falling
    /// back to local `now_ms` only for entries lacking a saved server-clock cutoff) so skewed
    /// clocks neither drop live timed retries nor resurrect rows expired on the server after an NTP
    /// clock correction.
    #[must_use]
    pub fn pending_undecrypted_for_channel_at_server_time(
        &self,
        channel_id: &str,
        now_ms: u64,
        server_now_ms: Option<u64>,
    ) -> Vec<EncryptedGroupMessageViewDto> {
        let Some(list) = self.pending_undecrypted_messages.get(channel_id) else {
            return Vec::new();
        };
        list.iter()
            .filter(|m| {
                m.retain_until_ms > now_ms
                    && !is_kept_entry_expired_on_server(m, server_now_ms)
                    && !is_past_gen_unreadable_pending_entry(m)
            })
            .filter_map(|m| {
                let dto: EncryptedGroupMessageViewDto =
                    serde_json::from_slice(&m.wire_dto_json).ok()?;
                if is_kept_pending_entry_expired(m, Some(&dto), now_ms, server_now_ms) {
                    return None;
                }
                Some(dto)
            })
            .collect()
    }

    /// Pre-HTTP variant checking only the already-translated local `retain_until_ms > now_ms`
    /// deadline so hosts with positive clock skew still detect drainable local pending rows before
    /// an HTTP response supplies a fresh `Date` header.
    #[must_use]
    pub fn pending_undecrypted_for_channel_by_local_deadline(
        &self,
        channel_id: &str,
        now_ms: u64,
    ) -> Vec<EncryptedGroupMessageViewDto> {
        let Some(list) = self.pending_undecrypted_messages.get(channel_id) else {
            return Vec::new();
        };
        list.iter()
            .filter(|m| m.retain_until_ms > now_ms && !is_past_gen_unreadable_pending_entry(m))
            .filter_map(|m| {
                let dto: EncryptedGroupMessageViewDto =
                    serde_json::from_slice(&m.wire_dto_json).ok()?;
                if is_kept_pending_entry_expired(m, Some(&dto), now_ms, None) {
                    return None;
                }
                Some(dto)
            })
            .collect()
    }
}
