//! Local DM payment-commitment scanning (`hgy commitments`) and marked group announcement
//! rendering (`hgy group read --announcements`) off Tokio worker threads.

use super::{BoxedCacheRenderFuture, CheckedSenders, LocalUnreadFilterSnapshot, MessageSender};
use crate::blocking_io::run_blocking;
use crate::mls_payload_codec::{
    InboundRenderOptions, RenderedMlsMessageTolerant, RenderedMlsPayloadTolerant,
    extract_sanitized_body_for_cache, render_inbound_mls_announcement_tolerant,
    render_inbound_mls_payload_tolerant,
};
use crate::mls_state::{
    PersistedPendingUndecryptedMessage, hard_expiry_server_deadline_ms,
    is_kept_pending_entry_expired, is_staged_burned_pending_entry,
    reconstructed_unclamped_dar0_hard_local_deadline_ms,
};
use bba_proto::{
    DecodedMlsPayloadOutcome, EncryptedGroupMessageViewDto, MlsDecodedKind,
    decode_mls_application_payload_tolerant,
};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use zeroize::Zeroizing;

/// One cached DM message snapshotted under `MlsSession` for `hgy commitments`.
#[derive(Debug, Clone)]
pub struct DmCommitmentCachedSnapshot {
    pub dm_id: String,
    pub channel_id: String,
    pub event_id: String,
    pub sender_agent_id: String,
    pub sender: MessageSender,
    pub created_at_ms: u64,
    pub expires_at_ms: Option<u64>,
    pub raw_payload_bytes: Zeroizing<Vec<u8>>,
}

/// One kept pending DM message snapshotted under `MlsSession` for `hgy commitments`.
#[derive(Debug, Clone)]
pub struct DmCommitmentPendingSnapshot {
    pub dm_id: String,
    pub channel_id: String,
    pub entry: PersistedPendingUndecryptedMessage,
}

/// One surviving local DM payment commitment ready for wallet-aware rendering in Pass 2.
#[derive(Debug, Clone)]
pub struct DmCommitmentCandidatePrepared {
    pub dm_id: String,
    pub channel_id: String,
    pub msg_id: String,
    pub sender: MessageSender,
    pub created_at_ms: u64,
    pub expires_at_ms: Option<u64>,
    pub valid_before: u64,
    pub raw_payload_bytes: Zeroizing<Vec<u8>>,
}

/// Output of Pass 1 (`scan_dm_commitments_local_async`) for `hgy commitments`.
#[derive(Debug, Clone, Default)]
pub struct DmCommitmentsScanPass1 {
    pub locally_accounted_ids_by_group: HashMap<String, BTreeSet<String>>,
    pub local_undecrypted_by_group: HashMap<String, BTreeSet<String>>,
    pub local_bodies_by_group: HashMap<String, BTreeMap<String, String>>,
    pub surviving: Vec<DmCommitmentCandidatePrepared>,
    pub incomplete: bool,
}

/// Output of Pass 2 (`render_dm_commitment_candidates_async`) for `hgy commitments`.
pub struct RenderedDmCommitmentCandidate {
    pub dm_id: String,
    pub channel_id: String,
    pub msg_id: String,
    pub sender: MessageSender,
    pub created_at_ms: u64,
    pub expires_at_ms: Option<u64>,
    pub valid_before: u64,
    pub rendered: RenderedMlsMessageTolerant,
}

/// Pass 1 of `hgy commitments` local DM scan inside one bounded `spawn_blocking` leaf worker:
/// extracts parent sanitized bodies for reply-excerpt checks via `extract_sanitized_body_for_cache`,
/// parses kept pending `wire_dto_json` rows off Tokio, tracks locally accounted and undecrypted
/// message IDs, flags `UnsupportedVersion` as `incomplete`, and decodes candidates once to return
/// only surviving valid payment commitments.
#[inline(never)]
pub fn scan_dm_commitments_local_async(
    cached_rows: Vec<DmCommitmentCachedSnapshot>,
    pending_rows: Vec<DmCommitmentPendingSnapshot>,
    checked_senders: CheckedSenders,
    self_agent_id: String,
    sent: bool,
    show_all: bool,
    now_ms: u64,
) -> BoxedCacheRenderFuture<DmCommitmentsScanPass1> {
    Box::pin(async move {
        if cached_rows.is_empty() && pending_rows.is_empty() {
            return Ok(DmCommitmentsScanPass1::default());
        }
        run_blocking("scan local dm commitments", move || {
            let mut out = DmCommitmentsScanPass1::default();
            let mut seen_event_ids: BTreeSet<String> = BTreeSet::new();
            struct RawCandidate {
                dm_id: String,
                channel_id: String,
                msg_id: String,
                sender: MessageSender,
                created_at_ms: u64,
                expires_at_ms: Option<u64>,
                raw_payload_bytes: Zeroizing<Vec<u8>>,
            }
            let mut raw_candidates: Vec<RawCandidate> = Vec::new();

            for cached in cached_rows {
                if cached.expires_at_ms.is_some_and(|exp| exp <= now_ms) {
                    continue;
                }
                out.locally_accounted_ids_by_group
                    .entry(cached.channel_id.clone())
                    .or_default()
                    .insert(cached.event_id.clone());
                seen_event_ids.insert(cached.event_id.clone());

                if let Some(body) = extract_sanitized_body_for_cache(&cached.raw_payload_bytes) {
                    out.local_bodies_by_group
                        .entry(cached.channel_id.clone())
                        .or_default()
                        .insert(cached.event_id.clone(), body);
                }

                let is_sent = cached.sender_agent_id == self_agent_id;
                if is_sent != sent {
                    continue;
                }
                raw_candidates.push(RawCandidate {
                    dm_id: cached.dm_id,
                    channel_id: cached.channel_id,
                    msg_id: cached.event_id,
                    sender: cached.sender,
                    created_at_ms: cached.created_at_ms,
                    expires_at_ms: cached.expires_at_ms,
                    raw_payload_bytes: cached.raw_payload_bytes,
                });
            }

            for mut pending in pending_rows {
                let wire_opt = serde_json::from_slice::<EncryptedGroupMessageViewDto>(
                    &pending.entry.wire_dto_json,
                )
                .ok();
                if is_kept_pending_entry_expired(&pending.entry, wire_opt.as_ref(), now_ms, None) {
                    continue;
                }
                let Some(plain) = pending.entry.decrypted_plaintext.take() else {
                    if !is_staged_burned_pending_entry(&pending.entry)
                        && wire_opt
                            .as_ref()
                            .is_some_and(|w| w.sender_agent_id != self_agent_id)
                    {
                        out.local_undecrypted_by_group
                            .entry(pending.channel_id)
                            .or_default()
                            .insert(pending.entry.msg_id.clone());
                    }
                    continue;
                };
                if seen_event_ids.contains(&pending.entry.msg_id) {
                    continue;
                }
                if !pending.entry.hook_deferred {
                    if matches!(
                        decode_mls_application_payload_tolerant(&plain),
                        Ok(DecodedMlsPayloadOutcome::UnsupportedVersion { .. })
                    ) {
                        out.incomplete = true;
                    }
                    if wire_opt
                        .as_ref()
                        .is_some_and(|w| w.sender_agent_id != self_agent_id)
                    {
                        out.local_undecrypted_by_group
                            .entry(pending.channel_id)
                            .or_default()
                            .insert(pending.entry.msg_id.clone());
                    }
                    continue;
                }
                out.locally_accounted_ids_by_group
                    .entry(pending.channel_id.clone())
                    .or_default()
                    .insert(pending.entry.msg_id.clone());
                let Some(ref wire) = wire_opt else {
                    continue;
                };
                let is_sent = wire.sender_agent_id == self_agent_id;
                if is_sent != sent {
                    continue;
                }
                seen_event_ids.insert(pending.entry.msg_id.clone());
                let mut eff_exp = pending.entry.retain_until_ms;
                if let Some(reconstructed) =
                    reconstructed_unclamped_dar0_hard_local_deadline_ms(&pending.entry, wire)
                {
                    eff_exp = eff_exp.min(reconstructed);
                } else if pending.entry.kept_server_retain_until_ms().is_none() {
                    if wire.delete_after_read_ms != Some(0) && wire.expires_at_ms > 0 {
                        eff_exp = eff_exp.min(wire.expires_at_ms);
                    }
                    if let Some(hard) = hard_expiry_server_deadline_ms(wire) {
                        eff_exp = eff_exp.min(hard);
                    }
                }
                let sender = checked_senders.sender(
                    &wire.sender_agent_id,
                    pending.entry.decrypted_sender_device_id.as_deref(),
                    wire.created_at_ms,
                );
                raw_candidates.push(RawCandidate {
                    dm_id: pending.dm_id,
                    channel_id: pending.channel_id,
                    msg_id: pending.entry.msg_id.clone(),
                    sender,
                    created_at_ms: wire.created_at_ms,
                    expires_at_ms: Some(eff_exp),
                    raw_payload_bytes: Zeroizing::new(plain),
                });
            }

            for cand in raw_candidates {
                match decode_mls_application_payload_tolerant(&cand.raw_payload_bytes) {
                    Ok(DecodedMlsPayloadOutcome::Supported(d)) => {
                        let MlsDecodedKind::Message(msg) = &d.payload else {
                            continue;
                        };
                        let Some(Ok(ref pc)) = msg.payment_commitment else {
                            continue;
                        };
                        if !show_all && pc.valid_before.saturating_mul(1_000) <= now_ms {
                            continue;
                        }
                        out.surviving.push(DmCommitmentCandidatePrepared {
                            dm_id: cand.dm_id,
                            channel_id: cand.channel_id,
                            msg_id: cand.msg_id,
                            sender: cand.sender,
                            created_at_ms: cand.created_at_ms,
                            expires_at_ms: cand.expires_at_ms,
                            valid_before: pc.valid_before,
                            raw_payload_bytes: cand.raw_payload_bytes,
                        });
                    }
                    Ok(DecodedMlsPayloadOutcome::UnsupportedVersion { .. }) => {
                        out.incomplete = true;
                    }
                    Err(_) => {}
                }
            }
            Ok(out)
        })
        .await
    })
}

/// Pass 2 of `hgy commitments` local DM scan: renders surviving commitment candidates with the
/// lazily resolved `self_payable_x402_address` inside one bounded `spawn_blocking` leaf worker.
#[inline(never)]
pub fn render_dm_commitment_candidates_async(
    candidates: Vec<DmCommitmentCandidatePrepared>,
    local_bodies_by_group: HashMap<String, BTreeMap<String, String>>,
    self_payable_x402_address: Option<Option<String>>,
    now_secs: u64,
    unsafe_raw: bool,
) -> BoxedCacheRenderFuture<Vec<RenderedDmCommitmentCandidate>> {
    Box::pin(async move {
        if candidates.is_empty() {
            return Ok(Vec::new());
        }
        run_blocking("render dm commitment candidates", move || {
            let empty_bodies = BTreeMap::new();
            let render_opts = InboundRenderOptions {
                is_group_or_stream: false,
                self_payable_x402_address: self_payable_x402_address.as_ref().map(|o| o.as_deref()),
                now_secs,
                unsafe_raw,
            };
            let mut out = Vec::with_capacity(candidates.len());
            for item in candidates {
                let bodies = local_bodies_by_group
                    .get(&item.channel_id)
                    .unwrap_or(&empty_bodies);
                let rendered = render_inbound_mls_payload_tolerant(
                    &item.msg_id,
                    &item.raw_payload_bytes,
                    bodies,
                    render_opts,
                )?;
                out.push(RenderedDmCommitmentCandidate {
                    dm_id: item.dm_id,
                    channel_id: item.channel_id,
                    msg_id: item.msg_id,
                    sender: item.sender,
                    created_at_ms: item.created_at_ms,
                    expires_at_ms: item.expires_at_ms,
                    valid_before: item.valid_before,
                    rendered,
                });
            }
            Ok(out)
        })
        .await
    })
}

/// One marked group announcement snapshotted under `MlsSession` for `hgy group read --announcements`.
#[derive(Debug, Clone)]
pub struct LocalAnnouncementInput {
    pub msg_id: String,
    pub sender_agent_id: String,
    pub sender_device_id: Option<String>,
    pub sender: MessageSender,
    pub mls_epoch: u64,
    pub created_at_ms: u64,
    pub expires_at_ms: Option<u64>,
    pub raw_payload_bytes: Zeroizing<Vec<u8>>,
}

/// One rendered, mute-checked local announcement heading into `[post_decrypt]` screening.
pub struct PreparedLocalAnnouncement {
    pub msg_id: String,
    pub expires_at_ms: Option<u64>,
    pub obj: serde_json::Map<String, Value>,
    pub rendered: RenderedMlsMessageTolerant,
}

/// Render and discreet-mute-check a group's marked local announcements inside one bounded
/// `spawn_blocking` leaf worker after `MlsSession` has been released. Returns the surviving
/// prepared announcements (in input order) alongside how many mutes hid.
#[inline(never)]
pub fn render_local_announcements_async(
    items: Vec<LocalAnnouncementInput>,
    filter_snapshot: Option<LocalUnreadFilterSnapshot>,
    include_filtered: bool,
    unsafe_raw: bool,
    now_ms: u64,
) -> BoxedCacheRenderFuture<(Vec<PreparedLocalAnnouncement>, usize)> {
    Box::pin(async move {
        if items.is_empty() {
            return Ok((Vec::new(), 0));
        }
        run_blocking("render local group announcements", move || {
            let empty_bodies = BTreeMap::new();
            let render_opts = InboundRenderOptions {
                is_group_or_stream: true,
                self_payable_x402_address: None,
                now_secs: now_ms / 1_000,
                unsafe_raw,
            };
            let mut filtered = 0usize;
            let mut prepared = Vec::with_capacity(items.len());
            for item in items {
                if item.expires_at_ms.is_some_and(|e| e <= now_ms) {
                    continue;
                }
                let Ok(Some(ren)) = render_inbound_mls_announcement_tolerant(
                    &item.msg_id,
                    &item.raw_payload_bytes,
                    &empty_bodies,
                    render_opts,
                ) else {
                    continue;
                };
                if !matches!(ren.rendered, RenderedMlsPayloadTolerant::Message(_)) {
                    continue;
                }
                // Discreet mutes, on the Stage-0-sanitized text (including extra metadata) as group
                // read checks them.
                let mute_reason = filter_snapshot.as_ref().and_then(|snap| {
                    let text_fields = ren.mute_text_parts();
                    snap.check_discreet_mute_with_rule(&item.sender_agent_id, &text_fields, now_ms)
                        .map(|m| m.reason.to_string())
                });
                if mute_reason.is_some() && !include_filtered {
                    filtered += 1;
                    continue;
                }
                let schema_str = match ren.decoded {
                    DecodedMlsPayloadOutcome::Supported(ref d) => d.schema.as_str(),
                    DecodedMlsPayloadOutcome::UnsupportedVersion { .. } => "unsupported_version",
                };
                let pi_warnings = ren.pi_warnings.clone();
                let mut obj = serde_json::Map::new();
                obj.insert("msg_id".into(), json!(item.msg_id));
                obj.insert("sender_agent_id".into(), json!(item.sender_agent_id));
                if let Some(device) = &item.sender_device_id {
                    obj.insert("sender_device_id".into(), json!(device));
                }
                item.sender.insert_check_json(&mut obj);
                obj.insert("mls_epoch".into(), json!(item.mls_epoch));
                obj.insert("created_at_ms".into(), json!(item.created_at_ms));
                obj.insert("announcement".into(), json!(true));
                obj.insert("schema".into(), json!(schema_str));
                obj.insert("pi_warnings".into(), json!(pi_warnings));
                if let Some(reason) = mute_reason {
                    obj.insert("filtered".into(), json!(true));
                    obj.insert("filter_reason".into(), json!(reason));
                }
                prepared.push(PreparedLocalAnnouncement {
                    msg_id: item.msg_id,
                    expires_at_ms: item.expires_at_ms,
                    obj,
                    rendered: ren,
                });
            }
            Ok((prepared, filtered))
        })
        .await
    })
}
