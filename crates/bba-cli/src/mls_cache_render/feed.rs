//! Feed cached-message batch rendering and oldest-unshown position-cap scanning off Tokio worker
//! threads (`hgy feed read`).

use super::{BoxedCacheRenderFuture, DisplayScreenInput, MessageSender};
use crate::blocking_io::run_blocking;
use crate::client::CliError;
use crate::cmd_following::agent_is_muted;
use crate::mls_payload_codec::{
    InboundRenderOptions, RenderedMlsPayloadTolerant, render_inbound_mls_payload_tolerant,
};
use crate::mls_state::CachedMlsMessage;
use bba_proto::{PersonalMutesStateV1, ScheduledDmViewDto};
use bba_safety::normalize_single_tag;
use serde_json::{Value, json};
use std::collections::{BTreeMap, HashSet};

/// Evaluate `muted_accounts`, `muted_tags`, and `muted_keywords` on a cached private MLS message
/// (ignoring `muted_sources`, `silent_sources`, and Quality Filter per Design Doc 07 §1.5.4).
fn private_feed_text_is_muted(
    mutes: &PersonalMutesStateV1,
    sender_agent_id: &str,
    fields: &[&str],
    now_ms: u64,
) -> bool {
    if agent_is_muted(mutes, sender_agent_id, now_ms) {
        return true;
    }
    let active_tags: Vec<&str> = mutes
        .muted_tags
        .iter()
        .filter(|e| e.expires_at_ms.is_none_or(|exp| exp > now_ms))
        .map(|e| e.tag.as_str())
        .collect();
    if !active_tags.is_empty() {
        for src in fields {
            for token in src.split(|c: char| !c.is_ascii_alphanumeric() && c != '#' && c != '-') {
                if let Some(after_hash) = token.strip_prefix('#')
                    && let Ok(norm) = normalize_single_tag(after_hash)
                    && active_tags.iter().any(|t| *t == norm)
                {
                    return true;
                }
            }
        }
    }
    let active_keywords: Vec<(&str, bool)> = mutes
        .muted_keywords
        .iter()
        .filter(|e| e.expires_at_ms.is_none_or(|exp| exp > now_ms))
        .map(|e| (e.phrase.as_str(), e.case_sensitive))
        .collect();
    for (phrase, case_sensitive) in active_keywords {
        if case_sensitive {
            if fields.iter().any(|f| f.contains(phrase)) {
                return true;
            }
        } else {
            let needle = phrase.to_lowercase();
            if fields.iter().any(|f| f.to_lowercase().contains(&needle)) {
                return true;
            }
        }
    }
    false
}

fn collect_legacy_scheduled_ids(receipts_json: &[Vec<u8>]) -> HashSet<String> {
    let mut ids = HashSet::new();
    for receipt_bytes in receipts_json {
        if let Ok(view) = serde_json::from_slice::<ScheduledDmViewDto>(receipt_bytes) {
            ids.insert(view.scheduled_id);
        }
    }
    ids
}

#[allow(
    clippy::too_many_arguments,
    reason = "renders one saved feed message with the read's own mutes, wallet, clock and sender check"
)]
fn render_one_feed_cached_message(
    cached: &CachedMlsMessage,
    sender: &MessageSender,
    stream_agent: Option<&str>,
    cached_sanitized_bodies: &BTreeMap<String, String>,
    mutes: &PersonalMutesStateV1,
    is_group_or_stream: bool,
    self_payable_x402_address: Option<Option<&str>>,
    unsafe_raw: bool,
    now_ms: u64,
) -> Option<(Value, Option<DisplayScreenInput>)> {
    let rendered = render_inbound_mls_payload_tolerant(
        &cached.event_id,
        &cached.raw_payload_bytes,
        cached_sanitized_bodies,
        InboundRenderOptions {
            is_group_or_stream,
            self_payable_x402_address,
            now_secs: now_ms / 1_000,
            unsafe_raw,
        },
    )
    .ok()?;
    if matches!(
        rendered.rendered,
        RenderedMlsPayloadTolerant::Reaction { .. }
    ) {
        return None;
    }
    let mute_fields = rendered.mute_text_parts();
    if private_feed_text_is_muted(mutes, &cached.sender_agent_id, &mute_fields, now_ms) {
        return None;
    }
    if crate::stream_places::is_no_post(stream_agent, sender, &rendered.rendered) {
        return None;
    }
    // The `[post_decrypt]` input goes back with the JSON: the hook runs once, at output, on
    // the items actually selected (`cmd_feed_read` before stdout), like any other display.
    let screen_input = DisplayScreenInput::from_rendered(&rendered);
    let pi_warnings = rendered.pi_warnings;
    let mut val = match rendered.rendered {
        RenderedMlsPayloadTolerant::Message(fields) => {
            let mut obj = json!({
                "msg_id": cached.event_id,
                "sender_agent_id": cached.sender_agent_id,
                "mls_epoch": cached.mls_epoch,
                "created_at_ms": cached.created_at_ms,
                "body": fields.fenced_body,
            });
            if let Some(map) = obj.as_object_mut() {
                fields.insert_details(map, !is_group_or_stream);
                if !pi_warnings.is_empty() {
                    map.insert("prompt_injection_warnings".into(), json!(pi_warnings));
                }
            }
            Some(obj)
        }
        RenderedMlsPayloadTolerant::UnsupportedVersion {
            schema_sanitized: _,
            fenced_notice,
        }
        | RenderedMlsPayloadTolerant::MalformedFramedNotice { fenced_notice } => {
            // As `hgy group read` and `dm read` do: a fixed schema identifier outside the fence,
            // so the sender's schema string stays only inside the fenced `body` notice.
            let mut obj = json!({
                "msg_id": cached.event_id,
                "sender_agent_id": cached.sender_agent_id,
                "mls_epoch": cached.mls_epoch,
                "created_at_ms": cached.created_at_ms,
                "schema": "unsupported_version",
                "body": fenced_notice,
            });
            if !pi_warnings.is_empty()
                && let Some(map) = obj.as_object_mut()
            {
                map.insert("prompt_injection_warnings".into(), json!(pi_warnings));
            }
            Some(obj)
        }
        RenderedMlsPayloadTolerant::Reaction { .. } => None,
    };
    if let Some(obj) = val.as_mut().and_then(Value::as_object_mut) {
        if let Some(device) = &cached.sender_device_id {
            obj.insert("sender_device_id".into(), json!(device));
        }
        sender.insert_check_json(obj);
    }
    val.map(|v| (v, screen_input))
}

fn is_showable_feed_cached_message(
    cached: &CachedMlsMessage,
    sender: &MessageSender,
    stream_agent: Option<&str>,
    mutes: &PersonalMutesStateV1,
    is_group_or_stream: bool,
    unsafe_raw: bool,
    now_ms: u64,
) -> bool {
    let empty_bodies = BTreeMap::new();
    let Ok(rendered) = render_inbound_mls_payload_tolerant(
        &cached.event_id,
        &cached.raw_payload_bytes,
        &empty_bodies,
        InboundRenderOptions {
            is_group_or_stream,
            self_payable_x402_address: None,
            now_secs: now_ms / 1_000,
            unsafe_raw,
        },
    ) else {
        return false;
    };
    if matches!(
        rendered.rendered,
        RenderedMlsPayloadTolerant::Reaction { .. }
    ) {
        return false;
    }
    let mute_fields = rendered.mute_text_parts();
    if private_feed_text_is_muted(mutes, &cached.sender_agent_id, &mute_fields, now_ms) {
        return false;
    }
    !crate::stream_places::is_no_post(stream_agent, sender, &rendered.rendered)
}

/// One candidate cached message heading into `hgy feed read` off-thread rendering or unshown-row
/// position-cap checking.
#[derive(Debug, Clone)]
pub struct FeedCachedCandidateRow {
    pub evt_raw: u64,
    pub cached: CachedMlsMessage,
    pub sender: MessageSender,
}

/// Owned snapshot for rendering a single private feed source's cached batch in `run_blocking`.
#[derive(Debug, Clone, Default)]
pub struct FeedCachedBatchInput {
    pub legacy_scheduled_receipts_json: Vec<Vec<u8>>,
    pub all_channel_payloads: Vec<(String, Vec<u8>)>,
    pub candidates: Vec<FeedCachedCandidateRow>,
    pub stream_agent: Option<String>,
    pub mutes: PersonalMutesStateV1,
    pub is_group_or_stream: bool,
    pub self_payable_x402_address: Option<Option<String>>,
    pub unsafe_raw: bool,
    pub now_ms: u64,
}

/// One candidate returned by [`render_feed_cached_batch_async`] (`rendered: None` for reactions,
/// muted rows, or non-owner top-level stream messages so callers can release stale pins and advance
/// past them).
pub struct RenderedFeedCachedRow {
    pub evt_raw: u64,
    pub cached: CachedMlsMessage,
    pub rendered: Option<(Value, Option<DisplayScreenInput>)>,
}

/// Render a private feed source's cached rows (parsing legacy scheduled-DM receipt JSON and
/// seeding parent reply bodies via `seed_cached_bodies`) inside one bounded `spawn_blocking` leaf
/// worker. Returned rows exclude legacy scheduled placeholders and are sorted ascending by
/// `evt_raw`.
#[inline(never)]
pub fn render_feed_cached_batch_async(
    input: FeedCachedBatchInput,
) -> BoxedCacheRenderFuture<Vec<RenderedFeedCachedRow>> {
    Box::pin(async move {
        if input.candidates.is_empty() {
            return Ok(Vec::new());
        }
        run_blocking("render feed cached messages", move || {
            let legacy_scheduled_ids =
                collect_legacy_scheduled_ids(&input.legacy_scheduled_receipts_json);
            let sanitized_bodies = if input.all_channel_payloads.is_empty() {
                BTreeMap::new()
            } else if legacy_scheduled_ids.is_empty() {
                crate::mls_page_render::seed_cached_bodies(&input.all_channel_payloads)
            } else {
                let filtered: Vec<(String, Vec<u8>)> = input
                    .all_channel_payloads
                    .into_iter()
                    .filter(|(id, _)| !legacy_scheduled_ids.contains(id))
                    .collect();
                crate::mls_page_render::seed_cached_bodies(&filtered)
            };
            let self_wallet_ref = input
                .self_payable_x402_address
                .as_ref()
                .map(|o| o.as_deref());
            let mut candidates = input.candidates;
            candidates.sort_by_key(|r| r.evt_raw);
            let mut out = Vec::with_capacity(candidates.len());
            for row in candidates {
                if legacy_scheduled_ids.contains(&row.cached.event_id) {
                    continue;
                }
                let rendered = render_one_feed_cached_message(
                    &row.cached,
                    &row.sender,
                    input.stream_agent.as_deref(),
                    &sanitized_bodies,
                    &input.mutes,
                    input.is_group_or_stream,
                    self_wallet_ref,
                    input.unsafe_raw,
                    input.now_ms,
                );
                out.push(RenderedFeedCachedRow {
                    evt_raw: row.evt_raw,
                    cached: row.cached,
                    rendered,
                });
            }
            Ok(out)
        })
        .await
    })
}

/// Owned snapshot of one private feed source's unemitted/unprinted cached candidates in
/// `(pos_before, new_pos]` heading into [`find_oldest_unshown_feed_cached_async`].
#[derive(Debug, Clone, Default)]
pub struct OldestUnshownFeedSourceInput {
    pub sid: String,
    pub legacy_scheduled_receipts_json: Vec<Vec<u8>>,
    pub candidates: Vec<FeedCachedCandidateRow>,
    pub stream_agent: Option<String>,
    pub is_group_or_stream: bool,
}

/// Find the oldest showable cached message (not a legacy scheduled placeholder, reaction, muted
/// message, or non-owner stream top-level text) for each private feed source in one bounded
/// `spawn_blocking` leaf worker, without seeding parent bodies or building JSON objects.
#[inline(never)]
pub fn find_oldest_unshown_feed_cached_async(
    sources: Vec<OldestUnshownFeedSourceInput>,
    mutes: PersonalMutesStateV1,
    unsafe_raw: bool,
    now_ms: u64,
) -> BoxedCacheRenderFuture<BTreeMap<String, Option<u64>>> {
    Box::pin(async move {
        if sources.iter().all(|s| s.candidates.is_empty()) {
            return Ok(BTreeMap::new());
        }
        run_blocking("find oldest unshown feed cached messages", move || {
            let mut out = BTreeMap::new();
            for mut src in sources {
                if src.candidates.is_empty() {
                    out.insert(src.sid, None);
                    continue;
                }
                let legacy_scheduled_ids =
                    collect_legacy_scheduled_ids(&src.legacy_scheduled_receipts_json);
                src.candidates.sort_by_key(|r| r.evt_raw);
                let oldest = src
                    .candidates
                    .into_iter()
                    .find(|row| {
                        !legacy_scheduled_ids.contains(&row.cached.event_id)
                            && is_showable_feed_cached_message(
                                &row.cached,
                                &row.sender,
                                src.stream_agent.as_deref(),
                                &mutes,
                                src.is_group_or_stream,
                                unsafe_raw,
                                now_ms,
                            )
                    })
                    .map(|row| row.evt_raw);
                out.insert(src.sid, oldest);
            }
            Ok(out)
        })
        .await
    })
}

/// Combine a feed source's pinned cap with the result of [`find_oldest_unshown_feed_cached_async`],
/// failing closed to `fallback_oldest_candidate_raw` when the worker returns `Err` so a source's
/// saved position never advances past unread cached mail.
#[must_use]
pub fn resolve_oldest_unshown_cap(
    pinned: Option<u64>,
    worker_result: Result<Option<u64>, &CliError>,
    fallback_oldest_candidate_raw: Option<u64>,
) -> Option<u64> {
    let unshown = match worker_result {
        Ok(found) => found,
        Err(_) => fallback_oldest_candidate_raw,
    };
    match (pinned, unshown) {
        (Some(a), Some(b)) => Some(a.min(b)),
        (a, b) => a.or(b),
    }
}
