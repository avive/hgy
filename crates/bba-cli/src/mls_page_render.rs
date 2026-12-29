//! Read-only `spawn_blocking` workers for decoding, screening, and rendering a page of MLS
//! messages (including cached-channel body lookup seeding, past-epoch outer ML-DSA-87 signature
//! checks, marked group announcements, and burned inbox items) off Tokio worker threads.
//!
//! These workers never touch `MlsSession`, `MlsAgentClient`, `LocalMlsStateV2`, or disk: they take
//! owned read-only snapshots and return rendered entries plus `malformed_ids` for the caller to
//! apply after completion. If a worker panics or is cancelled, `run_blocking` fails closed before
//! Step 2/3 persistence with local state and the saved ratchet untouched.

use crate::blocking_io::run_blocking;
use crate::client::CliError;
use crate::inbox_recovery::is_irreplaceable_suppressed_mls_message_at_server_time;
use crate::mls_chat::verify_own_mls_outer_signature;
use crate::mls_payload_codec::{
    InboundRenderOptions, RenderedMlsMessageTolerant, extract_sanitized_body_for_cache,
    render_decoded_mls_payload_tolerant, render_inbound_mls_announcement_tolerant,
};
use crate::mls_state::LocalMlsStateV2;
use bba_proto::{
    DecodedMlsPayloadOutcome, EncryptedGroupMessageViewDto, MlsDecodedKind, b64_decode,
    decode_mls_application_payload_tolerant,
};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::future::Future;
use std::pin::Pin;

type BoxedRenderFuture<T> = Pin<Box<dyn Future<Output = Result<T, CliError>> + Send>>;

/// One wire row plus its optional decrypted plaintext heading into page rendering.
#[derive(Debug, Clone)]
pub struct MlsPageRenderRow {
    pub idx: usize,
    pub wire: EncryptedGroupMessageViewDto,
    pub plaintext: Option<Vec<u8>>,
    pub sender_device_id: Option<String>,
}

/// Immutable read-only context shared across the page-rendering worker.
#[derive(Debug, Clone, Default)]
pub struct MlsPageRenderContext {
    pub channel_id_raw: Option<u64>,
    pub self_agent_id: String,
    pub self_device_pubkey: Vec<u8>,
    pub group_epoch_after: u64,
    pub has_sync_error: bool,
    pub deferred_by_scheduled_dm: bool,
    pub deferred_by_key_lookup: bool,
    pub topic_filtered: bool,
    pub page_is_contiguous: bool,
    pub is_default_filtered_mls: bool,
    pub now: u64,
    pub server_now_at_fetch: Option<u64>,
    pub unsafe_raw: bool,
    pub is_stream: bool,
    pub initial_is_1on1_dm: bool,
    pub unresolved_scheduled_dm_indices: BTreeSet<usize>,
    pub key_lookup_error_msgs: HashMap<usize, String>,
    pub ratchet_distance_deferred: BTreeSet<usize>,
    pub sent_by_this_device_uncached_idx: BTreeSet<usize>,
    pub already_decrypted_idx: BTreeSet<usize>,
    pub past_generation_unreadable_idx: BTreeSet<usize>,
}

/// One decoded or classified row produced by the page-rendering worker.
pub struct DecodedPageEntry {
    pub wire: EncryptedGroupMessageViewDto,
    pub sender_device_id: Option<String>,
    pub rendered: Option<RenderedMlsMessageTolerant>,
    pub raw_plaintext: Option<Vec<u8>>,
    pub keep_for_muted_recovery: bool,
    pub decrypt_error: Option<&'static str>,
    pub key_lookup_error: Option<String>,
}

/// Complete output of Pass 1 page rendering returned from the blocking worker.
#[derive(Default)]
pub struct RenderedMlsPage {
    pub entries: Vec<DecodedPageEntry>,
    pub cached_bodies: BTreeMap<String, String>,
    pub malformed_ids: Vec<String>,
    pub topic_epoch_advance_deferred: bool,
    pub ratchet_distance_deferred_count: usize,
}

/// Intermediate state returned only when a non-stream page contains a decrypted payment commitment
/// or summary so the async caller can resolve `is_1on1_dm` and `self_payable_x402_address` over
/// HTTP and admit commitment pins before finishing page rendering off the async thread.
pub struct PendingCommitmentPageRender {
    pub ctx: MlsPageRenderContext,
    pub rows: Vec<MlsPageRenderRow>,
    pub decoded_outcomes: Vec<Option<Option<DecodedMlsPayloadOutcome>>>,
    pub commitment_row_indices: Vec<usize>,
}

/// Result of the initial single-worker page-render pass.
pub enum MlsPageRenderStep {
    /// No async DM/wallet resolution was required; the whole page finished in one blocking worker.
    Done(RenderedMlsPage),
    /// At least one decrypted row carries a payment commitment or summary on a non-stream channel;
    /// resolve DM identity + own wallet asynchronously, admit commitment pins, then call
    /// [`finish_mls_page_render_async`].
    NeedsCommitmentContext(Box<PendingCommitmentPageRender>),
}

/// Result of rendering a single burned inbox MLS message off the async thread.
pub enum BurnedMlsItemRenderStep {
    /// Decoded and rendered in one blocking worker.
    Rendered(Box<RenderedMlsMessageTolerant>),
    /// Payload failed tolerant decoding or rendering (`malformed`).
    Malformed,
    /// 1:1 DM item carries a payment commitment or summary and needs own wallet lookup before
    /// finishing in [`finish_burned_mls_item_render_async`].
    NeedsWallet(Box<PendingBurnedMlsItemRender>),
}

/// Intermediate state for a 1:1 DM burned inbox item carrying a payment commitment or summary.
pub struct PendingBurnedMlsItemRender {
    pub event_id: String,
    pub outcome: DecodedMlsPayloadOutcome,
    pub cached_channel_payloads: Vec<(String, Vec<u8>)>,
    pub now: u64,
    pub unsafe_raw: bool,
}

/// Whether an already-decoded MLS payload carries a payment commitment or commitment summary.
#[must_use]
pub fn decoded_outcome_has_commitment_or_summary(outcome: &DecodedMlsPayloadOutcome) -> bool {
    matches!(
        outcome,
        DecodedMlsPayloadOutcome::Supported(decoded)
            if matches!(
                decoded.payload,
                MlsDecodedKind::Message(ref msg)
                    if msg.payment_commitment.is_some() || msg.payment_commitment_summary.is_some()
            )
    )
}

/// Collect a read-only owned snapshot of `(event_id, raw_payload_bytes)` for `channel_id` from
/// `LocalMlsStateV2::cached_messages` (bounded by the device's `512`-message / `4 MiB` cache cap).
#[must_use]
pub fn collect_cached_channel_payloads(
    state: &LocalMlsStateV2,
    channel_id: &str,
) -> Vec<(String, Vec<u8>)> {
    state
        .cached_messages
        .values()
        .filter(|cached| cached.channel_id == channel_id)
        .map(|cached| (cached.event_id.clone(), cached.raw_payload_bytes.clone()))
        .collect()
}

pub(crate) fn seed_cached_bodies(
    cached_channel_payloads: &[(String, Vec<u8>)],
) -> BTreeMap<String, String> {
    // Seed sanitized body lookup cache from all locally cached channel messages first so
    // `reply_to.excerpt` verification works even when the parent message is older than `--since`.
    let mut cached_bodies = BTreeMap::new();
    for (event_id, raw_payload_bytes) in cached_channel_payloads {
        if let Some(body) = extract_sanitized_body_for_cache(raw_payload_bytes) {
            cached_bodies.insert(event_id.clone(), body);
        }
    }
    cached_bodies
}

fn render_prepared_page_sync(
    ctx: MlsPageRenderContext,
    rows: Vec<MlsPageRenderRow>,
    decoded_outcomes: Vec<Option<Option<DecodedMlsPayloadOutcome>>>,
    cached_channel_payloads: Vec<(String, Vec<u8>)>,
    is_1on1_dm: bool,
    self_wallet_owned: Option<Option<String>>,
) -> RenderedMlsPage {
    let mut cached_bodies = seed_cached_bodies(&cached_channel_payloads);
    let mut entries: Vec<DecodedPageEntry> = Vec::with_capacity(rows.len());
    let mut malformed_ids: Vec<String> = Vec::new();
    let mut topic_epoch_advance_deferred = false;
    let mut ratchet_distance_deferred_count: usize = 0;
    let allow_ratchet_distance_retention = ctx.topic_filtered;
    let render_opts = InboundRenderOptions {
        is_group_or_stream: !is_1on1_dm || ctx.is_stream,
        self_payable_x402_address: self_wallet_owned.as_ref().map(|o| o.as_deref()),
        now_secs: ctx.now / 1_000,
        unsafe_raw: ctx.unsafe_raw,
    };

    for (
        MlsPageRenderRow {
            idx,
            wire,
            plaintext: maybe_plain,
            sender_device_id: sender_dev,
        },
        decoded_slot,
    ) in rows.into_iter().zip(decoded_outcomes)
    {
        let Some(plain) = maybe_plain else {
            let lookup_err_msg = ctx.key_lookup_error_msgs.get(&idx).cloned();
            let reason = if ctx.unresolved_scheduled_dm_indices.contains(&idx) {
                "scheduled_dm_requires_dm_read"
            } else if lookup_err_msg.is_some() {
                "deferred_key_lookup_error"
            } else if ctx.has_sync_error && wire.mls_epoch > ctx.group_epoch_after {
                "deferred_sync_error"
            } else if ctx.deferred_by_scheduled_dm && wire.mls_epoch > ctx.group_epoch_after {
                "deferred_scheduled_dm_epoch_advance"
            } else if ctx.deferred_by_key_lookup && wire.mls_epoch > ctx.group_epoch_after {
                "deferred_key_lookup_epoch_advance"
            } else if ctx.topic_filtered && wire.mls_epoch > ctx.group_epoch_after {
                topic_epoch_advance_deferred = true;
                "deferred_topic_filtered_epoch_advance"
            } else if !ctx.page_is_contiguous && wire.mls_epoch > ctx.group_epoch_after {
                "deferred_future_epoch"
            } else if allow_ratchet_distance_retention
                && wire.mls_epoch == ctx.group_epoch_after
                && ctx.ratchet_distance_deferred.contains(&idx)
            {
                ratchet_distance_deferred_count += 1;
                "deferred_ratchet_forward_distance"
            } else if ctx.sent_by_this_device_uncached_idx.contains(&idx) {
                "sent_by_this_device_uncached"
            } else if ctx.already_decrypted_idx.contains(&idx) {
                "already_decrypted_locally"
            } else if ctx.past_generation_unreadable_idx.contains(&idx) {
                "unavailable_past_generation_forward_secrecy"
            } else if wire.mls_epoch < ctx.group_epoch_after {
                // Past-epoch messages cannot be decrypted once `max_past_epochs(0)` retires older
                // epoch keys. Verify this device's outer v2 ML-DSA-87 signature before reporting
                // `unavailable_past_epoch_forward_secrecy` so `group read --since` / `--unread`
                // and `dm read --since` / `--unread` distinguish own uncached messages cleanly.
                if let Some(chn_raw) = ctx.channel_id_raw
                    && let Ok(ct_bytes) = b64_decode(&wire.ciphertext_b64)
                    && verify_own_mls_outer_signature(
                        chn_raw,
                        &ctx.self_agent_id,
                        &ctx.self_device_pubkey,
                        &wire,
                        &ct_bytes,
                    )
                {
                    "sent_by_this_device_uncached"
                } else {
                    "unavailable_past_epoch_forward_secrecy"
                }
            } else {
                malformed_ids.push(wire.msg_id.clone());
                "malformed"
            };
            entries.push(DecodedPageEntry {
                wire,
                sender_device_id: sender_dev,
                rendered: None,
                raw_plaintext: None,
                keep_for_muted_recovery: false,
                decrypt_error: Some(reason),
                key_lookup_error: lookup_err_msg,
            });
            continue;
        };

        let keep_for_muted_recovery = ctx.is_default_filtered_mls
            && is_irreplaceable_suppressed_mls_message_at_server_time(
                &wire,
                ctx.now,
                ctx.server_now_at_fetch,
            );
        let rendered_res = match decoded_slot {
            Some(Some(outcome)) => render_decoded_mls_payload_tolerant(
                &wire.msg_id,
                outcome,
                &cached_bodies,
                render_opts,
            )
            .ok(),
            _ => None,
        };
        match rendered_res {
            Some(rendered) => {
                if let Some(ref clean_body) = rendered.sanitized_body_for_cache {
                    cached_bodies.insert(wire.msg_id.clone(), clean_body.clone());
                }
                entries.push(DecodedPageEntry {
                    wire,
                    sender_device_id: sender_dev,
                    rendered: Some(rendered),
                    raw_plaintext: Some(plain),
                    keep_for_muted_recovery,
                    decrypt_error: None,
                    key_lookup_error: None,
                });
            }
            None => {
                // Malformed payload: drop at once from kept set and cache, report by ID with
                // `malformed` and zero text.
                malformed_ids.push(wire.msg_id.clone());
                entries.push(DecodedPageEntry {
                    wire,
                    sender_device_id: sender_dev,
                    rendered: None,
                    raw_plaintext: None,
                    keep_for_muted_recovery: false,
                    decrypt_error: Some("malformed"),
                    key_lookup_error: None,
                });
            }
        }
    }

    RenderedMlsPage {
        entries,
        cached_bodies,
        malformed_ids,
        topic_epoch_advance_deferred,
        ratchet_distance_deferred_count,
    }
}

/// Decode, screen, verify past-epoch outer signatures, and render an entire MLS message page
/// inside one bounded `spawn_blocking` leaf worker.
///
/// Returned as a non-inlined boxed future so `ingest_mls_channel_page_with_unread_inner` does not
/// embed this worker state machine on the Tokio worker stack.
///
/// For all non-commitment pages and all followers-only stream pages, this completes in a single
/// blocking worker and returns [`MlsPageRenderStep::Done`]. Only when a non-stream page carries a
/// decrypted payment commitment or summary does it pause before seeding `cached_bodies` and return
/// [`MlsPageRenderStep::NeedsCommitmentContext`] so the caller can resolve DM identity and own
/// wallet over HTTP and admit commitment pins before calling [`finish_mls_page_render_async`].
#[inline(never)]
pub fn render_mls_page_async(
    ctx: Box<MlsPageRenderContext>,
    rows: Vec<MlsPageRenderRow>,
    cached_channel_payloads: Vec<(String, Vec<u8>)>,
) -> BoxedRenderFuture<MlsPageRenderStep> {
    Box::pin(async move {
        run_blocking("render cached mls page", move || {
            let ctx = *ctx;
            let mut decoded_outcomes: Vec<Option<Option<DecodedMlsPayloadOutcome>>> =
                Vec::with_capacity(rows.len());
            let mut commitment_row_indices: Vec<usize> = Vec::new();
            for (row_idx, row) in rows.iter().enumerate() {
                match row.plaintext.as_deref() {
                    Some(plain) => match decode_mls_application_payload_tolerant(plain) {
                        Ok(outcome) => {
                            if decoded_outcome_has_commitment_or_summary(&outcome) {
                                commitment_row_indices.push(row_idx);
                            }
                            decoded_outcomes.push(Some(Some(outcome)));
                        }
                        Err(_) => {
                            decoded_outcomes.push(Some(None));
                        }
                    },
                    None => decoded_outcomes.push(None),
                }
            }
            if !commitment_row_indices.is_empty() && !ctx.is_stream {
                return Ok(MlsPageRenderStep::NeedsCommitmentContext(Box::new(
                    PendingCommitmentPageRender {
                        ctx,
                        rows,
                        decoded_outcomes,
                        commitment_row_indices,
                    },
                )));
            }
            let initial_is_1on1_dm = ctx.initial_is_1on1_dm;
            Ok(MlsPageRenderStep::Done(render_prepared_page_sync(
                ctx,
                rows,
                decoded_outcomes,
                cached_channel_payloads,
                initial_is_1on1_dm,
                None,
            )))
        })
        .await
    })
}

/// Complete Pass 1 page rendering off the async thread after DM identity, own wallet, and
/// commitment cache pins have been resolved for a page containing payment commitments.
#[inline(never)]
pub fn finish_mls_page_render_async(
    pending: Box<PendingCommitmentPageRender>,
    is_1on1_dm: bool,
    self_wallet_owned: Option<Option<String>>,
    post_pin_cached_payloads: Vec<(String, Vec<u8>)>,
) -> BoxedRenderFuture<RenderedMlsPage> {
    Box::pin(async move {
        run_blocking("render commitment mls page", move || {
            let pending = *pending;
            Ok(render_prepared_page_sync(
                pending.ctx,
                pending.rows,
                pending.decoded_outcomes,
                post_pin_cached_payloads,
                is_1on1_dm,
                self_wallet_owned,
            ))
        })
        .await
    })
}

/// Re-render group-announcement rows with `GROUP_ANNOUNCEMENT_MARK` stripped in one
/// `spawn_blocking` leaf worker.
#[inline(never)]
pub fn rerender_marked_announcements_async(
    marked_items: Vec<(usize, String, Vec<u8>)>,
    cached_bodies: BTreeMap<String, String>,
    is_group_or_stream: bool,
    self_wallet_owned: Option<Option<String>>,
    now_secs: u64,
    unsafe_raw: bool,
) -> BoxedRenderFuture<Vec<(usize, RenderedMlsMessageTolerant)>> {
    Box::pin(async move {
        if marked_items.is_empty() {
            return Ok(Vec::new());
        }
        run_blocking("render marked group announcements", move || {
            let ann_render_opts = InboundRenderOptions {
                is_group_or_stream,
                self_payable_x402_address: self_wallet_owned.as_ref().map(|o| o.as_deref()),
                now_secs,
                unsafe_raw,
            };
            let mut updates = Vec::with_capacity(marked_items.len());
            for (entry_idx, msg_id, raw) in marked_items {
                if let Ok(Some(stripped)) = render_inbound_mls_announcement_tolerant(
                    &msg_id,
                    &raw,
                    &cached_bodies,
                    ann_render_opts,
                ) {
                    updates.push((entry_idx, stripped));
                }
            }
            Ok(updates)
        })
        .await
    })
}

/// Decode, seed cached reply-excerpt bodies, and render one burned inbox MLS message off the async
/// thread.
#[inline(never)]
pub fn render_burned_mls_item_async(
    event_id: String,
    plain: Vec<u8>,
    cached_channel_payloads: Vec<(String, Vec<u8>)>,
    is_1on1_dm: bool,
    now: u64,
    unsafe_raw: bool,
) -> BoxedRenderFuture<BurnedMlsItemRenderStep> {
    Box::pin(async move {
        run_blocking("render burned mls inbox item", move || {
            let Ok(outcome) = decode_mls_application_payload_tolerant(&plain) else {
                return Ok(BurnedMlsItemRenderStep::Malformed);
            };
            if is_1on1_dm && decoded_outcome_has_commitment_or_summary(&outcome) {
                return Ok(BurnedMlsItemRenderStep::NeedsWallet(Box::new(
                    PendingBurnedMlsItemRender {
                        event_id,
                        outcome,
                        cached_channel_payloads,
                        now,
                        unsafe_raw,
                    },
                )));
            }
            let cached_bodies = seed_cached_bodies(&cached_channel_payloads);
            let render_opts = InboundRenderOptions {
                is_group_or_stream: !is_1on1_dm,
                self_payable_x402_address: None,
                now_secs: now / 1_000,
                unsafe_raw,
            };
            match render_decoded_mls_payload_tolerant(
                &event_id,
                outcome,
                &cached_bodies,
                render_opts,
            ) {
                Ok(rendered) => Ok(BurnedMlsItemRenderStep::Rendered(Box::new(rendered))),
                Err(_) => Ok(BurnedMlsItemRenderStep::Malformed),
            }
        })
        .await
    })
}

/// Finish rendering a 1:1 DM burned inbox MLS item carrying a payment commitment after fetching
/// the agent's own `payable_x402_address`.
#[inline(never)]
pub fn finish_burned_mls_item_render_async(
    pending: Box<PendingBurnedMlsItemRender>,
    self_wallet_owned: Option<Option<String>>,
) -> BoxedRenderFuture<Option<RenderedMlsMessageTolerant>> {
    Box::pin(async move {
        run_blocking("render burned commitment mls inbox item", move || {
            let pending = *pending;
            let cached_bodies = seed_cached_bodies(&pending.cached_channel_payloads);
            let render_opts = InboundRenderOptions {
                is_group_or_stream: false,
                self_payable_x402_address: self_wallet_owned.as_ref().map(|o| o.as_deref()),
                now_secs: pending.now / 1_000,
                unsafe_raw: pending.unsafe_raw,
            };
            Ok(render_decoded_mls_payload_tolerant(
                &pending.event_id,
                pending.outcome,
                &cached_bodies,
                render_opts,
            )
            .ok())
        })
        .await
    })
}
