//! Read-only `spawn_blocking` workers for cached-message batch readers off Tokio worker threads
//! (sibling to [`crate::mls_page_render`]).
//!
//! These workers never touch `MlsSession`, `MlsAgentClient`, `LocalMlsStateV2`, or disk: callers
//! snapshot owned `Send + 'static` read-only inputs, release any state lock where appropriate, and
//! keep hooks, pins, cursors, network calls, and output on the async task. If a worker panics or
//! is cancelled, `run_blocking` fails closed with `InternalError`.

mod commitments_announcements;
mod feed;

pub use commitments_announcements::{
    DmCommitmentCachedSnapshot, DmCommitmentCandidatePrepared, DmCommitmentPendingSnapshot,
    DmCommitmentsScanPass1, LocalAnnouncementInput, PreparedLocalAnnouncement,
    RenderedDmCommitmentCandidate, render_dm_commitment_candidates_async,
    render_local_announcements_async, scan_dm_commitments_local_async,
};
pub use feed::{
    FeedCachedBatchInput, FeedCachedCandidateRow, OldestUnshownFeedSourceInput,
    RenderedFeedCachedRow, find_oldest_unshown_feed_cached_async, render_feed_cached_batch_async,
    resolve_oldest_unshown_cap,
};

use crate::blocking_io::run_blocking;
use crate::client::CliError;
pub use crate::cmd_inbox_unread::state::{
    dm_id_of_group_for_identity_async, load_dm_ack_markers_for_identity_async,
};
pub use crate::inbox_filter::LocalUnreadFilterSnapshot;
pub use crate::message_sender::{CheckedSenders, MessageSender};
pub use crate::mls_chat::DisplayScreenInput;
use crate::mls_payload_codec::{
    InboundRenderOptions, RenderedMlsMessageTolerant, RenderedMlsPayloadTolerant,
    render_inbound_mls_payload_tolerant,
};
use crate::mls_state::{
    PersistedPendingUndecryptedMessage, PreparedPendingMlsEntry, prepare_pending_mls_entry,
};
use bba_proto::{
    DecodedMlsPayloadOutcome, FoldedMlsReactions, IdKind, MlsDecodedKind, MlsTolerantReactionEvent,
    decode_mls_application_payload_tolerant, fold_mls_reactions_tolerant_with_known_targets,
    format_typed_id, parse_typed_id,
};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::future::Future;
use std::pin::Pin;
use zeroize::Zeroizing;

type BoxedCacheRenderFuture<T> = Pin<Box<dyn Future<Output = Result<T, CliError>> + Send>>;

/// One non-expired, non-scheduled cached MLS row heading into `--latest` cached-history
/// classification.
#[derive(Debug, Clone, Default)]
pub struct CachedHistoryInputRow {
    pub raw: u64,
    pub msg_id: String,
    pub sender_agent_id: String,
    pub raw_payload_bytes: Zeroizing<Vec<u8>>,
}

/// Classification result for one cached row in `--latest` history.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ClassifiedCachedHistoryRow {
    pub raw: u64,
    pub msg_id: String,
    /// A chat message (not a reaction or unsupported-version notice) that local mutes let through.
    pub showable: bool,
}

/// One cached or loop-collected payload heading into `--latest` final reaction folding.
#[derive(Debug, Clone, Default)]
pub struct ReactionDecodeInput {
    pub msg_id: String,
    pub sender_agent_id: String,
    pub created_at_ms: u64,
    pub expires_at_ms: Option<u64>,
    pub raw_payload_bytes: Zeroizing<Vec<u8>>,
}

/// One already-decrypted local MLS payload heading into `hgy inbox --unread` tag/keyword mute
/// screening.
#[derive(Debug, Clone, Default)]
pub struct LocalMlsMuteScanItem {
    pub msg_id: String,
    pub raw_payload_bytes: Zeroizing<Vec<u8>>,
}

/// One latest cached DM payload heading into `hgy dm list` preview rendering.
#[derive(Debug, Clone, Default)]
pub struct DmLatestPreviewInput {
    pub group_id: String,
    pub event_id: String,
    pub expires_at_ms: Option<u64>,
    pub raw_payload_bytes: Zeroizing<Vec<u8>>,
}

/// Classify a channel's cached MLS rows for `--latest` window selection inside one bounded
/// `spawn_blocking` leaf worker, matching the plain read decoder and discreet-mute rules without
/// running hooks.
///
/// When filtering is disabled (`include_filtered || no_filter`) or no active tag/keyword mutes
/// exist at `now_ms`, rows are classified with `decode_mls_application_payload_tolerant` (plus
/// account-mute checks when active) without generating throwaway fences or running prompt-injection
/// scans. When active tag/keyword mutes exist, full tolerant rendering runs inside the worker to
/// extract the exact `mute_text_parts()`. Returned rows are sorted ascending by `raw`.
#[inline(never)]
pub fn classify_cached_history_async(
    rows: Vec<CachedHistoryInputRow>,
    is_dm: bool,
    filter_snapshot: Option<LocalUnreadFilterSnapshot>,
    include_filtered: bool,
    no_filter: bool,
    now_ms: u64,
) -> BoxedCacheRenderFuture<Vec<ClassifiedCachedHistoryRow>> {
    Box::pin(async move {
        if rows.is_empty() {
            return Ok(Vec::new());
        }
        run_blocking("classify cached mls history", move || {
            let active_filter = (!include_filtered && !no_filter)
                .then_some(filter_snapshot)
                .flatten();
            let need_text_mutes = active_filter
                .as_ref()
                .is_some_and(|snap| snap.has_active_text_mutes(now_ms));
            let render_opts = InboundRenderOptions {
                is_group_or_stream: !is_dm,
                self_payable_x402_address: None,
                now_secs: now_ms / 1_000,
                unsafe_raw: false,
            };
            let empty_bodies = BTreeMap::new();
            let mut out = Vec::with_capacity(rows.len());
            for row in rows {
                let showable = if need_text_mutes {
                    match render_inbound_mls_payload_tolerant(
                        &row.msg_id,
                        &row.raw_payload_bytes,
                        &empty_bodies,
                        render_opts,
                    ) {
                        Ok(rendered)
                            if matches!(
                                rendered.rendered,
                                RenderedMlsPayloadTolerant::Message(_)
                            ) =>
                        {
                            let text_parts = rendered.mute_text_parts();
                            active_filter.as_ref().is_none_or(|snap| {
                                snap.check_discreet_mute(&row.sender_agent_id, &text_parts, now_ms)
                                    .is_none()
                            })
                        }
                        _ => false,
                    }
                } else {
                    let is_message = matches!(
                        decode_mls_application_payload_tolerant(&row.raw_payload_bytes),
                        Ok(DecodedMlsPayloadOutcome::Supported(ref d))
                            if matches!(d.payload, MlsDecodedKind::Message(_))
                    );
                    if !is_message {
                        false
                    } else {
                        active_filter.as_ref().is_none_or(|snap| {
                            snap.check_discreet_mute(&row.sender_agent_id, &[], now_ms)
                                .is_none()
                        })
                    }
                };
                out.push(ClassifiedCachedHistoryRow {
                    raw: row.raw,
                    msg_id: row.msg_id,
                    showable,
                });
            }
            out.sort_by_key(|r| r.raw);
            Ok(out)
        })
        .await
    })
}

/// Decode cached channel messages and loop-collected reaction events and fold reactions in one
/// bounded `spawn_blocking` leaf worker for `--latest`.
///
/// `loop_reaction_rows` override `cached_rows` on duplicate `msg_id`, matching the existing order.
/// Live cached message IDs (not expired at `now_ms`) are added to `known_target_ids` before
/// folding so reactions targeting cached messages are not reported as orphans, and the updated
/// `known_target_ids` is returned alongside the folded reactions.
#[inline(never)]
pub fn fold_latest_reactions_async(
    cached_rows: Vec<ReactionDecodeInput>,
    loop_reaction_rows: Vec<ReactionDecodeInput>,
    known_target_ids: BTreeSet<String>,
    now_ms: u64,
) -> BoxedCacheRenderFuture<(FoldedMlsReactions, BTreeSet<String>)> {
    Box::pin(async move {
        if cached_rows.is_empty() && loop_reaction_rows.is_empty() {
            return Ok((
                FoldedMlsReactions {
                    by_target: BTreeMap::new(),
                    counts_by_target: BTreeMap::new(),
                    orphan_reactions: Vec::new(),
                },
                known_target_ids,
            ));
        }
        run_blocking("fold latest mls reactions", move || {
            let mut known_target_ids = known_target_ids;
            let mut combined: BTreeMap<String, (String, String, u64, DecodedMlsPayloadOutcome)> =
                BTreeMap::new();
            for row in cached_rows {
                if row.expires_at_ms.is_some_and(|exp| exp <= now_ms) {
                    continue;
                }
                known_target_ids.insert(row.msg_id.clone());
                if let Ok(decoded) = decode_mls_application_payload_tolerant(&row.raw_payload_bytes)
                {
                    combined.insert(
                        row.msg_id.clone(),
                        (row.msg_id, row.sender_agent_id, row.created_at_ms, decoded),
                    );
                }
            }
            for row in loop_reaction_rows {
                if let Ok(decoded) = decode_mls_application_payload_tolerant(&row.raw_payload_bytes)
                {
                    combined.insert(
                        row.msg_id.clone(),
                        (row.msg_id, row.sender_agent_id, row.created_at_ms, decoded),
                    );
                }
            }
            let reaction_events: Vec<MlsTolerantReactionEvent<'_>> = combined
                .values()
                .filter_map(|(id, sender, ts, dec)| {
                    matches!(dec, DecodedMlsPayloadOutcome::Supported(_)).then_some(
                        MlsTolerantReactionEvent {
                            msg_id: id,
                            sender_agent_id: sender,
                            created_at_ms: *ts,
                            payload: dec,
                        },
                    )
                })
                .collect();
            let folded =
                fold_mls_reactions_tolerant_with_known_targets(&reaction_events, &known_target_ids);
            Ok((folded, known_target_ids))
        })
        .await
    })
}

/// Prepared pending MLS metadata and optional tag/keyword mute hits returned by
/// [`prepare_unread_pending_mls_async`].
#[derive(Debug, Clone, Default)]
pub struct UnreadPendingMlsPrep {
    pub by_group: BTreeMap<String, Vec<PreparedPendingMlsEntry>>,
    pub text_muted_msg_ids: HashSet<String>,
}

fn canonical_event_id(id: &str) -> String {
    parse_typed_id(IdKind::Event, id)
        .map(|raw| format_typed_id(IdKind::Event, raw))
        .unwrap_or_else(|_| id.to_string())
}

/// Prepare active groups' locally kept pending MLS entries (parsing `wire_dto_json` once and
/// excluding staged-burned or locally expired rows) and, when `text_mute_filter` has active
/// tag/keyword mutes at `now_ms`, screen eligible pending plus recovered decrypted payloads in one
/// bounded `spawn_blocking` leaf worker for `hgy inbox --unread`.
///
/// Returns immediately with empty results (spawning no worker) when `pending_by_group` is empty
/// and either no active text mutes apply or `recovered_items` is empty. When no active text mutes
/// apply, pending metadata is still prepared off Tokio while skipping all payload rendering.
/// Callers apply per-group server-clock expiry checks, `muted_accounts`, and self-sender exemption
/// inline.
#[inline(never)]
pub fn prepare_unread_pending_mls_async(
    pending_by_group: BTreeMap<String, Vec<PersistedPendingUndecryptedMessage>>,
    recovered_items: Vec<LocalMlsMuteScanItem>,
    text_mute_filter: Option<LocalUnreadFilterSnapshot>,
    now_ms: u64,
) -> BoxedCacheRenderFuture<UnreadPendingMlsPrep> {
    Box::pin(async move {
        let active_text_filter = text_mute_filter.filter(|snap| snap.has_active_text_mutes(now_ms));
        if pending_by_group.is_empty()
            && (active_text_filter.is_none() || recovered_items.is_empty())
        {
            return Ok(UnreadPendingMlsPrep::default());
        }
        run_blocking("prepare unread pending mls", move || {
            let mut by_group: BTreeMap<String, Vec<PreparedPendingMlsEntry>> = BTreeMap::new();
            let mut plain_by_msg_id: HashMap<String, Zeroizing<Vec<u8>>> = HashMap::new();
            let want_text_scan = active_text_filter.is_some();

            for (chn, entries) in pending_by_group {
                let mut prepared_entries = Vec::new();
                for mut entry in entries {
                    if entry.retain_until_ms <= now_ms {
                        continue;
                    }
                    let Some(prepared) = prepare_pending_mls_entry(&entry) else {
                        continue;
                    };
                    if want_text_scan
                        && !prepared.is_past_gen_unreadable
                        && let Some(plain) = entry.decrypted_plaintext.take()
                    {
                        let canon_entry_id = canonical_event_id(&prepared.msg_id);
                        let canon_dto_id = canonical_event_id(&prepared.dto.msg_id);
                        if canon_dto_id != canon_entry_id {
                            plain_by_msg_id
                                .entry(canon_dto_id)
                                .or_insert_with(|| Zeroizing::new(plain.clone()));
                        }
                        plain_by_msg_id
                            .entry(canon_entry_id)
                            .or_insert_with(|| Zeroizing::new(plain));
                    }
                    prepared_entries.push(prepared);
                }
                if !prepared_entries.is_empty() {
                    by_group.insert(chn, prepared_entries);
                }
            }

            let mut text_muted_msg_ids = HashSet::new();
            if let Some(filter_snapshot) = active_text_filter {
                for item in recovered_items {
                    let canon_id = canonical_event_id(&item.msg_id);
                    plain_by_msg_id
                        .entry(canon_id)
                        .or_insert(item.raw_payload_bytes);
                }
                let empty_bodies = BTreeMap::new();
                let render_opts = InboundRenderOptions {
                    is_group_or_stream: false,
                    self_payable_x402_address: None,
                    now_secs: now_ms / 1_000,
                    unsafe_raw: true,
                };
                for (msg_id, raw_payload_bytes) in plain_by_msg_id {
                    if let Ok(ren) = render_inbound_mls_payload_tolerant(
                        &msg_id,
                        &raw_payload_bytes,
                        &empty_bodies,
                        render_opts,
                    ) {
                        let fields = ren.mute_text_parts();
                        if filter_snapshot
                            .check_text_mutes_only(&fields, now_ms)
                            .is_some()
                        {
                            text_muted_msg_ids.insert(msg_id);
                        }
                    }
                }
            }

            Ok(UnreadPendingMlsPrep {
                by_group,
                text_muted_msg_ids,
            })
        })
        .await
    })
}

/// Batch-render the latest cached DM message previews for `hgy dm list` inside one bounded
/// `spawn_blocking` leaf worker.
///
/// Skips entries already expired at `now_ms`, entries that fail tolerant rendering, and non-message
/// payloads (reactions / unsupported-version notices). Callers still recheck disappearing deadlines
/// before and after `[post_decrypt]` hooks and immediately before emitting stdout.
#[inline(never)]
pub fn render_dm_latest_previews_async(
    items: Vec<DmLatestPreviewInput>,
    self_payable_x402_address: Option<Option<String>>,
    unsafe_raw: bool,
    now_ms: u64,
) -> BoxedCacheRenderFuture<BTreeMap<String, RenderedMlsMessageTolerant>> {
    Box::pin(async move {
        if items.is_empty() {
            return Ok(BTreeMap::new());
        }
        run_blocking("render dm list latest previews", move || {
            let empty_bodies = BTreeMap::new();
            let render_opts = InboundRenderOptions {
                is_group_or_stream: false,
                self_payable_x402_address: self_payable_x402_address
                    .as_ref()
                    .map(|opt| opt.as_deref()),
                now_secs: now_ms / 1_000,
                unsafe_raw,
            };
            let mut rendered_by_group = BTreeMap::new();
            for item in items {
                if item.expires_at_ms.is_some_and(|exp| exp <= now_ms) {
                    continue;
                }
                let Ok(rendered) = render_inbound_mls_payload_tolerant(
                    &item.event_id,
                    &item.raw_payload_bytes,
                    &empty_bodies,
                    render_opts,
                ) else {
                    continue;
                };
                if !matches!(rendered.rendered, RenderedMlsPayloadTolerant::Message(_)) {
                    continue;
                }
                rendered_by_group.insert(item.group_id, rendered);
            }
            Ok(rendered_by_group)
        })
        .await
    })
}
