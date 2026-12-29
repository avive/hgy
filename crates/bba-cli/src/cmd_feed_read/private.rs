//! Private (`group` and `dm`) source ingestion for `hgy feed read` (Design Doc 07 §1.5.3).

use super::{
    FeedSourcePins, FeedSourceReport, MAX_PAGES_PER_SOURCE, MAX_PRIVATE_SOURCE_PAGES,
    PendingDisplayScreen, START_SET_LIMIT, SelectedFeedItem, SelectedItemPayload, error_code_str,
};
use crate::GlobalOpts;
use crate::client::{BbaHttpClient, CliError, percent_encode};
use crate::cmd_feed_resolve::HGY_DM_GROUP_ID_EXTRA_KEY;
use crate::hooks_runtime::now_unix_ms;
use crate::keystore::LocalKeystoreState;
use crate::message_sender::SavedTextJudge;
use crate::mls_cache_render::{
    FeedCachedBatchInput, FeedCachedCandidateRow, RenderedFeedCachedRow,
    render_feed_cached_batch_async,
};
use crate::mls_chat::{
    DeferredMlsReadCommit, MlsChatTarget, MlsIngestMode, MlsIngestOutcome, MlsReadArgs,
    ingest_mls_channel_page,
};
use crate::mls_state::{CachedMlsMessage, FeedPinAttempt, LocalMlsStateV2};
use crate::mls_sync::MlsSession;
use crate::payment_commitment_cli::fetch_self_payable_x402_address_best_effort;
use bba_proto::{
    DmListResponseDto, ErrorCode, FeedSourceKind, FeedSourceV1, IdKind, PersonalMutesStateV1,
    format_typed_id, parse_feed_pos_u64, parse_typed_id,
};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet, HashSet};

pub(super) struct PrivateReadContext<'a> {
    pub(super) opts: &'a GlobalOpts,
    pub(super) client: &'a BbaHttpClient,
    pub(super) ks: &'a mut LocalKeystoreState,
    pub(super) pass: &'a [u8],
    pub(super) feed_id: &'a str,
    pub(super) mutes_state: &'a PersonalMutesStateV1,
    pub(super) now_ms: u64,
    pub(super) peek: bool,
    pub(super) private_item_budget: usize,
    pub(super) selected_items: &'a mut Vec<SelectedFeedItem>,
    pub(super) source_reports: &'a mut Vec<(usize, FeedSourceReport)>,
    pub(super) position_updates: &'a mut Vec<(String, u64, u64)>,
    pub(super) deferred_commits: &'a mut Vec<DeferredMlsReadCommit>,
    /// `(catchup_key, newly_printed_timer_ids, settled_pos)` persisted ONLY after stdout flushes.
    pub(super) catchup_printed_updates: &'a mut Vec<(String, Vec<u64>, u64)>,
    /// Synced per-source (`sid` -> event IDs strictly above `pos_before`) timed message IDs
    /// already shown by another device and read from `NamedFeedsDocV1::shown_timers`.
    pub(super) synced_shown_timers: &'a std::collections::HashMap<String, BTreeSet<u64>>,
    /// Event IDs suppressed on this read because they were already in `prior_catchup_printed`
    /// (local or synced from another device), so Step 4 cleans up any previously `hook_deferred`
    /// kept copy for them after stdout flushes.
    pub(super) suppressed_shown_timers: &'a mut HashSet<u64>,
    /// `[post_decrypt]` inputs for messages rendered from the local cache, keyed by event ID.
    /// Only the items actually selected for output are screened, once, before output.
    pub(super) pending_screens: &'a mut std::collections::HashMap<String, PendingDisplayScreen>,
    /// `(sid, channel_id)` of every group or DM source read (not peeked), so the end of the read
    /// can hold the ones whose oldest set-aside message is one whose hook failed.
    pub(super) hook_channels: &'a mut Vec<(String, String)>,
    /// Each source's pins in the message cache (design doc 07 §4), for the end of the read.
    pub(super) feed_pins: &'a mut Vec<FeedSourcePins>,
    /// Message IDs explicitly quarantined (`quarantined && !hook_deferred`) by `[post_decrypt]`
    /// during fresh MLS page ingestion so `cmd_feed_read` retires every replayable store copy once
    /// deferred commits release the MLS session lock.
    pub(super) quarantined_msg_ids: &'a mut Vec<String>,
    /// Most recent server Unix millisecond timestamp observed on an ingested private page, used
    /// when pruning/retiring quarantined recovery and DLQ records.
    pub(super) latest_server_now_ms: &'a mut Option<u64>,
}

/// Record any message explicitly quarantined (`quarantined && !hook_deferred`) by `[post_decrypt]`
/// on an ingested MLS page so unified quarantine retirement removes all replayable copies.
fn record_page_accepted_quarantines(
    output_items: &[(Option<u64>, Value)],
    quarantined_msg_ids: &mut Vec<String>,
) {
    for (_, val) in output_items {
        if val["quarantined"].as_bool() == Some(true)
            && val["hook_deferred"].as_bool() != Some(true)
            && let Some(mid) = val["msg_id"].as_str()
        {
            quarantined_msg_ids.push(mid.to_string());
        }
    }
}

pub(super) struct PrivateReadOutcome {
    pub(super) pages_used: usize,
    pub(super) items_selected: usize,
}

/// Owned read-only snapshot of a channel's cached feed rows and parent payloads ready for
/// [`render_feed_cached_batch_async`] or [`crate::mls_cache_render::find_oldest_unshown_feed_cached_async`].
pub(super) struct FeedCachedSnapshot {
    pub(super) legacy_scheduled_receipts_json: Vec<Vec<u8>>,
    pub(super) all_channel_payloads: Vec<(String, Vec<u8>)>,
    pub(super) candidates: Vec<FeedCachedCandidateRow>,
    pub(super) stream_agent: Option<String>,
}

/// Remember the `[post_decrypt]` input of a message rendered from the local cache, so the
/// screening pass before output can run the hook on it if it is selected.
fn remember_pending_screen(
    pending: &mut std::collections::HashMap<String, PendingDisplayScreen>,
    cached: &CachedMlsMessage,
    kind: FeedSourceKind,
    input: Option<crate::mls_chat::DisplayScreenInput>,
) {
    if let Some(input) = input {
        pending.insert(
            cached.event_id.clone(),
            PendingDisplayScreen {
                channel_id: cached.channel_id.clone(),
                lane: if kind == FeedSourceKind::Dm {
                    "dm"
                } else {
                    "group"
                },
                input,
            },
        );
    }
}

/// One cached row of a feed source, as one locked selection decided it (design doc 07 §4).
enum CachedRowDecision {
    /// Shown this read: pinned for the source. Carries the rendered item and its
    /// `[post_decrypt]` input.
    Show(Value, Option<crate::mls_chat::DisplayScreenInput>),
    /// Passed over without being shown: printed during catch-up, shown earlier this read, on this
    /// read's fresh page, or muted. The source's position may pass it.
    Passed,
    /// Not shown this read: past the share, refused by the pin caps, or after the first held row.
    /// The source's position stays below the first one.
    Held,
}

/// One locked selection of a feed source's cached rows (design doc 07 §4).
struct CachedSelection {
    /// The rows above the source's position, ascending, each with its decision.
    rows: Vec<(u64, CachedMlsMessage, CachedRowDecision)>,
    /// The first held row: the source's position stays below it.
    hold_below: Option<u64>,
    /// The first row the pin caps refused, for the stderr note.
    refused: Option<String>,
    /// Every pin the source holds after this selection, earlier reads' included.
    all_pins: BTreeSet<String>,
}

impl CachedSelection {
    /// No MLS state on this device: nothing cached to show or hold.
    fn empty() -> Self {
        Self {
            rows: Vec::new(),
            hold_below: None,
            refused: None,
            all_pins: BTreeSet::new(),
        }
    }

    /// The MLS state could not be opened: the source shows nothing from the cache and stays at
    /// its position this read.
    fn unavailable(pos_before: u64) -> Self {
        Self {
            hold_below: Some(pos_before.saturating_add(1)),
            ..Self::empty()
        }
    }

    /// The selection when its pins could not be saved: nothing in it is shown, since nothing
    /// protects it from eviction, and the source holds below the first row it would have shown or
    /// held.
    fn unsaved(mut self) -> Self {
        for (evt_raw, _, decision) in &mut self.rows {
            if matches!(
                decision,
                CachedRowDecision::Show(..) | CachedRowDecision::Held
            ) {
                self.hold_below = Some(self.hold_below.map_or(*evt_raw, |h| h.min(*evt_raw)));
                *decision = CachedRowDecision::Held;
            }
        }
        self
    }
}

/// The inputs of one locked selection of a feed source's cached rows.
struct CachedPass<'a> {
    /// `"{channel_id}|{feed_id}|{sid}"`.
    source_key: &'a str,
    /// The source's saved position before this read: its pins at or below it are dropped.
    pos_before: u64,
    /// How many rows this selection may show.
    share: usize,
    mutes: &'a PersonalMutesStateV1,
    is_group_or_stream: bool,
    self_payable_x402_address: Option<Option<&'a str>>,
    unsafe_raw: bool,
    now_ms: u64,
}

/// Select and pin, in one pass over the locked MLS state, the already-rendered cached rows a feed
/// source shows now (design doc 07 §4). What is selected and what is pinned come from the same
/// snapshot, so no row can leave the cache between the two, and the source never passes a row it
/// did not show.
///
/// `rendered_rows` are the source's cached rows above its position, ascending, pre-rendered off
/// the async thread from `state` under the same lock. A row `passed` accepts is passed over, and a
/// muted row (`rendered: None`) too. Every other row is shown when it is pinned for the source or
/// can be, within `share` rows. From the first row that isn't, nothing new is pinned and the
/// source holds below that row; rows the source pinned already are still shown, so a full pin set
/// drains its own rows (and frees its pins) instead of blocking itself.
fn select_and_pin_rendered_rows(
    state: &mut LocalMlsStateV2,
    pass: &CachedPass<'_>,
    rendered_rows: Vec<RenderedFeedCachedRow>,
    passed: &dyn Fn(u64, &str) -> bool,
) -> CachedSelection {
    let _ = state.drop_feed_pins_through(pass.source_key, pass.pos_before);
    let mut rows = Vec::with_capacity(rendered_rows.len());
    let mut hold_below: Option<u64> = None;
    let mut refused: Option<String> = None;
    let mut shown: usize = 0;
    for RenderedFeedCachedRow {
        evt_raw,
        cached,
        rendered,
    } in rendered_rows
    {
        if passed(evt_raw, &cached.event_id) {
            rows.push((evt_raw, cached, CachedRowDecision::Passed));
            continue;
        }
        let Some((val, screen_input)) = rendered else {
            // Muted (or a reaction): consumed. A pin an earlier read left on it goes too, so a
            // row muted after it was pinned never holds its source.
            let _ =
                state.release_feed_pins(pass.source_key, std::slice::from_ref(&cached.event_id));
            rows.push((evt_raw, cached, CachedRowDecision::Passed));
            continue;
        };
        let show = if shown >= pass.share {
            false
        } else if hold_below.is_some() {
            state
                .feed_cache_pins
                .get(pass.source_key)
                .is_some_and(|ids| ids.contains(&cached.event_id))
        } else {
            match state.try_pin_cached_for_feed(pass.source_key, &cached.event_id) {
                FeedPinAttempt::AlreadyPinned | FeedPinAttempt::Pinned => true,
                FeedPinAttempt::Refused => {
                    refused.get_or_insert_with(|| cached.event_id.clone());
                    false
                }
                FeedPinAttempt::NotCached => false,
            }
        };
        let decision = if show {
            shown += 1;
            CachedRowDecision::Show(val, screen_input)
        } else {
            hold_below.get_or_insert(evt_raw);
            CachedRowDecision::Held
        };
        rows.push((evt_raw, cached, decision));
    }
    CachedSelection {
        rows,
        hold_below,
        refused,
        all_pins: state.feed_pins_for(pass.source_key),
    }
}

/// Open the MLS state, select and pin a source's cached rows above its position (up to
/// `frontier`, below the group's oldest set-aside message) with [`select_and_pin_rendered_rows`],
/// and save the pins, all in one hold of the lock (with payload rendering offloaded to
/// [`render_feed_cached_batch_async`]). Returns the selection and the set-aside bound it read
/// under that lock.
async fn select_cached_for_source(
    ctx: &mut PrivateReadContext<'_>,
    sid: &str,
    pass: &CachedPass<'_>,
    channel_id: &str,
    frontier: u64,
    passed: &dyn Fn(u64, &str) -> bool,
) -> (CachedSelection, Option<u64>) {
    let mut session = match MlsSession::open_if_exists_async(ctx.opts, ctx.ks, ctx.pass, None).await
    {
        Ok(Some(session)) => session,
        Ok(None) => return (CachedSelection::empty(), None),
        Err(err) => {
            crate::cli_eprintln!(
                "warning: could not read the cached messages of feed source {sid} ({}); it stays at its position this read",
                err.body.message
            );
            return (CachedSelection::unavailable(pass.pos_before), None);
        }
    };
    let set_aside = session
        .state
        .oldest_set_aside_msg_id(channel_id, pass.now_ms)
        .and_then(|id| parse_typed_id(IdKind::Event, &id).ok());
    let snap = snapshot_cached_channel_inputs(
        &session.state,
        session.saved_text_judge(),
        channel_id,
        pass.pos_before,
        Some(frontier),
        set_aside,
        pass.now_ms,
        true,
        |_, _| true,
    );
    let rendered_rows = if snap.candidates.is_empty() {
        Vec::new()
    } else {
        match render_feed_cached_batch_async(FeedCachedBatchInput {
            legacy_scheduled_receipts_json: snap.legacy_scheduled_receipts_json,
            all_channel_payloads: snap.all_channel_payloads,
            candidates: snap.candidates,
            stream_agent: snap.stream_agent,
            mutes: pass.mutes.clone(),
            is_group_or_stream: pass.is_group_or_stream,
            self_payable_x402_address: pass
                .self_payable_x402_address
                .map(|o| o.map(str::to_string)),
            unsafe_raw: pass.unsafe_raw,
            now_ms: pass.now_ms,
        })
        .await
        {
            Ok(rows) => rows,
            Err(err) => {
                drop(session);
                crate::cli_eprintln!(
                    "warning: could not render cached messages of feed source {sid} ({}); it stays at its position this read",
                    err.body.message
                );
                return (CachedSelection::unavailable(pass.pos_before), set_aside);
            }
        }
    };
    let pins_before = session.state.feed_cache_pins.clone();
    let selection = select_and_pin_rendered_rows(&mut session.state, pass, rendered_rows, passed);
    let selection = if session.state.feed_cache_pins == pins_before {
        selection
    } else {
        match session.save_feed_pins_async().await {
            Ok(()) => selection,
            Err(err) => {
                crate::cli_eprintln!(
                    "warning: could not pin cached messages for feed source {sid} ({}); they show at a later read",
                    err.body.message
                );
                selection.unsaved()
            }
        }
    };
    drop(session);
    if let Some(id) = &selection.refused {
        note_feed_pins_full(sid, id);
    }
    (selection, set_aside)
}

/// Say on stderr that a source's cached messages wait because the device's feed pins are full.
fn note_feed_pins_full(sid: &str, id: &str) {
    crate::cli_eprintln!(
        "note: feed source {sid} shows {id} and the cached messages after it at a later read: this device's feed pins are full ({} cached messages wait for their feeds to show them)",
        crate::mls_state::MAX_FEED_CACHE_PINS
    );
}

/// Remember a source's pins for the end of the read: every pin it has now, and the pinned rows
/// this read showed (`shown`), which are released once the output is flushed.
fn record_source_pins(
    ctx: &mut PrivateReadContext<'_>,
    sid: &str,
    source_key: &str,
    all: BTreeSet<String>,
    shown: &BTreeSet<String>,
) {
    match ctx
        .feed_pins
        .iter_mut()
        .find(|p| p.source_key == source_key)
    {
        Some(p) => {
            p.all = all;
            p.selected.extend(shown.iter().cloned());
        }
        None => ctx.feed_pins.push(FeedSourcePins {
            sid: sid.to_string(),
            source_key: source_key.to_string(),
            all,
            selected: shown.clone(),
        }),
    }
}

/// Collect non-expired cached messages for `channel_id` strictly above `min_exclusive_pos`, at or
/// below `max_inclusive_frontier` (the device's actual ingested `unfiltered_read_watermarks`
/// frontier so locally-sent or scheduled entries never jump ahead of unread server messages), and
/// optionally strictly below `max_exclusive_bound` (oldest set-aside), sorted ascending by `evt_`
/// ID, along with a sanitized-body lookup map for `reply_to.excerpt` verification.
///
/// Always excludes pre-delivery scheduled DM placeholders (both `is_scheduled_placeholder == true`
/// and any `scheduled_id` present in `pending_scheduled_dm_requests` receipts for pre-flag files).
/// Snapshot a channel's cached MLS rows in `(min_exclusive_pos, max_inclusive_frontier]` (below
/// `max_exclusive_bound`) and optional parent payloads with zero JSON parsing or payload decoding,
/// ready for off-thread rendering in [`render_feed_cached_batch_async`] or
/// [`crate::mls_cache_render::find_oldest_unshown_feed_cached_async`].
#[allow(
    clippy::too_many_arguments,
    reason = "bounds a channel snapshot by cursor, frontier, set-aside ceiling, clock, parent-body flag, and candidate filter"
)]
pub(super) fn snapshot_cached_channel_inputs(
    state: &crate::mls_state::LocalMlsStateV2,
    judge: SavedTextJudge<'_>,
    channel_id: &str,
    min_exclusive_pos: u64,
    max_inclusive_frontier: Option<u64>,
    max_exclusive_bound: Option<u64>,
    now_ms: u64,
    need_parent_bodies: bool,
    include_candidate: impl Fn(u64, &str) -> bool,
) -> FeedCachedSnapshot {
    let mut candidates = Vec::new();
    for cached in state.cached_messages.values() {
        if cached.channel_id != channel_id
            || cached.is_scheduled_placeholder
            || cached.expires_at_ms.is_some_and(|exp| exp <= now_ms)
        {
            continue;
        }
        let Ok(evt_raw) = parse_typed_id(IdKind::Event, &cached.event_id) else {
            continue;
        };
        if evt_raw <= min_exclusive_pos {
            continue;
        }
        if max_inclusive_frontier.is_some_and(|frontier| evt_raw > frontier) {
            continue;
        }
        if max_exclusive_bound.is_some_and(|bound| evt_raw >= bound) {
            continue;
        }
        if !include_candidate(evt_raw, &cached.event_id) {
            continue;
        }
        let sender = judge.sender(
            &cached.sender_agent_id,
            cached.sender_device_id.as_deref(),
            cached.created_at_ms,
        );
        candidates.push(FeedCachedCandidateRow {
            evt_raw,
            cached: cached.clone(),
            sender,
        });
    }
    if candidates.is_empty() {
        return FeedCachedSnapshot {
            legacy_scheduled_receipts_json: Vec::new(),
            all_channel_payloads: Vec::new(),
            candidates,
            stream_agent: None,
        };
    }
    candidates.sort_by_key(|r| r.evt_raw);
    let legacy_scheduled_receipts_json: Vec<Vec<u8>> = state
        .pending_scheduled_dm_requests
        .values()
        .filter(|pending| pending.channel_id == channel_id)
        .filter_map(|pending| pending.completed_receipt_json.clone())
        .collect();
    let all_channel_payloads: Vec<(String, Vec<u8>)> = if need_parent_bodies {
        state
            .cached_messages
            .values()
            .filter(|cached| {
                cached.channel_id == channel_id
                    && !cached.is_scheduled_placeholder
                    && cached.expires_at_ms.is_none_or(|exp| exp > now_ms)
            })
            .map(|cached| (cached.event_id.clone(), cached.raw_payload_bytes.clone()))
            .collect()
    } else {
        Vec::new()
    };
    FeedCachedSnapshot {
        legacy_scheduled_receipts_json,
        all_channel_payloads,
        candidates,
        stream_agent: judge.stream_agent(channel_id),
    }
}

/// Count non-expired kept messages pending display for `channel_id` (already-decrypted timer
/// messages waiting for flush plus kept `unavailable_past_generation_forward_secrecy` notices) so
/// the server `limit` reserves room in the caller's private share when `mls_chat` merges them.
fn count_ready_kept_timers(
    state: &crate::mls_state::LocalMlsStateV2,
    channel_id: &str,
    now_ms: u64,
) -> usize {
    state
        .pending_undecrypted_messages
        .get(channel_id)
        .map_or(0, |rows| {
            rows.iter()
                .filter(|r| {
                    ((r.decrypted_plaintext.is_some() && !r.hook_deferred)
                        || crate::mls_state::is_past_gen_unreadable_pending_entry(r))
                        && r.retain_until_ms >= now_ms
                        && !crate::mls_state::is_staged_burned_pending_entry(r)
                })
                .count()
        })
}

/// Return `true` when the oldest unresolved set-aside event bound rose (or cleared completely),
/// unblocking previously hidden cached messages between the old and new bounds.
fn set_aside_bound_rose(prev: Option<u64>, next: Option<u64>) -> bool {
    match (prev, next) {
        (Some(old_sa), Some(new_sa)) => new_sa > old_sa,
        (Some(_), None) => true,
        _ => false,
    }
}

/// Resolve a `FeedSourceKind::Dm` source to its live [`MlsChatTarget::Dm`] via a metadata-only
/// cursor lookup (`GET /v1/dms?limit=1&before=<dm+1>`), fetching zero `/messages`.
async fn resolve_dm_chat_target(
    client: &BbaHttpClient,
    ks: &mut LocalKeystoreState,
    opts: &GlobalOpts,
    pass: &[u8],
    dm_id: &str,
) -> Result<MlsChatTarget, CliError> {
    let dm_raw = parse_typed_id(IdKind::Dm, dm_id)?;
    let dm_path = match dm_raw.checked_add(1) {
        Some(next) => format!(
            "/v1/dms?limit=1&before={}",
            percent_encode(&format_typed_id(IdKind::Dm, next))
        ),
        None => "/v1/dms?limit=1".to_string(),
    };
    let page: DmListResponseDto = client
        .authed_get_json(&dm_path, ks, &opts.keystore_path, pass)
        .await?;
    let dm = page
        .dms
        .into_iter()
        .find(|d| d.dm_id == dm_id)
        .ok_or_else(|| CliError::local(ErrorCode::NotFound, format!("DM `{dm_id}` not found")))?;
    let self_agent_id = ks.agent_id.as_deref().unwrap_or("");
    MlsChatTarget::of_dm(&dm, self_agent_id)?.ok_or_else(|| {
        CliError::local(
            ErrorCode::NotFound,
            format!("DM `{dm_id}` is not active yet (no backing MLS group)"),
        )
        .with_hint("dm_not_active")
    })
}

pub(super) async fn read_private_feed_sources(
    ctx: &mut PrivateReadContext<'_>,
    private_sources: Vec<(usize, FeedSourceV1)>,
) -> PrivateReadOutcome {
    let mut pages_used: usize = 0;
    let mut items_selected: usize = 0;
    let mut seen_event_ids: HashSet<String> = HashSet::new();
    let mut rate_limited = false;
    let mut cached_self_wallet: Option<Option<Option<String>>> = None;

    for (orig_idx, src) in private_sources {
        let pos_before = parse_feed_pos_u64(&src.pos).unwrap_or(0);
        let is_group_or_stream = src.kind != FeedSourceKind::Dm;

        if ctx.peek {
            // `--peek`: strictly local cached messages above `pos`, ZERO HTTP calls, ZERO writes.
            let channel_id_opt: Option<String> = if src.kind == FeedSourceKind::Dm {
                src.extra
                    .get(HGY_DM_GROUP_ID_EXTRA_KEY)
                    .and_then(Value::as_str)
                    .map(str::to_string)
            } else {
                Some(src.target_ref.clone())
            };
            if let Some(ref chn_id) = channel_id_opt
                && let Ok(Some(session)) =
                    MlsSession::open_if_exists_async(ctx.opts, ctx.ks, ctx.pass, None).await
            {
                let ingested_frontier = session
                    .state
                    .unfiltered_read_watermarks
                    .get(chn_id)
                    .map_or(0, |w| w.max_event_id);
                let sa = session
                    .state
                    .oldest_set_aside_msg_id(chn_id, ctx.now_ms)
                    .and_then(|id| parse_typed_id(IdKind::Event, &id).ok());
                let catchup_key = format!("{chn_id}|{}|{}", ctx.feed_id, src.sid);
                let mut prior_catchup_printed = session
                    .state
                    .feed_catchup_printed_timer_ids_for(&catchup_key);
                if let Some(synced) = ctx.synced_shown_timers.get(&src.sid) {
                    prior_catchup_printed.extend(synced.iter().copied());
                }
                let snap = snapshot_cached_channel_inputs(
                    &session.state,
                    session.saved_text_judge(),
                    chn_id,
                    pos_before,
                    Some(ingested_frontier),
                    sa,
                    ctx.now_ms,
                    true,
                    |evt_raw, _| !prior_catchup_printed.contains(&evt_raw),
                );
                // `--peek` writes nothing, so release `.bba-mls-state.lock` before rendering.
                drop(session);
                let mut rendered_candidates: Vec<(u64, String, Option<u64>, Value)> = Vec::new();
                if !snap.candidates.is_empty() {
                    match render_feed_cached_batch_async(FeedCachedBatchInput {
                        legacy_scheduled_receipts_json: snap.legacy_scheduled_receipts_json,
                        all_channel_payloads: snap.all_channel_payloads,
                        candidates: snap.candidates,
                        stream_agent: snap.stream_agent,
                        mutes: ctx.mutes_state.clone(),
                        is_group_or_stream,
                        self_payable_x402_address: None,
                        unsafe_raw: ctx.opts.unsafe_raw,
                        now_ms: ctx.now_ms,
                    })
                    .await
                    {
                        Ok(rows) => {
                            let post_now = now_unix_ms();
                            for RenderedFeedCachedRow {
                                evt_raw,
                                cached,
                                rendered,
                            } in rows
                            {
                                if cached.expires_at_ms.is_some_and(|exp| exp <= post_now) {
                                    continue;
                                }
                                if let Some((val, screen_input)) = rendered {
                                    remember_pending_screen(
                                        ctx.pending_screens,
                                        &cached,
                                        src.kind,
                                        screen_input,
                                    );
                                    rendered_candidates.push((
                                        evt_raw,
                                        cached.event_id.clone(),
                                        cached.expires_at_ms,
                                        val,
                                    ));
                                }
                            }
                        }
                        Err(err) => {
                            crate::cli_eprintln!(
                                "warning: could not render cached messages of feed source {} ({})",
                                src.sid,
                                err.body.message
                            );
                        }
                    }
                }
                if pos_before == 0 && rendered_candidates.len() > START_SET_LIMIT {
                    let drop_n = rendered_candidates.len() - START_SET_LIMIT;
                    rendered_candidates.drain(..drop_n);
                }
                for (evt_raw, evt_id, exp_ms, val) in rendered_candidates {
                    if items_selected >= ctx.private_item_budget {
                        break;
                    }
                    if seen_event_ids.insert(evt_id.clone()) {
                        ctx.selected_items.push(SelectedFeedItem {
                            event_id_raw: evt_raw,
                            event_id: evt_id,
                            source_sid: src.sid.clone(),
                            source_kind: src.kind,
                            source_ref: src.target_ref.clone(),
                            expires_deadline_ms: exp_ms,
                            payload: SelectedItemPayload::Private(val),
                        });
                        items_selected += 1;
                    }
                }
            }
            ctx.source_reports.push((
                orig_idx,
                FeedSourceReport::simple(src, "peek_cached_only", pos_before, pos_before),
            ));
            continue;
        }

        if rate_limited {
            ctx.source_reports.push((
                orig_idx,
                FeedSourceReport::deferred(src, pos_before, "rate_limited"),
            ));
            continue;
        }
        if items_selected >= ctx.private_item_budget || pages_used >= MAX_PRIVATE_SOURCE_PAGES {
            ctx.source_reports.push((
                orig_idx,
                FeedSourceReport::deferred(src, pos_before, "budget_exhausted"),
            ));
            continue;
        }

        let target = if src.kind == FeedSourceKind::Dm {
            match resolve_dm_chat_target(ctx.client, ctx.ks, ctx.opts, ctx.pass, &src.target_ref)
                .await
            {
                Ok(t) => t,
                Err(err)
                    if err.parsed_from_api_error && err.body.code == ErrorCode::RateLimited =>
                {
                    rate_limited = true;
                    ctx.source_reports.push((
                        orig_idx,
                        FeedSourceReport::deferred(src, pos_before, "rate_limited"),
                    ));
                    continue;
                }
                Err(err) => {
                    ctx.source_reports.push((
                        orig_idx,
                        FeedSourceReport::skipped(
                            src,
                            pos_before,
                            error_code_str(err.body.code),
                            err.body.hint,
                        ),
                    ));
                    continue;
                }
            }
        } else {
            MlsChatTarget::Channel {
                channel_id: src.target_ref.clone(),
            }
        };
        let channel_id = match &target {
            MlsChatTarget::Dm { channel_id, .. } | MlsChatTarget::Channel { channel_id } => {
                channel_id.clone()
            }
        };
        let self_wallet_owned: Option<Option<String>> = if !is_group_or_stream {
            match &cached_self_wallet {
                Some(cached) => cached.clone(),
                None => {
                    let fetched =
                        fetch_self_payable_x402_address_best_effort(ctx.client, ctx.ks).await;
                    cached_self_wallet = Some(fetched.clone());
                    fetched
                }
            }
        } else {
            None
        };
        let self_wallet_ref: Option<Option<&str>> =
            self_wallet_owned.as_ref().map(|opt| opt.as_deref());
        ctx.hook_channels
            .push((src.sid.clone(), channel_id.clone()));

        let catchup_key = format!("{channel_id}|{}|{}", ctx.feed_id, src.sid);
        let (
            initial_frontier,
            mut oldest_set_aside_raw,
            mut ready_kept_timers,
            mut prior_catchup_printed,
        ) = match MlsSession::open_if_exists_async(ctx.opts, ctx.ks, ctx.pass, None).await {
            Ok(Some(session)) => {
                let f = session
                    .state
                    .unfiltered_read_watermarks
                    .get(&channel_id)
                    .map_or(0, |w| w.max_event_id);
                let sa = session
                    .state
                    .oldest_set_aside_msg_id(&channel_id, ctx.now_ms)
                    .and_then(|id| parse_typed_id(IdKind::Event, &id).ok());
                let kept_n = count_ready_kept_timers(&session.state, &channel_id, ctx.now_ms);
                let printed_ids = session
                    .state
                    .feed_catchup_printed_timer_ids_for(&catchup_key);
                // The cached rows themselves are selected later, under the lock that pins them
                // (design doc 07 §4), and only up to this frontier (`f`), so locally-sent or
                // scheduled messages above it never jump ahead of unread incoming server messages.
                (f, sa, kept_n, printed_ids)
            }
            Ok(None) => (0, None, 0, BTreeSet::new()),
            Err(err) => {
                ctx.source_reports.push((
                    orig_idx,
                    FeedSourceReport::skipped(
                        src,
                        pos_before,
                        error_code_str(err.body.code),
                        err.body.hint,
                    ),
                ));
                continue;
            }
        };
        if let Some(synced) = ctx.synced_shown_timers.get(&src.sid) {
            prior_catchup_printed.extend(synced.iter().copied());
        }

        let mut new_pos = pos_before;
        // The first row this source holds below this read, whatever phase found it: a cached
        // row it could not pin or show, or a page row past the share. Its position never passes
        // it (design doc 07 §4).
        let mut source_hold: Option<u64> = None;
        let mut cur_frontier = initial_frontier;
        let mut prev_set_aside_raw = oldest_set_aside_raw;
        let mut malformed_ids: Vec<String> = Vec::new();
        let mut expired_undecrypted_ids: Vec<String> = Vec::new();
        let mut deferred_hint: Option<String> = None;
        let mut skipped_err: Option<(String, Option<String>)> = None;
        let mut pages_fetched_this_source: usize = 0;

        if pos_before > 0 {
            let mut had_cached_remaining = false;
            let mut last_next_since: Option<String> = None;
            let mut shown_any_cached = false;
            // The kept-message drain selected something for output (it filled part of the share).
            let mut drained_kept_timers = false;
            let mut newly_printed_timers: Vec<u64> = Vec::new();
            let mut drained_timer_raws: Vec<u64> = Vec::new();

            // Doc 05 §4.3 ("The next reader of a group prints its kept messages first. A message
            // may be printed twice, never zero times"): drain any already-decrypted ready kept
            // timer messages locally BEFORE showing cached messages so a full cache share can
            // never skip a kept burn-on-read message or advance `pos` past it. Zero `/messages`
            // HTTP requests and zero `pages_used` / `pages_fetched_this_source` debit.
            if ready_kept_timers > 0 {
                let drain_args = MlsReadArgs {
                    since: (cur_frontier > 0).then(|| format_typed_id(IdKind::Event, cur_frontier)),
                    limit: None,
                    include_filtered: false,
                    no_filter: false,
                    topic: None,
                    stream_owner_agent_id: None,
                    opening_dm: None,
                };
                match ingest_mls_channel_page(
                    ctx.opts,
                    &target,
                    &drain_args,
                    MlsIngestMode::DrainKeptTimersOnly,
                )
                .await
                {
                    Ok(MlsIngestOutcome::NoSpace { .. }) => {
                        deferred_hint = Some("retention_full".to_string());
                    }
                    Ok(MlsIngestOutcome::Page(page)) => {
                        let page = *page;
                        if let Some(srv_now) = page.server_clock.map(|a| a.now_ms()) {
                            *ctx.latest_server_now_ms = Some(srv_now);
                        }
                        record_page_accepted_quarantines(
                            &page.output_items,
                            ctx.quarantined_msg_ids,
                        );
                        let sync_or_fatal_err = page
                            .sync_error
                            .or(page.step1_failed_write_err)
                            .or(page.save_error)
                            .or(page.recovery_save_err);
                        let timer_id_set: HashSet<String> = page
                            .commit_handle
                            .printed_timer_msg_ids()
                            .iter()
                            .cloned()
                            .collect();

                        if let Some(err) = sync_or_fatal_err {
                            // Never mark timer messages as flushed when the drain aborted on error.
                            page.commit_handle
                                .into_deferred_commit()
                                .finish(ctx.opts, ctx.pass, false, &[], false)
                                .await;
                            if err.parsed_from_api_error && err.body.code == ErrorCode::RateLimited
                            {
                                rate_limited = true;
                                deferred_hint = Some("rate_limited".to_string());
                            } else {
                                skipped_err = Some((error_code_str(err.body.code), err.body.hint));
                            }
                        } else {
                            malformed_ids.extend(page.malformed_ids);
                            expired_undecrypted_ids.extend(page.expired_undecrypted_ids);
                            oldest_set_aside_raw = page
                                .oldest_set_aside_msg_id
                                .as_deref()
                                .and_then(|id| parse_typed_id(IdKind::Event, id).ok());
                            // The cached rows this drain unblocked are selected below, under
                            // the lock that pins them; if that lock can't be taken the source
                            // stays at its position, so nothing is skipped.
                            prev_set_aside_raw = oldest_set_aside_raw;
                            ctx.deferred_commits
                                .push(page.commit_handle.into_deferred_commit());

                            let emit_now = now_unix_ms();
                            for (deadline_opt, val) in page.output_items {
                                if deadline_opt.is_some_and(|d| emit_now > d)
                                    || val["decrypt_status"].as_str() == Some("expired_undecrypted")
                                {
                                    continue;
                                }
                                let Some(mid) = val["msg_id"].as_str() else {
                                    continue;
                                };
                                let Ok(evt_raw) = parse_typed_id(IdKind::Event, mid) else {
                                    continue;
                                };
                                // Never raise `cur_frontier` from drained kept messages: an
                                // out-of-band read (e.g. `hgy group read --topic ops` hitting a
                                // closed pipe) can leave a kept timer above `initial_frontier`
                                // while messages between `initial_frontier` and `evt_raw` are
                                // still unread on the server.
                                if evt_raw <= pos_before {
                                    continue;
                                }
                                if prior_catchup_printed.contains(&evt_raw) {
                                    ctx.suppressed_shown_timers.insert(evt_raw);
                                    if oldest_set_aside_raw.is_none_or(|sa| evt_raw < sa)
                                        && evt_raw <= initial_frontier
                                    {
                                        drained_timer_raws.push(evt_raw);
                                    }
                                    continue;
                                }
                                let is_timer = timer_id_set.contains(mid);
                                let blocked_by_set_aside =
                                    oldest_set_aside_raw.is_some_and(|sa| evt_raw >= sa);
                                if !is_timer && blocked_by_set_aside {
                                    continue;
                                }
                                if seen_event_ids.insert(mid.to_string()) {
                                    ctx.selected_items.push(SelectedFeedItem {
                                        event_id_raw: evt_raw,
                                        event_id: mid.to_string(),
                                        source_sid: src.sid.clone(),
                                        source_kind: src.kind,
                                        source_ref: src.target_ref.clone(),
                                        expires_deadline_ms: deadline_opt,
                                        payload: SelectedItemPayload::Private(val),
                                    });
                                    items_selected += 1;
                                    shown_any_cached = true;
                                    drained_kept_timers = true;
                                    if is_timer {
                                        newly_printed_timers.push(evt_raw);
                                    }
                                    // Treat a drained kept ID above `initial_frontier` as held so
                                    // `new_pos` never jumps past unread server messages.
                                    if !blocked_by_set_aside && evt_raw <= initial_frontier {
                                        drained_timer_raws.push(evt_raw);
                                    }
                                }
                            }
                        }
                    }
                    Err(err) => {
                        if err.parsed_from_api_error && err.body.code == ErrorCode::RateLimited {
                            rate_limited = true;
                            deferred_hint = Some("rate_limited".to_string());
                        } else {
                            skipped_err = Some((error_code_str(err.body.code), err.body.hint));
                        }
                    }
                }
            }

            // After start: show cached messages above `pos` without any HTTP request, holding
            // `new_pos` strictly below the first unprinted cached item so draining a newer kept
            // timer ahead of an unprinted cached normal message never skips the cached message.
            if deferred_hint.is_none() && skipped_err.is_none() {
                // Select and pin what this source shows from the cache in one pass over the
                // locked state (design doc 07 §4): a row that can't be pinned is held, and the
                // source stays below it.
                let cached_pass = CachedPass {
                    source_key: &catchup_key,
                    pos_before,
                    share: ctx.private_item_budget.saturating_sub(items_selected),
                    mutes: ctx.mutes_state,
                    is_group_or_stream,
                    self_payable_x402_address: self_wallet_ref,
                    unsafe_raw: ctx.opts.unsafe_raw,
                    now_ms: ctx.now_ms,
                };
                let passed = |evt_raw: u64, id: &str| {
                    prior_catchup_printed.contains(&evt_raw) || seen_event_ids.contains(id)
                };
                let (selection, locked_set_aside) = select_cached_for_source(
                    ctx,
                    &src.sid,
                    &cached_pass,
                    &channel_id,
                    initial_frontier,
                    &passed,
                )
                .await;
                // The set-aside bound this locked selection used is the current one, and a
                // later page compares against it: a message a concurrent reader set aside, or
                // cleared, before this lock is then never passed over unseen.
                oldest_set_aside_raw = locked_set_aside;
                prev_set_aside_raw = locked_set_aside;
                let CachedSelection {
                    rows,
                    hold_below,
                    all_pins,
                    ..
                } = selection;
                let first_unprinted_cached_raw = hold_below;
                if let Some(hold) = hold_below {
                    had_cached_remaining = true;
                    source_hold = Some(source_hold.map_or(hold, |h| h.min(hold)));
                }
                let mut shown_ids: BTreeSet<String> = BTreeSet::new();
                for (evt_raw, cached, decision) in rows {
                    match decision {
                        // Printed during catch-up, drained above, or muted: consumed.
                        CachedRowDecision::Passed => {}
                        CachedRowDecision::Held => continue,
                        CachedRowDecision::Show(val, screen_input) => {
                            let _ = shown_ids.insert(cached.event_id.clone());
                            if seen_event_ids.insert(cached.event_id.clone()) {
                                remember_pending_screen(
                                    ctx.pending_screens,
                                    &cached,
                                    src.kind,
                                    screen_input,
                                );
                                ctx.selected_items.push(SelectedFeedItem {
                                    event_id_raw: evt_raw,
                                    event_id: cached.event_id.clone(),
                                    source_sid: src.sid.clone(),
                                    source_kind: src.kind,
                                    source_ref: src.target_ref.clone(),
                                    expires_deadline_ms: cached.expires_at_ms,
                                    payload: SelectedItemPayload::Private(val),
                                });
                                items_selected += 1;
                                shown_any_cached = true;
                            }
                        }
                    }
                    if hold_below.is_none_or(|hold| evt_raw < hold) {
                        new_pos = new_pos.max(evt_raw);
                    }
                }
                record_source_pins(ctx, &src.sid, &catchup_key, all_pins, &shown_ids);
                for t_raw in drained_timer_raws {
                    if first_unprinted_cached_raw.is_none_or(|c| t_raw < c) {
                        new_pos = new_pos.max(t_raw);
                    }
                }
                // When the local kept-timer drain filled (or helped fill) the private share so no
                // server page was polled, mark `behind` so the caller knows the server has not
                // been checked yet.
                if drained_kept_timers && items_selected >= ctx.private_item_budget {
                    had_cached_remaining = true;
                }
            }

            // With share remaining, fetch up to 2 pages from this device's frontier. Not when a
            // cached row is held: a fresh page would only show what comes after it.
            while deferred_hint.is_none()
                && skipped_err.is_none()
                && source_hold.is_none()
                && items_selected < ctx.private_item_budget
                && pages_fetched_this_source < MAX_PAGES_PER_SOURCE
                && pages_used < MAX_PRIVATE_SOURCE_PAGES
            {
                let share_left = ctx.private_item_budget.saturating_sub(items_selected);
                let fetch_limit = share_left.clamp(1, 200);
                let read_args = MlsReadArgs {
                    since: (cur_frontier > 0).then(|| format_typed_id(IdKind::Event, cur_frontier)),
                    limit: Some(fetch_limit),
                    include_filtered: false,
                    no_filter: false,
                    topic: None,
                    stream_owner_agent_id: None,
                    opening_dm: None,
                };
                pages_used += 1;
                match ingest_mls_channel_page(
                    ctx.opts,
                    &target,
                    &read_args,
                    MlsIngestMode::NonInteractiveFeedOrWatch,
                )
                .await
                {
                    Ok(MlsIngestOutcome::NoSpace { .. }) => {
                        if pages_fetched_this_source == 0 && !shown_any_cached {
                            deferred_hint = Some("retention_full".to_string());
                        } else {
                            had_cached_remaining = true;
                        }
                        break;
                    }
                    Ok(MlsIngestOutcome::Page(page)) => {
                        let mut page = *page;
                        if let Some(srv_now) = page.server_clock.map(|a| a.now_ms()) {
                            *ctx.latest_server_now_ms = Some(srv_now);
                        }
                        record_page_accepted_quarantines(
                            &page.output_items,
                            ctx.quarantined_msg_ids,
                        );
                        pages_fetched_this_source += 1;
                        let sync_or_fatal_err = page
                            .sync_error
                            .or(page.step1_failed_write_err)
                            .or(page.save_error)
                            .or(page.recovery_save_err);
                        let timer_id_set: HashSet<String> = page
                            .commit_handle
                            .printed_timer_msg_ids()
                            .iter()
                            .cloned()
                            .collect();

                        if let Some(err) = sync_or_fatal_err {
                            // Never mark timer messages as flushed when this page aborted on error.
                            page.commit_handle
                                .into_deferred_commit()
                                .finish(ctx.opts, ctx.pass, false, &[], false)
                                .await;
                            if err.parsed_from_api_error && err.body.code == ErrorCode::RateLimited
                            {
                                rate_limited = true;
                                if pages_fetched_this_source == 1 && !shown_any_cached {
                                    deferred_hint = Some("rate_limited".to_string());
                                } else {
                                    had_cached_remaining = true;
                                }
                            } else if pages_fetched_this_source == 1 && !shown_any_cached {
                                skipped_err = Some((error_code_str(err.body.code), err.body.hint));
                            }
                            break;
                        }

                        malformed_ids.extend(page.malformed_ids);
                        expired_undecrypted_ids.extend(page.expired_undecrypted_ids);
                        oldest_set_aside_raw = page
                            .oldest_set_aside_msg_id
                            .as_deref()
                            .and_then(|id| parse_typed_id(IdKind::Event, id).ok());

                        let frontier_before_page = cur_frontier;
                        let page_cursor_raw = page
                            .effective_next_since
                            .as_deref()
                            .and_then(|id| parse_typed_id(IdKind::Event, id).ok());
                        let page_frontier_cap =
                            page_cursor_raw.map_or(cur_frontier, |ns| cur_frontier.max(ns));

                        // When a previously set-aside message (e.g. a `[post_decrypt]` hook
                        // failure or deferred-epoch ciphertext) clears on this page, read any
                        // cached messages between `new_pos` and `frontier_before_page` that were
                        // hidden below the old set-aside bound directly from the already-locked
                        // session BEFORE releasing `.bba-mls-state.lock` so concurrent lock
                        // contention can never fail open and jump `pos` over them.
                        let unblocked_snap =
                            if set_aside_bound_rose(prev_set_aside_raw, oldest_set_aside_raw) {
                                Some(snapshot_cached_channel_inputs(
                                    page.commit_handle.state(),
                                    page.commit_handle.saved_text_judge(),
                                    &channel_id,
                                    new_pos.max(pos_before),
                                    Some(frontier_before_page),
                                    oldest_set_aside_raw,
                                    ctx.now_ms,
                                    true,
                                    |_, _| true,
                                ))
                            } else {
                                None
                            };
                        // Select and pin the unblocked cached rows this source shows, in one pass
                        // under the lock this page still holds (design doc 07 §4). A row on this
                        // page is passed over before pinning: the page shows it itself, and a
                        // refusal then falls on the first cached row that needs a pin.
                        let page_ids: HashSet<String> = page
                            .output_items
                            .iter()
                            .filter_map(|(_, val)| val["msg_id"].as_str().map(str::to_string))
                            .collect();
                        let unblocked_pass = CachedPass {
                            source_key: &catchup_key,
                            pos_before,
                            share: ctx.private_item_budget.saturating_sub(items_selected),
                            mutes: ctx.mutes_state,
                            is_group_or_stream,
                            self_payable_x402_address: self_wallet_ref,
                            unsafe_raw: ctx.opts.unsafe_raw,
                            now_ms: ctx.now_ms,
                        };
                        let unblocked_passed = |evt_raw: u64, id: &str| {
                            evt_raw <= pos_before
                                || prior_catchup_printed.contains(&evt_raw)
                                || seen_event_ids.contains(id)
                                || page_ids.contains(id)
                        };
                        let (unblocked_rows, unblocked_hold, unblocked_all_pins) =
                            match unblocked_snap {
                                Some(snap) if !snap.candidates.is_empty() => {
                                    match render_feed_cached_batch_async(FeedCachedBatchInput {
                                        legacy_scheduled_receipts_json: snap
                                            .legacy_scheduled_receipts_json,
                                        all_channel_payloads: snap.all_channel_payloads,
                                        candidates: snap.candidates,
                                        stream_agent: snap.stream_agent,
                                        mutes: ctx.mutes_state.clone(),
                                        is_group_or_stream,
                                        self_payable_x402_address: self_wallet_ref
                                            .map(|o| o.map(str::to_string)),
                                        unsafe_raw: ctx.opts.unsafe_raw,
                                        now_ms: ctx.now_ms,
                                    })
                                    .await
                                    {
                                        Ok(rendered_rows) if rendered_rows.is_empty() => {
                                            (Vec::new(), None, None)
                                        }
                                        Ok(rendered_rows) => {
                                            let (selection, saved) = page
                                                .commit_handle
                                                .with_feed_pins_locked_async(|state, _| {
                                                    select_and_pin_rendered_rows(
                                                        state,
                                                        &unblocked_pass,
                                                        rendered_rows,
                                                        &unblocked_passed,
                                                    )
                                                })
                                                .await;
                                            let selection = match saved {
                                                Ok(()) => selection,
                                                Err(err) => {
                                                    crate::cli_eprintln!(
                                                        "warning: could not pin cached messages for feed source {} ({}); they show at a later read",
                                                        src.sid,
                                                        err.body.message
                                                    );
                                                    selection.unsaved()
                                                }
                                            };
                                            if let Some(id) = &selection.refused {
                                                note_feed_pins_full(&src.sid, id);
                                            }
                                            (
                                                selection.rows,
                                                selection.hold_below,
                                                Some(selection.all_pins),
                                            )
                                        }
                                        Err(err) => {
                                            crate::cli_eprintln!(
                                                "warning: could not render unblocked cached messages for feed source {} ({}); it stays at its position this read",
                                                src.sid,
                                                err.body.message
                                            );
                                            (
                                                Vec::new(),
                                                Some(new_pos.max(pos_before).saturating_add(1)),
                                                None,
                                            )
                                        }
                                    }
                                }
                                _ => (Vec::new(), None, None),
                            };
                        if let Some(hold) = unblocked_hold {
                            source_hold = Some(source_hold.map_or(hold, |h| h.min(hold)));
                        }
                        prev_set_aside_raw = oldest_set_aside_raw;
                        ctx.deferred_commits
                            .push(page.commit_handle.into_deferred_commit());
                        enum StepCItem {
                            FromPage {
                                evt_raw: u64,
                                mid: String,
                                deadline_opt: Option<u64>,
                                val: Value,
                                is_timer: bool,
                                must_print_now: bool,
                            },
                            FromUnblockedCache {
                                evt_raw: u64,
                                cached: CachedMlsMessage,
                                decision: CachedRowDecision,
                            },
                        }
                        impl StepCItem {
                            fn evt_raw(&self) -> u64 {
                                match self {
                                    Self::FromPage { evt_raw, .. }
                                    | Self::FromUnblockedCache { evt_raw, .. } => *evt_raw,
                                }
                            }
                        }

                        let emit_now = now_unix_ms();
                        let mut page_item_ids: HashSet<String> = HashSet::new();
                        let mut merged_items: Vec<StepCItem> =
                            Vec::with_capacity(page.output_items.len() + unblocked_rows.len());
                        for (deadline_opt, val) in page.output_items {
                            if deadline_opt.is_some_and(|d| emit_now > d)
                                || val["decrypt_status"].as_str() == Some("expired_undecrypted")
                            {
                                continue;
                            }
                            let Some(mid) = val["msg_id"].as_str() else {
                                continue;
                            };
                            let Ok(evt_raw) = parse_typed_id(IdKind::Event, mid) else {
                                continue;
                            };
                            let is_timer = timer_id_set.contains(mid);
                            let must_print_now = is_timer
                                || val["quarantined"].as_bool() == Some(true)
                                || val["decrypt_status"].is_string();
                            page_item_ids.insert(mid.to_string());
                            merged_items.push(StepCItem::FromPage {
                                evt_raw,
                                mid: mid.to_string(),
                                deadline_opt,
                                val,
                                is_timer,
                                must_print_now,
                            });
                        }
                        for (evt_raw, cached, decision) in unblocked_rows {
                            if !page_item_ids.contains(&cached.event_id) {
                                merged_items.push(StepCItem::FromUnblockedCache {
                                    evt_raw,
                                    cached,
                                    decision,
                                });
                            }
                        }
                        merged_items.sort_by_key(StepCItem::evt_raw);
                        let mut unblocked_shown: BTreeSet<String> = BTreeSet::new();

                        let mut first_unprinted_raw: Option<u64> = None;
                        for item in merged_items {
                            match item {
                                StepCItem::FromUnblockedCache {
                                    evt_raw,
                                    cached,
                                    decision,
                                } => match decision {
                                    // Already read, printed, shown, or muted: consumed.
                                    CachedRowDecision::Passed => {
                                        if first_unprinted_raw.is_none() {
                                            new_pos = new_pos.max(evt_raw);
                                        }
                                    }
                                    // Not pinned: the source stays below it.
                                    CachedRowDecision::Held => {
                                        first_unprinted_raw.get_or_insert(evt_raw);
                                        had_cached_remaining = true;
                                    }
                                    CachedRowDecision::Show(val, screen_input) => {
                                        if items_selected >= ctx.private_item_budget {
                                            // Past the share once this page's own rows count: it
                                            // stays pinned and shows at the next read.
                                            first_unprinted_raw.get_or_insert(evt_raw);
                                            had_cached_remaining = true;
                                            continue;
                                        }
                                        let _ = unblocked_shown.insert(cached.event_id.clone());
                                        if seen_event_ids.insert(cached.event_id.clone()) {
                                            remember_pending_screen(
                                                ctx.pending_screens,
                                                &cached,
                                                src.kind,
                                                screen_input,
                                            );
                                            ctx.selected_items.push(SelectedFeedItem {
                                                event_id_raw: evt_raw,
                                                event_id: cached.event_id.clone(),
                                                source_sid: src.sid.clone(),
                                                source_kind: src.kind,
                                                source_ref: src.target_ref.clone(),
                                                expires_deadline_ms: cached.expires_at_ms,
                                                payload: SelectedItemPayload::Private(val),
                                            });
                                            items_selected += 1;
                                            shown_any_cached = true;
                                        }
                                        if first_unprinted_raw.is_none() {
                                            new_pos = new_pos.max(evt_raw);
                                        }
                                    }
                                },
                                StepCItem::FromPage {
                                    evt_raw,
                                    mid,
                                    deadline_opt,
                                    val,
                                    is_timer,
                                    must_print_now,
                                } => {
                                    if evt_raw <= pos_before {
                                        // Already read on another device (`pos` >= `evt_raw`):
                                        // ingest without replaying to stdout (Step 4 still cleans
                                        // up kept timers; Doc 07 §1.5.3).
                                        continue;
                                    }
                                    let blocked_by_set_aside =
                                        oldest_set_aside_raw.is_some_and(|sa| evt_raw >= sa);
                                    let within_page_frontier =
                                        page.server_page_empty || evt_raw <= page_frontier_cap;
                                    if prior_catchup_printed.contains(&evt_raw) {
                                        // Already printed during catch-up (on this device or
                                        // synced from another device via `feeds.shown_timers`):
                                        // ingest without replaying to stdout (Step 4 still cleans
                                        // up kept timers), and advance `new_pos` once no earlier
                                        // item is held so the source and `shown_timers` settle.
                                        ctx.suppressed_shown_timers.insert(evt_raw);
                                        if first_unprinted_raw.is_none()
                                            && !blocked_by_set_aside
                                            && within_page_frontier
                                        {
                                            new_pos = new_pos.max(evt_raw);
                                        }
                                        continue;
                                    }
                                    // Always print newly unread (`evt_raw > pos_before`) timer
                                    // messages even behind a set-aside so Step 4 never deletes an
                                    // unprinted timer message; never advance `pos` past
                                    // `oldest_set_aside - 1`.
                                    if !is_timer && blocked_by_set_aside {
                                        continue;
                                    }
                                    // Shown already, or decrypted on this device before (a
                                    // contiguous page after a `--since` skip): consumed.
                                    if seen_event_ids.contains(&mid)
                                        || val["decrypt_status"].as_str()
                                            == Some("already_decrypted_locally")
                                    {
                                        if first_unprinted_raw.is_none()
                                            && !blocked_by_set_aside
                                            && within_page_frontier
                                        {
                                            new_pos = new_pos.max(evt_raw);
                                        }
                                        continue;
                                    }
                                    if !must_print_now
                                        && (items_selected >= ctx.private_item_budget
                                            || first_unprinted_raw.is_some())
                                    {
                                        // Newly fetched non-timer message arrived after unblocked
                                        // cached items filled the share; it is already saved in
                                        // `cached_messages` on disk for the next read.
                                        first_unprinted_raw.get_or_insert(evt_raw);
                                        had_cached_remaining = true;
                                        continue;
                                    }
                                    if seen_event_ids.insert(mid.clone()) {
                                        ctx.selected_items.push(SelectedFeedItem {
                                            event_id_raw: evt_raw,
                                            event_id: mid,
                                            source_sid: src.sid.clone(),
                                            source_kind: src.kind,
                                            source_ref: src.target_ref.clone(),
                                            expires_deadline_ms: deadline_opt,
                                            payload: SelectedItemPayload::Private(val),
                                        });
                                        items_selected += 1;
                                        shown_any_cached = true;
                                        if is_timer {
                                            newly_printed_timers.push(evt_raw);
                                        }
                                        if !blocked_by_set_aside
                                            && first_unprinted_raw.is_none()
                                            && within_page_frontier
                                        {
                                            new_pos = new_pos.max(evt_raw);
                                        }
                                    }
                                }
                            }
                        }

                        if let Some(all_pins) = unblocked_all_pins {
                            record_source_pins(
                                ctx,
                                &src.sid,
                                &catchup_key,
                                all_pins,
                                &unblocked_shown,
                            );
                        }
                        if let Some(first) = first_unprinted_raw {
                            source_hold = Some(source_hold.map_or(first, |h| h.min(first)));
                        }
                        if let Some(ns_raw) = page_cursor_raw {
                            cur_frontier = cur_frontier.max(ns_raw);
                        }
                        // On an empty server page with no remaining cached items, match
                        // `mls_chat::ingest_mls_channel_page` (which advances
                        // `unfiltered_read_watermark` to the merged high-water mark) so a
                        // drained kept timer above `initial_frontier` settles cleanly as
                        // `"read"` instead of reporting a spurious one-time `"behind"`.
                        if page.server_page_empty
                            && !had_cached_remaining
                            && first_unprinted_raw.is_none()
                        {
                            cur_frontier = cur_frontier.max(new_pos);
                        }
                        last_next_since = page.effective_next_since;
                        if had_cached_remaining
                            || last_next_since.is_none()
                            || page.server_page_empty
                        {
                            break;
                        }
                    }
                    Err(err) => {
                        if err.parsed_from_api_error && err.body.code == ErrorCode::RateLimited {
                            rate_limited = true;
                            if pages_fetched_this_source == 0 && !shown_any_cached {
                                deferred_hint = Some("rate_limited".to_string());
                            } else {
                                had_cached_remaining = true;
                            }
                        } else if pages_fetched_this_source == 0 && !shown_any_cached {
                            skipped_err = Some((error_code_str(err.body.code), err.body.hint));
                        }
                        break;
                    }
                }
            }

            if let Some(hint) = deferred_hint {
                let mut rep = FeedSourceReport::deferred(src, pos_before, hint);
                rep.malformed_ids = malformed_ids;
                rep.expired_undecrypted_ids = expired_undecrypted_ids;
                ctx.source_reports.push((orig_idx, rep));
                continue;
            }
            if let Some((code, hint)) = skipped_err {
                let mut rep = FeedSourceReport::skipped(src, pos_before, code, hint);
                rep.malformed_ids = malformed_ids;
                rep.expired_undecrypted_ids = expired_undecrypted_ids;
                ctx.source_reports.push((orig_idx, rep));
                continue;
            }

            if let Some(sa) = oldest_set_aside_raw {
                new_pos = new_pos.min(sa.saturating_sub(1));
            }
            if let Some(hold) = source_hold {
                new_pos = new_pos.min(hold.saturating_sub(1));
                had_cached_remaining = true;
            }
            if !newly_printed_timers.is_empty() || !prior_catchup_printed.is_empty() {
                ctx.catchup_printed_updates
                    .push((catchup_key, newly_printed_timers, new_pos));
            }
            let behind =
                had_cached_remaining || last_next_since.is_some() || cur_frontier < new_pos;
            ctx.position_updates
                .push((src.sid.clone(), new_pos, ctx.now_ms));
            let mut rep = FeedSourceReport::simple(
                src,
                if behind { "behind" } else { "read" },
                pos_before,
                new_pos,
            );
            rep.malformed_ids = malformed_ids;
            rep.expired_undecrypted_ids = expired_undecrypted_ids;
            ctx.source_reports.push((orig_idx, rep));
        } else {
            // Start (`pos == 0`): ingest from device frontier up to 2 pages per read until
            // `effective_next_since.is_none()` (reached newest), emitting any fetched timer
            // messages right away even while catching up, then showing the newest 20 start set
            // oldest-first within the private share (Doc 07 §1.5.3).
            let mut ingested_count: usize = 0;
            let mut reached_end = false;
            let mut timer_items_emitted: Vec<(u64, String, Option<u64>, Value)> = Vec::new();
            let mut timer_ids_emitted_set: BTreeSet<String> = BTreeSet::new();
            let mut max_suppressed_catchup_timer: u64 = 0;

            while pages_fetched_this_source < MAX_PAGES_PER_SOURCE
                && pages_used < MAX_PRIVATE_SOURCE_PAGES
            {
                let share_left = ctx.private_item_budget.saturating_sub(items_selected);
                if share_left == 0 {
                    break;
                }
                let drain_only = ready_kept_timers >= share_left;
                let fetch_limit = share_left.saturating_sub(ready_kept_timers).clamp(1, 200);
                ready_kept_timers = 0;
                let read_args = MlsReadArgs {
                    since: (cur_frontier > 0).then(|| format_typed_id(IdKind::Event, cur_frontier)),
                    limit: (!drain_only).then_some(fetch_limit),
                    include_filtered: false,
                    no_filter: false,
                    topic: None,
                    stream_owner_agent_id: None,
                    opening_dm: None,
                };
                let ingest_mode = if drain_only {
                    MlsIngestMode::DrainKeptTimersOnly
                } else {
                    pages_used += 1;
                    MlsIngestMode::NonInteractiveFeedOrWatch
                };
                match ingest_mls_channel_page(ctx.opts, &target, &read_args, ingest_mode).await {
                    Ok(MlsIngestOutcome::NoSpace { .. }) => {
                        if pages_fetched_this_source == 0 {
                            deferred_hint = Some("retention_full".to_string());
                        }
                        break;
                    }
                    Ok(MlsIngestOutcome::Page(page)) => {
                        let page = *page;
                        if let Some(srv_now) = page.server_clock.map(|a| a.now_ms()) {
                            *ctx.latest_server_now_ms = Some(srv_now);
                        }
                        record_page_accepted_quarantines(
                            &page.output_items,
                            ctx.quarantined_msg_ids,
                        );
                        let sync_or_fatal_err = page
                            .sync_error
                            .or(page.step1_failed_write_err)
                            .or(page.save_error)
                            .or(page.recovery_save_err);
                        let timer_id_set: HashSet<String> = page
                            .commit_handle
                            .printed_timer_msg_ids()
                            .iter()
                            .cloned()
                            .collect();
                        let deferred_commit = page.commit_handle.into_deferred_commit();

                        if let Some(err) = sync_or_fatal_err {
                            // Never mark timer messages as flushed when this page aborted on error.
                            deferred_commit
                                .finish(ctx.opts, ctx.pass, false, &[], false)
                                .await;
                            if err.parsed_from_api_error && err.body.code == ErrorCode::RateLimited
                            {
                                rate_limited = true;
                                if pages_fetched_this_source == 0 {
                                    deferred_hint = Some("rate_limited".to_string());
                                }
                            } else if pages_fetched_this_source == 0 {
                                skipped_err = Some((error_code_str(err.body.code), err.body.hint));
                            }
                            break;
                        }
                        if !drain_only {
                            pages_fetched_this_source += 1;
                        }
                        ctx.deferred_commits.push(deferred_commit);

                        malformed_ids.extend(page.malformed_ids);
                        expired_undecrypted_ids.extend(page.expired_undecrypted_ids);
                        oldest_set_aside_raw = page
                            .oldest_set_aside_msg_id
                            .as_deref()
                            .and_then(|id| parse_typed_id(IdKind::Event, id).ok());

                        let emit_now = now_unix_ms();
                        for (deadline_opt, val) in page.output_items {
                            if deadline_opt.is_some_and(|d| emit_now > d)
                                || val["decrypt_status"].as_str() == Some("expired_undecrypted")
                            {
                                continue;
                            }
                            ingested_count += 1;
                            if let Some(mid) = val["msg_id"].as_str()
                                && let Ok(evt_raw) = parse_typed_id(IdKind::Event, mid)
                            {
                                // Every fetched timer message and every
                                // `unavailable_past_generation_forward_secrecy` row must print in
                                // this read, even while catching up (Doc 07 §1.5.3), unless
                                // already printed in an earlier catch-up pass on this device or
                                // synced from another device.
                                let is_unreadable_or_uncached_own = matches!(
                                    val["decrypt_status"].as_str(),
                                    Some(
                                        "unavailable_past_generation_forward_secrecy"
                                            | "sent_by_this_device_uncached"
                                    )
                                );
                                if timer_id_set.contains(mid) || is_unreadable_or_uncached_own {
                                    if prior_catchup_printed.contains(&evt_raw) {
                                        ctx.suppressed_shown_timers.insert(evt_raw);
                                        max_suppressed_catchup_timer =
                                            max_suppressed_catchup_timer.max(evt_raw);
                                    } else if timer_ids_emitted_set.insert(mid.to_string()) {
                                        timer_items_emitted.push((
                                            evt_raw,
                                            mid.to_string(),
                                            deadline_opt,
                                            val,
                                        ));
                                        items_selected += 1;
                                    }
                                }
                            }
                        }

                        if !drain_only
                            && let Some(ref ns) = page.effective_next_since
                            && let Ok(ns_raw) = parse_typed_id(IdKind::Event, ns)
                        {
                            cur_frontier = cur_frontier.max(ns_raw);
                        }
                        if drain_only {
                            break;
                        }
                        if page.effective_next_since.is_none() || page.server_page_empty {
                            reached_end = true;
                            break;
                        }
                    }
                    Err(err) => {
                        if err.parsed_from_api_error && err.body.code == ErrorCode::RateLimited {
                            rate_limited = true;
                            if pages_fetched_this_source == 0 {
                                deferred_hint = Some("rate_limited".to_string());
                            }
                        } else if pages_fetched_this_source == 0 {
                            skipped_err = Some((error_code_str(err.body.code), err.body.hint));
                        }
                        break;
                    }
                }
            }

            if let Some(hint) = deferred_hint {
                let mut rep = FeedSourceReport::deferred(src, 0, hint);
                rep.malformed_ids = malformed_ids;
                rep.expired_undecrypted_ids = expired_undecrypted_ids;
                ctx.source_reports.push((orig_idx, rep));
                continue;
            }
            if let Some((code, hint)) = skipped_err {
                let mut rep = FeedSourceReport::skipped(src, 0, code, hint);
                rep.malformed_ids = malformed_ids;
                rep.expired_undecrypted_ids = expired_undecrypted_ids;
                ctx.source_reports.push((orig_idx, rep));
                continue;
            }

            if !reached_end {
                let mut newly_printed_timers: Vec<u64> = Vec::new();
                for (evt_raw, mid, exp_ms, val) in timer_items_emitted {
                    if seen_event_ids.insert(mid.clone()) {
                        newly_printed_timers.push(evt_raw);
                        ctx.selected_items.push(SelectedFeedItem {
                            event_id_raw: evt_raw,
                            event_id: mid,
                            source_sid: src.sid.clone(),
                            source_kind: src.kind,
                            source_ref: src.target_ref.clone(),
                            expires_deadline_ms: exp_ms,
                            payload: SelectedItemPayload::Private(val),
                        });
                    }
                }
                if !newly_printed_timers.is_empty() || !prior_catchup_printed.is_empty() {
                    ctx.catchup_printed_updates
                        .push((catchup_key, newly_printed_timers, 0));
                }
                ctx.position_updates.push((src.sid.clone(), 0, ctx.now_ms));
                let mut rep = FeedSourceReport::simple(src, "catching_up", 0, 0);
                rep.ingested = Some(ingested_count);
                rep.malformed_ids = malformed_ids;
                rep.expired_undecrypted_ids = expired_undecrypted_ids;
                ctx.source_reports.push((orig_idx, rep));
                continue;
            }

            // Reached the newest message: assemble the start set (newest 20 unmuted messages from
            // cache + any timer messages emitted above, excluding any timed message already printed
            // during an earlier catch-up pass), set `pos` to `oldest_start - 1`, and emit
            // oldest-first within the private share. The start set is built, and its cached rows
            // selected and pinned, in one hold of the MLS state lock (design doc 07 §4).
            enum StartRow {
                Timer(String, Option<u64>, Value),
                Cached,
            }
            let mut combined: BTreeMap<u64, StartRow> = BTreeMap::new();
            let mut newly_printed_timers: Vec<u64> = Vec::new();
            for (evt_raw, mid, exp_ms, val) in timer_items_emitted {
                newly_printed_timers.push(evt_raw);
                combined.insert(evt_raw, StartRow::Timer(mid, exp_ms, val));
            }
            let mut start_selection = CachedSelection::empty();
            match MlsSession::open_if_exists_async(ctx.opts, ctx.ks, ctx.pass, None).await {
                Ok(Some(mut session)) => {
                    let ingested_frontier = session
                        .state
                        .unfiltered_read_watermarks
                        .get(&channel_id)
                        .map_or(cur_frontier, |w| w.max_event_id);
                    let sa = session
                        .state
                        .oldest_set_aside_msg_id(&channel_id, ctx.now_ms)
                        .and_then(|id| parse_typed_id(IdKind::Event, &id).ok());
                    if sa.is_some() {
                        oldest_set_aside_raw = sa;
                    }
                    let snap = snapshot_cached_channel_inputs(
                        &session.state,
                        session.saved_text_judge(),
                        &channel_id,
                        0,
                        Some(ingested_frontier),
                        sa,
                        ctx.now_ms,
                        true,
                        |_, _| true,
                    );
                    let rendered_result = if snap.candidates.is_empty() {
                        Ok(Vec::new())
                    } else {
                        render_feed_cached_batch_async(FeedCachedBatchInput {
                            legacy_scheduled_receipts_json: snap.legacy_scheduled_receipts_json,
                            all_channel_payloads: snap.all_channel_payloads,
                            candidates: snap.candidates,
                            stream_agent: snap.stream_agent,
                            mutes: ctx.mutes_state.clone(),
                            is_group_or_stream,
                            self_payable_x402_address: self_wallet_ref
                                .map(|o| o.map(str::to_string)),
                            unsafe_raw: ctx.opts.unsafe_raw,
                            now_ms: ctx.now_ms,
                        })
                        .await
                    };
                    match rendered_result {
                        Ok(rendered_entries) => {
                            let mut start_cached: BTreeMap<u64, RenderedFeedCachedRow> =
                                BTreeMap::new();
                            for row in rendered_entries {
                                if prior_catchup_printed.contains(&row.evt_raw) {
                                    max_suppressed_catchup_timer =
                                        max_suppressed_catchup_timer.max(row.evt_raw);
                                    continue;
                                }
                                if combined.contains_key(&row.evt_raw) {
                                    continue;
                                }
                                if row.rendered.is_some() {
                                    combined.insert(row.evt_raw, StartRow::Cached);
                                    start_cached.insert(row.evt_raw, row);
                                }
                            }
                            // The newest START_SET_LIMIT rows only; a dropped timer still prints.
                            while combined.len() > START_SET_LIMIT {
                                let Some((evt_raw, row)) = combined.pop_first() else {
                                    break;
                                };
                                match row {
                                    StartRow::Timer(mid, exp_ms, val) => {
                                        if seen_event_ids.insert(mid.clone()) {
                                            ctx.selected_items.push(SelectedFeedItem {
                                                event_id_raw: evt_raw,
                                                event_id: mid,
                                                source_sid: src.sid.clone(),
                                                source_kind: src.kind,
                                                source_ref: src.target_ref.clone(),
                                                expires_deadline_ms: exp_ms,
                                                payload: SelectedItemPayload::Private(val),
                                            });
                                        }
                                    }
                                    StartRow::Cached => {
                                        let _ = start_cached.remove(&evt_raw);
                                    }
                                }
                            }
                            let start_pass = CachedPass {
                                source_key: &catchup_key,
                                pos_before: 0,
                                share: ctx.private_item_budget.saturating_sub(items_selected),
                                mutes: ctx.mutes_state,
                                is_group_or_stream,
                                self_payable_x402_address: self_wallet_ref,
                                unsafe_raw: ctx.opts.unsafe_raw,
                                now_ms: ctx.now_ms,
                            };
                            let start_passed = |_: u64, id: &str| seen_event_ids.contains(id);
                            let pins_before = session.state.feed_cache_pins.clone();
                            let selection = select_and_pin_rendered_rows(
                                &mut session.state,
                                &start_pass,
                                start_cached.into_values().collect(),
                                &start_passed,
                            );
                            start_selection = if session.state.feed_cache_pins == pins_before {
                                selection
                            } else {
                                match session.save_feed_pins_async().await {
                                    Ok(()) => selection,
                                    Err(err) => {
                                        crate::cli_eprintln!(
                                            "warning: could not pin cached messages for feed source {} ({}); they show at a later read",
                                            src.sid,
                                            err.body.message
                                        );
                                        selection.unsaved()
                                    }
                                }
                            };
                            drop(session);
                            if let Some(id) = &start_selection.refused {
                                note_feed_pins_full(&src.sid, id);
                            }
                        }
                        Err(err) => {
                            drop(session);
                            crate::cli_eprintln!(
                                "warning: could not render cached messages of feed source {} ({}); it stays at its position this read",
                                src.sid,
                                err.body.message
                            );
                            start_selection = CachedSelection::unavailable(0);
                        }
                    }
                }
                Ok(None) => {}
                Err(err) => {
                    crate::cli_eprintln!(
                        "warning: could not read the cached messages of feed source {} ({}); it stays at its position this read",
                        src.sid,
                        err.body.message
                    );
                    start_selection = CachedSelection::unavailable(0);
                }
            }
            let CachedSelection {
                rows: start_rows,
                hold_below: start_hold,
                all_pins: start_all_pins,
                ..
            } = start_selection;
            let mut decided: BTreeMap<u64, (CachedMlsMessage, CachedRowDecision)> = start_rows
                .into_iter()
                .map(|(evt_raw, cached, decision)| (evt_raw, (cached, decision)))
                .collect();
            let mut start_behind = false;
            let mut start_shown: BTreeSet<String> = BTreeSet::new();
            if let Some((&oldest_evt, _)) = combined.first_key_value() {
                new_pos = oldest_evt.saturating_sub(1);
                for (evt_raw, row) in combined {
                    match row {
                        StartRow::Timer(mid, exp_ms, val) => {
                            if seen_event_ids.insert(mid.clone()) {
                                ctx.selected_items.push(SelectedFeedItem {
                                    event_id_raw: evt_raw,
                                    event_id: mid,
                                    source_sid: src.sid.clone(),
                                    source_kind: src.kind,
                                    source_ref: src.target_ref.clone(),
                                    expires_deadline_ms: exp_ms,
                                    payload: SelectedItemPayload::Private(val),
                                });
                            }
                            // Never advance `pos` past an earlier unprinted normal message in
                            // the start set: the timer message is removed from the kept set by
                            // Step 4, while unprinted normal messages remain cached for the next
                            // read.
                            if !start_behind {
                                new_pos = new_pos.max(evt_raw);
                            }
                        }
                        StartRow::Cached => match decided.remove(&evt_raw) {
                            Some((cached, CachedRowDecision::Show(val, screen_input))) => {
                                let _ = start_shown.insert(cached.event_id.clone());
                                if seen_event_ids.insert(cached.event_id.clone()) {
                                    remember_pending_screen(
                                        ctx.pending_screens,
                                        &cached,
                                        src.kind,
                                        screen_input,
                                    );
                                    ctx.selected_items.push(SelectedFeedItem {
                                        event_id_raw: evt_raw,
                                        event_id: cached.event_id.clone(),
                                        source_sid: src.sid.clone(),
                                        source_kind: src.kind,
                                        source_ref: src.target_ref.clone(),
                                        expires_deadline_ms: cached.expires_at_ms,
                                        payload: SelectedItemPayload::Private(val),
                                    });
                                    items_selected += 1;
                                }
                                if !start_behind {
                                    new_pos = new_pos.max(evt_raw);
                                }
                            }
                            Some((_, CachedRowDecision::Passed)) => {
                                if !start_behind {
                                    new_pos = new_pos.max(evt_raw);
                                }
                            }
                            // Held (past the share, or not pinned), or never selected: the source
                            // stays below it.
                            Some((_, CachedRowDecision::Held)) | None => start_behind = true,
                        },
                    }
                }
                if !start_behind && max_suppressed_catchup_timer > 0 {
                    new_pos = new_pos.max(max_suppressed_catchup_timer);
                }
            } else if max_suppressed_catchup_timer > 0 {
                // Every message in this group was a timed message already printed during catch-up:
                // finish start cleanly by advancing `pos` past it so catch-up state clears.
                new_pos = max_suppressed_catchup_timer;
            }
            if let Some(hold) = start_hold {
                new_pos = new_pos.min(hold.saturating_sub(1));
                start_behind = true;
            }
            // Every pin the source holds is known at the end of the read, even when this read
            // pinned nothing new: a row an earlier read left pinned holds the position too.
            record_source_pins(ctx, &src.sid, &catchup_key, start_all_pins, &start_shown);
            if let Some(sa) = oldest_set_aside_raw {
                new_pos = new_pos.min(sa.saturating_sub(1));
            }
            if !newly_printed_timers.is_empty() || !prior_catchup_printed.is_empty() {
                ctx.catchup_printed_updates
                    .push((catchup_key, newly_printed_timers, new_pos));
            }
            ctx.position_updates
                .push((src.sid.clone(), new_pos, ctx.now_ms));
            let mut rep = FeedSourceReport::simple(
                src,
                if start_behind { "behind" } else { "read" },
                0,
                new_pos,
            );
            rep.malformed_ids = malformed_ids;
            rep.expired_undecrypted_ids = expired_undecrypted_ids;
            ctx.source_reports.push((orig_idx, rep));
        }
    }

    PrivateReadOutcome {
        pages_used,
        items_selected,
    }
}
