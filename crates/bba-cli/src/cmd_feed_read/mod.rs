//! `hgy feed read <name>` implementation (`CMY-18`, Design Doc 07 §1.5):
//!
//! Merges private (`group`, `dm`) and public (`community`, `board`, `list`, `agent`) sources from
//! a named feed in the encrypted `feeds` personal-state slot under strict fairness, two-share
//! output/page budgets, and crash/broken-pipe safety:
//! - Two-share budgets: private sources share at most `R = limit / 2` items and `32` pages;
//!   public sources receive at least `P = limit - R` items and the remaining `64 - private_pages`
//!   pages (at least `32`).
//! - Within each share, sources are ordered by `read_at` ascending (oldest first); `deferred`
//!   sources keep their old `pos` and `read_at` so they run first next time.
//! - Private sources run first through the single shared decrypt step
//!   ([`crate::mls_chat::ingest_mls_channel_page`] in [`crate::mls_chat::MlsIngestMode::NonInteractiveFeedOrWatch`]);
//!   `--peek` reads cached local messages only with zero network fetches and zero slot writes.
//! - Public sources run accountlessly via `GET /v1/posts?scope=...&sort=new` (retrying with owner
//!   Bearer auth strictly for private `list` sources), deduplicating by `post_id` and filtering
//!   exclusively by `muted_accounts`, `muted_tags`, and `muted_keywords` (ignoring
//!   `muted_sources`, `silent_sources`, and Quality Filter).
//! - All selected items are sorted by `event_id` oldest-first and flushed to stdout BEFORE
//!   completing MLS Step 4 (dropping printed timer messages from the kept set) and committing one
//!   batched [`FeedMutationOp::UpdatePositions`] CAS update to `/v1/state/feeds`. On broken pipe,
//!   Step 4 is skipped and zero positions are saved.

mod private;

use crate::CliResultExt as _;
use crate::CmdArgRef::*;
use crate::client::CliError;
use crate::cmd_doctor::ResolvedCommandGlobals;
use crate::cmd_feed_resolve::{
    FEEDS_SLOT, commit_feed_mutation_after_pre_send, fetch_feeds_doc, map_named_feeds_err,
    validate_feed_name_arg,
};
use crate::cmd_following::{agent_is_muted, post_matches_keyword_or_tag_mute};
use crate::cmd_posts::{
    PostsCursorArg, PostsQueryParams, build_posts_query_path, frame_post_page_item, parse_read_tier,
};
use crate::cmd_social::screen_outbound_arg;
use crate::ctx::Ctx;
use crate::hooks_runtime::{enforce_pre_send_hook, now_unix_ms};
use crate::keystore::LocalKeystoreState;
use crate::mls_chat::DeferredMlsReadCommit;
use crate::personal_state_slot::fetch_slot_to_filter_without_no_filter;
use crate::text_fence::{PeerFieldLabel, TextOutputBuilder};
use crate::{GlobalOpts, bad_input, next_str, parse_read_mode, unexpected_arg_err};
use bba_proto::{
    DEFAULT_FEED_READ_LIMIT, ErrorCode, FeedMutationOp, FeedSourceKind, FeedSourceV1, IdKind,
    NamedFeedsError, PostPageDto, PostPageItemDto, format_typed_id, parse_feed_pos_u64,
    parse_typed_id,
};
use private::{PrivateReadContext, read_private_feed_sources};
use serde::Serialize;
use serde_json::{Value, json};
use std::collections::{HashMap, HashSet};
use std::io::Write as _;

const MAX_TOTAL_SOURCE_PAGES: usize = 64;
pub(super) const MAX_PRIVATE_SOURCE_PAGES: usize = 32;
pub(super) const MAX_PAGES_PER_SOURCE: usize = 2;
pub(super) const START_SET_LIMIT: usize = 20;

/// Per-source outcome reported at the end of `hgy feed read` (Design Doc 07 §1.5.4).
#[derive(Debug, Clone, Serialize)]
pub(super) struct FeedSourceReport {
    pub(super) sid: String,
    pub(super) kind: String,
    #[serde(rename = "ref")]
    pub(super) target_ref: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) label: Option<String>,
    pub(super) status: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) hint: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) error_code: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) ingested: Option<usize>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub(super) malformed_ids: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub(super) expired_undecrypted_ids: Vec<String>,
    pub(super) pos_before: String,
    pub(super) pos_after: String,
    /// A group source's private name from this device's cache (design doc 16 §3.3); `None` for
    /// every other kind. Printed as `Name:` under the source's line, and as `name` and
    /// `name_status` in `--json`.
    #[serde(skip)]
    pub(super) group_name: Option<crate::group_name::GroupNameStatus>,
}

impl FeedSourceReport {
    pub(super) fn simple(
        src: FeedSourceV1,
        status: &'static str,
        pos_before: u64,
        pos_after: u64,
    ) -> Self {
        Self {
            sid: src.sid,
            kind: src.kind.as_str().to_string(),
            target_ref: src.target_ref,
            label: src.label,
            status,
            hint: None,
            error_code: None,
            ingested: None,
            malformed_ids: Vec::new(),
            expired_undecrypted_ids: Vec::new(),
            pos_before: pos_before.to_string(),
            pos_after: pos_after.to_string(),
            group_name: None,
        }
    }

    pub(super) fn deferred(src: FeedSourceV1, pos: u64, hint: impl Into<String>) -> Self {
        let mut r = Self::simple(src, "deferred", pos, pos);
        r.hint = Some(hint.into());
        r
    }

    pub(super) fn skipped(
        src: FeedSourceV1,
        pos: u64,
        error_code: String,
        hint: Option<String>,
    ) -> Self {
        let mut r = Self::simple(src, "skipped", pos, pos);
        r.error_code = Some(error_code);
        r.hint = hint;
        r
    }
}

/// One selected output entry from either a public or private source, ordered by `event_id_raw`.
pub(super) struct SelectedFeedItem {
    pub(super) event_id_raw: u64,
    pub(super) event_id: String,
    pub(super) source_sid: String,
    pub(super) source_kind: FeedSourceKind,
    pub(super) source_ref: String,
    /// Optional local wall-clock expiry deadline (Unix ms) for short-lived private messages,
    /// re-checked immediately before combined stdout emission (`mls_chat.rs:3321-3326`).
    pub(super) expires_deadline_ms: Option<u64>,
    pub(super) payload: SelectedItemPayload,
}

/// A private message rendered from the local cache, still to be screened by `[post_decrypt]`
/// if it is selected for output.
pub(super) struct PendingDisplayScreen {
    pub(super) channel_id: String,
    pub(super) lane: &'static str,
    pub(super) input: crate::mls_chat::DisplayScreenInput,
}

/// A selected item from the local cache whose `[post_decrypt]` hook failed or could not run.
/// It printed as a quarantine notice, so its source's saved position stays below it, and it
/// stays pinned in the message cache for the next read to screen again.
pub(super) struct FailedCachedScreen {
    pub(super) source_sid: String,
    pub(super) event_id_raw: u64,
    pub(super) event_id: String,
}

/// One feed source's pins in the message cache this read (design doc 07 §4): every cached
/// message it selected was pinned under the MLS state lock before it was selected, so no
/// ingestion on the device can evict it before it is shown.
pub(super) struct FeedSourcePins {
    pub(super) sid: String,
    /// `"{channel_id}|{feed_id}|{sid}"`.
    pub(super) source_key: String,
    /// Every message the source has pinned after this read's pinning, earlier reads' included.
    pub(super) all: std::collections::BTreeSet<String>,
    /// The pinned messages this read showed: released once the output is flushed, unless their
    /// `[post_decrypt]` screen failed.
    pub(super) selected: std::collections::BTreeSet<String>,
}

/// Run `[post_decrypt]` once on every selected private item rendered from the local cache, as
/// `hgy group read` and `dm read` do at display: a quarantine (or a hook that fails, or can't
/// run) replaces the item's text with the quarantine notice and marks it `quarantined`, and a
/// hook that fails or can't run also marks it `hook_deferred`, as for a fresh item. Items from
/// a fresh page were screened when they were rendered and have no pending entry. Returns the
/// items whose hook failed or could not run, so their sources' positions are held below them.
async fn screen_selected_cached_items(
    opts: &GlobalOpts,
    selected_items: &mut [SelectedFeedItem],
    pending_screens: &mut HashMap<String, PendingDisplayScreen>,
) -> Vec<FailedCachedScreen> {
    let mut failed = Vec::new();
    if pending_screens.is_empty() {
        return failed;
    }
    let post_decrypt_cfg =
        crate::hooks_runtime::load_hooks_config_for_opts_inner_async(opts, false)
            .await
            .map(|opt| opt.and_then(|c| c.post_decrypt));
    for item in selected_items.iter_mut() {
        let SelectedItemPayload::Private(val) = &mut item.payload else {
            continue;
        };
        let Some(pending) = pending_screens.remove(&item.event_id) else {
            continue;
        };
        let screen = match &post_decrypt_cfg {
            Ok(cfg) => crate::mls_chat::screen_for_display(
                cfg.as_ref(),
                &item.event_id,
                pending.lane,
                &pending.channel_id,
                Some(&pending.input),
            )
            .await
            .ok(),
            Err(_) => None,
        };
        let (notice, hook_failed) = match screen {
            Some(screen) => (screen.quarantine_body, screen.hook_failed),
            None => (
                Some(hook_could_not_run_notice(
                    &pending.channel_id,
                    &item.event_id,
                )),
                true,
            ),
        };
        if hook_failed {
            failed.push(FailedCachedScreen {
                source_sid: item.source_sid.clone(),
                event_id_raw: item.event_id_raw,
                event_id: item.event_id.clone(),
            });
        }
        if let Some(notice) = notice
            && let Some(obj) = val.as_object_mut()
        {
            crate::mls_chat::apply_quarantine_to_message_json(obj, notice);
            if hook_failed {
                obj.insert("hook_deferred".into(), Value::Bool(true));
            }
        }
    }
    failed
}

/// Per source, the earliest message of this read whose display-time hook failed.
fn earliest_failed_screens(failed: &[FailedCachedScreen]) -> HashMap<String, u64> {
    let mut earliest: HashMap<String, u64> = HashMap::new();
    for f in failed {
        earliest
            .entry(f.source_sid.clone())
            .and_modify(|raw| *raw = (*raw).min(f.event_id_raw))
            .or_insert(f.event_id_raw);
    }
    earliest
}

/// Per source, the earliest message a failed `[post_decrypt]` hook holds it below (doc 05 §4.3,
/// design doc 07 §4): a cached message whose screen failed this read (it stays pinned in the
/// message cache and is screened again next read), and a group whose oldest set-aside message is
/// a fresh one whose hook failed (kept in the kept set as `hook_deferred`).
async fn hook_failure_holds(
    opts: &GlobalOpts,
    ks: &LocalKeystoreState,
    pass: &[u8],
    failed: &[FailedCachedScreen],
    hook_channels: &[(String, String)],
    now_ms: u64,
) -> HashMap<String, u64> {
    let mut earliest = earliest_failed_screens(failed);
    if hook_channels.is_empty() {
        return earliest;
    }
    let Ok(Some(session)) =
        crate::mls_sync::MlsSession::open_if_exists_async(opts, ks, pass, None).await
    else {
        return earliest;
    };
    for (sid, channel_id) in hook_channels {
        if let Some((msg_id, true)) = session.state.oldest_set_aside(channel_id, now_ms)
            && let Ok(raw) = parse_typed_id(IdKind::Event, &msg_id)
        {
            earliest
                .entry(sid.clone())
                .and_modify(|r| *r = (*r).min(raw))
                .or_insert(raw);
        }
    }
    earliest
}

/// Hold each source's saved position (and catch-up settled position) below the earliest message it
/// still has pinned once this read is shown: a pin it selected and showed with a passing screen —
/// or one already shown via `synced_shown_timers` / `local_printed_by_source` — is released after
/// the flush, while every other pin (a failed screen, or one an earlier read left unshown) stays.
/// A source held this way that would report `read` reports `behind`.
fn hold_positions_below_pins(
    feed_pins: &[FeedSourcePins],
    failed: &[FailedCachedScreen],
    synced_shown_timers: &HashMap<String, std::collections::BTreeSet<u64>>,
    local_printed_by_source: &HashMap<String, std::collections::BTreeSet<u64>>,
    position_updates: &mut [(String, u64, u64)],
    source_reports: &mut [(usize, FeedSourceReport)],
    catchup_printed_updates: &mut [(String, Vec<u64>, u64)],
) {
    let failed_ids: std::collections::HashSet<&str> =
        failed.iter().map(|f| f.event_id.as_str()).collect();
    for pins in feed_pins {
        let synced = synced_shown_timers.get(&pins.sid);
        let local_printed = local_printed_by_source.get(&pins.source_key);
        let Some(earliest) = pins
            .all
            .iter()
            .filter(|id| !pins.selected.contains(*id) || failed_ids.contains(id.as_str()))
            .filter_map(|id| parse_typed_id(IdKind::Event, id).ok())
            .filter(|raw| {
                !synced.is_some_and(|set| set.contains(raw))
                    && !local_printed.is_some_and(|set| set.contains(raw))
            })
            .min()
        else {
            continue;
        };
        let Some((_, new_pos, _)) = position_updates
            .iter_mut()
            .find(|(sid, _, _)| *sid == pins.sid)
        else {
            continue;
        };
        let report = source_reports
            .iter_mut()
            .map(|(_, rep)| rep)
            .find(|rep| rep.sid == pins.sid);
        let pos_before = report
            .as_ref()
            .and_then(|rep| rep.pos_before.parse::<u64>().ok())
            .unwrap_or(0);
        if earliest <= pos_before || earliest.saturating_sub(1) >= *new_pos {
            continue;
        }
        let cap = earliest.saturating_sub(1);
        *new_pos = cap;
        if let Some(rep) = report {
            if rep.status == "read" {
                rep.status = "behind";
            }
            rep.pos_after = new_pos.to_string();
        }
        for (catchup_key, _, settled_pos) in catchup_printed_updates.iter_mut() {
            if *catchup_key == pins.source_key && *settled_pos > cap {
                *settled_pos = cap;
            }
        }
    }
}

/// What the pre-save cap knows about this read besides its pins: what it emitted, whose screens
/// failed, its sources' positions before it, and how it renders a cached message.
struct ReadRecord<'a> {
    failed: &'a [FailedCachedScreen],
    emitted_event_ids: &'a HashSet<u64>,
    synced_shown_timers: &'a HashMap<String, std::collections::BTreeSet<u64>>,
    reports: &'a [FeedSourceReport],
    mutes: &'a bba_proto::PersonalMutesStateV1,
    unsafe_raw: bool,
    now_ms: u64,
}

impl ReadRecord<'_> {
    /// Whether the source is a non-DM group/stream source (`kind != "dm"`).
    fn is_group_or_stream(&self, sid: &str) -> bool {
        self.reports
            .iter()
            .find(|rep| rep.sid == sid)
            .is_none_or(|rep| rep.kind != "dm")
    }

    /// The source's saved position before this read.
    fn pos_before(&self, sid: &str) -> u64 {
        self.reports
            .iter()
            .find(|rep| rep.sid == sid)
            .and_then(|rep| rep.pos_before.parse::<u64>().ok())
            .unwrap_or(0)
    }

    /// Whether this read emitted `id` with a passing `[post_decrypt]` screen.
    fn shown(&self, id: &str) -> bool {
        !self.failed.iter().any(|f| f.event_id == id)
            && parse_typed_id(IdKind::Event, id)
                .is_ok_and(|raw| self.emitted_event_ids.contains(&raw))
    }

    /// Whether `id` was already shown on another device and synced via `feeds.shown_timers`.
    fn is_synced_shown_timer(&self, sid: &str, id: &str) -> bool {
        parse_typed_id(IdKind::Event, id).is_ok_and(|raw| {
            self.synced_shown_timers
                .get(sid)
                .is_some_and(|set| set.contains(&raw))
        })
    }
}

/// The one place a private source's position is capped before it is saved (design doc 07 §4).
/// After the output flushed, and before the catch-up tracking and the positions are saved, in
/// one hold of the MLS state lock:
/// 1. release the pin of every message this read emitted with a passing screen, whichever path
///    showed it: the cache, a page, or the kept-timer drain;
/// 2. hold each source below the oldest pin it still has above its old position, another read's
///    included: a message not shown yet, or one whose screen failed;
/// 3. for a source past its start, hold it below the oldest cached message in its range this read
///    neither emitted nor consumed (printed during catch-up, or muted): whatever raced the read's
///    selection, the position never passes a message nobody showed.
///
/// A message this read emitted is shown even when its pin can't be released: the position passes
/// it, and the source's next read drops every pin at or below its position. When the state can't
/// be opened, step 2 uses this read's own record of its pins and step 3 is skipped.
///
/// The promise is at least once for every row a committed read covered. A start read's older
/// rows follow the start-set rule instead: two concurrent first reads can pick different start
/// sets, and when the older set's pin lands after the newer read's hold here and its screen then
/// fails, the newer read's position wins the max-merge and that older row is never shown.
async fn release_and_cap_private_positions(
    opts: &GlobalOpts,
    ks: &LocalKeystoreState,
    pass: &[u8],
    feed_pins: &[FeedSourcePins],
    read: &ReadRecord<'_>,
    position_updates: &mut [(String, u64, u64)],
    catchup_printed_updates: &mut [(String, Vec<u64>, u64)],
) {
    let mut session = match crate::mls_sync::MlsSession::open_if_exists_async(opts, ks, pass, None)
        .await
    {
        Ok(Some(session)) => session,
        Ok(None) => return,
        Err(err) => {
            crate::cli_eprintln!(
                "warning: could not release this read's feed pins ({}); the next read of each source releases them",
                err.body.message
            );
            let caps: Vec<(&FeedSourcePins, Option<u64>)> = feed_pins
                .iter()
                .map(|pins| {
                    let unshown = pins
                        .all
                        .iter()
                        .filter(|id| !read.shown(id) && !read.is_synced_shown_timer(&pins.sid, id));
                    (
                        pins,
                        oldest_event_above(unshown, read.pos_before(&pins.sid)),
                    )
                })
                .collect();
            apply_position_caps(&caps, position_updates, catchup_printed_updates);
            return;
        }
    };
    let mut changed = false;
    for pins in feed_pins {
        let local_printed = session
            .state
            .feed_catchup_printed_timer_ids_for(&pins.source_key);
        let shown: Vec<String> = session
            .state
            .feed_pins_for(&pins.source_key)
            .into_iter()
            .filter(|id| {
                read.shown(id)
                    || read.is_synced_shown_timer(&pins.sid, id)
                    || parse_typed_id(IdKind::Event, id)
                        .is_ok_and(|raw| local_printed.contains(&raw))
            })
            .collect();
        if !shown.is_empty() {
            changed |= session.state.release_feed_pins(&pins.source_key, &shown);
        }
    }
    if changed {
        let save_res = session.save_feed_pins_async().await;
        if let Err(err) = save_res {
            crate::cli_eprintln!(
                "warning: could not release this read's feed pins ({}); the next read of each source releases them",
                err.body.message
            );
        }
    }
    let mut per_source_caps: Vec<(&FeedSourcePins, Option<u64>, Option<u64>)> =
        Vec::with_capacity(feed_pins.len());
    let mut unshown_inputs: Vec<crate::mls_cache_render::OldestUnshownFeedSourceInput> = Vec::new();
    for pins in feed_pins {
        let pos_before = read.pos_before(&pins.sid);
        let left = session.state.feed_pins_for(&pins.source_key);
        let pinned = oldest_event_above(left.iter(), pos_before);
        let new_pos = position_updates
            .iter()
            .find(|(sid, _, _)| *sid == pins.sid)
            .map_or(pos_before, |(_, pos, _)| *pos);
        let mut fallback_oldest_candidate_raw: Option<u64> = None;
        if pos_before > 0
            && new_pos > pos_before
            && let Some(channel_id) = pins.source_key.split('|').next()
        {
            let mut printed = session
                .state
                .feed_catchup_printed_timer_ids_for(&pins.source_key);
            if let Some(synced) = read.synced_shown_timers.get(&pins.sid) {
                printed.extend(synced.iter().copied());
            }
            let snap = private::snapshot_cached_channel_inputs(
                &session.state,
                session.saved_text_judge(),
                channel_id,
                pos_before,
                Some(new_pos),
                None,
                read.now_ms,
                false,
                |raw, _| !read.emitted_event_ids.contains(&raw) && !printed.contains(&raw),
            );
            fallback_oldest_candidate_raw = snap.candidates.first().map(|row| row.evt_raw);
            if !snap.candidates.is_empty() {
                unshown_inputs.push(crate::mls_cache_render::OldestUnshownFeedSourceInput {
                    sid: pins.sid.clone(),
                    legacy_scheduled_receipts_json: snap.legacy_scheduled_receipts_json,
                    candidates: snap.candidates,
                    stream_agent: snap.stream_agent,
                    is_group_or_stream: read.is_group_or_stream(&pins.sid),
                });
            }
        }
        per_source_caps.push((pins, pinned, fallback_oldest_candidate_raw));
    }
    drop(session);

    let worker_res = crate::mls_cache_render::find_oldest_unshown_feed_cached_async(
        unshown_inputs,
        read.mutes.clone(),
        read.unsafe_raw,
        read.now_ms,
    )
    .await;
    if let Err(ref err) = worker_res {
        crate::cli_eprintln!(
            "warning: could not inspect remaining cached messages for feed position cap ({}); holding affected sources below their oldest unread cached row",
            err.body.message
        );
    }
    let caps: Vec<(&FeedSourcePins, Option<u64>)> = per_source_caps
        .into_iter()
        .map(|(pins, pinned, fallback_raw)| {
            let cap = crate::mls_cache_render::resolve_oldest_unshown_cap(
                pinned,
                worker_res
                    .as_ref()
                    .map(|map| map.get(&pins.sid).copied().flatten()),
                fallback_raw,
            );
            (pins, cap)
        })
        .collect();
    apply_position_caps(&caps, position_updates, catchup_printed_updates);
}

/// The oldest of `ids` (event IDs) above `pos`.
fn oldest_event_above<'a>(ids: impl Iterator<Item = &'a String>, pos: u64) -> Option<u64> {
    ids.filter_map(|id| parse_typed_id(IdKind::Event, id).ok())
        .filter(|raw| *raw > pos)
        .min()
}

/// Hold each source's position (and its catch-up settled position) below its cap, and say so on
/// stderr when that lowers the position the read reported.
fn apply_position_caps(
    caps: &[(&FeedSourcePins, Option<u64>)],
    position_updates: &mut [(String, u64, u64)],
    catchup_printed_updates: &mut [(String, Vec<u64>, u64)],
) {
    for (pins, oldest) in caps {
        let Some(oldest) = *oldest else {
            continue;
        };
        let cap = oldest.saturating_sub(1);
        if let Some((_, new_pos, _)) = position_updates
            .iter_mut()
            .find(|(sid, _, _)| *sid == pins.sid)
            && *new_pos > cap
        {
            *new_pos = cap;
            crate::cli_eprintln!(
                "note: feed source {} stays below {}: that cached message isn't shown yet, and shows at a later read",
                pins.source_key.split('|').next().unwrap_or(&pins.sid),
                format_typed_id(IdKind::Event, oldest)
            );
        }
        for (key, _, settled) in catchup_printed_updates.iter_mut() {
            if *key == pins.source_key && *settled > cap {
                *settled = cap;
            }
        }
    }
}

/// Hold each source's saved position below the earliest message a failed hook holds it at
/// (`earliest`, per source), so a later read shows it once the hook works, and report that
/// source as `held` with the hint `hook_failed`. Items are shown at least once: later items of
/// that source may print again. A message at or below the source's position before this read
/// was already read (on another device) and holds nothing. (A timed message printed during
/// catch-up was screened when it was rendered, so the catch-up printed set only needs its
/// settled position lowered.)
fn hold_positions_below_hook_failures(
    earliest: &HashMap<String, u64>,
    position_updates: &mut [(String, u64, u64)],
    source_reports: &mut [(usize, FeedSourceReport)],
    catchup_printed_updates: &mut [(String, Vec<u64>, u64)],
) {
    for (sid, new_pos, _) in position_updates.iter_mut() {
        let Some(&raw) = earliest.get(sid.as_str()) else {
            continue;
        };
        let report = source_reports
            .iter_mut()
            .map(|(_, rep)| rep)
            .find(|rep| rep.sid == *sid);
        let pos_before = report
            .as_ref()
            .and_then(|rep| rep.pos_before.parse::<u64>().ok())
            .unwrap_or(0);
        if raw <= pos_before {
            continue;
        }
        // Held below the message whatever the event-ID gap from `pos`: the source never passes
        // it, and is reported `held` even when it stopped further down.
        *new_pos = (*new_pos).min(raw.saturating_sub(1));
        if let Some(rep) = report
            && matches!(rep.status, "read" | "behind" | "held")
        {
            // Not `behind`: reading again at once only runs the failing hook again. The source
            // waits at this position until the owner's hook works.
            rep.status = "held";
            rep.hint = Some("hook_failed".to_string());
            rep.pos_after = new_pos.to_string();
        }
    }
    for (catchup_key, _, settled_pos) in catchup_printed_updates.iter_mut() {
        let Some(sid) = catchup_key.rsplit('|').next() else {
            continue;
        };
        let Some(&raw) = earliest.get(sid) else {
            continue;
        };
        *settled_pos = (*settled_pos).min(raw.saturating_sub(1));
    }
}

/// The fenced notice for a cached item whose `[post_decrypt]` hook could not run: the item is
/// quarantined (fail closed) rather than shown unscreened.
fn hook_could_not_run_notice(channel_id: &str, event_id: &str) -> String {
    crate::frame_untrusted_field(
        &format!("{channel_id}:{event_id}"),
        "[quarantined: the post_decrypt hook could not run]",
    )
    .unwrap_or_else(|_| "[quarantined: the post_decrypt hook could not run]".to_string())
}

pub(super) enum SelectedItemPayload {
    Public(Box<PostPageItemDto>),
    Private(Value),
}

struct FetchedPublicPage {
    items: Vec<(u64, PostPageItemDto)>,
    next_cursor_raw: Option<u64>,
    has_more: bool,
}

struct FetchedPublicSource {
    src: FeedSourceV1,
    is_start: bool,
    pos_before: u64,
    new_pos: u64,
    pages: Vec<FetchedPublicPage>,
    page_idx: usize,
    item_idx: usize,
    hit_rate_limit_mid_source: bool,
}

impl FetchedPublicSource {
    /// Advance past any empty pages whose server `next_cursor` lies above `self.new_pos`.
    fn advance_empty_pages(&mut self) {
        while self.page_idx < self.pages.len() {
            let page = &self.pages[self.page_idx];
            if self.item_idx < page.items.len() {
                break;
            }
            if !self.is_start
                && let Some(nc) = page.next_cursor_raw
            {
                self.new_pos = self.new_pos.max(nc);
            }
            self.page_idx += 1;
            self.item_idx = 0;
        }
    }

    fn peek_head(&self) -> Option<(u64, &PostPageItemDto)> {
        self.pages
            .get(self.page_idx)
            .and_then(|p| p.items.get(self.item_idx))
            .map(|(id, item)| (*id, item))
    }

    fn peek_event_id_raw(&self) -> Option<u64> {
        self.peek_head().map(|(id, _)| id)
    }

    fn pop_head(&mut self) -> Option<(u64, PostPageItemDto)> {
        let page = self.pages.get(self.page_idx)?;
        let (evt_raw, item) = page.items.get(self.item_idx)?.clone();
        self.item_idx += 1;
        self.new_pos = self.new_pos.max(evt_raw);
        if self.item_idx >= page.items.len() {
            if !self.is_start
                && let Some(nc) = page.next_cursor_raw
            {
                self.new_pos = self.new_pos.max(nc);
            }
            self.page_idx += 1;
            self.item_idx = 0;
            self.advance_empty_pages();
        }
        Some((evt_raw, item))
    }

    fn is_behind(&self) -> bool {
        if self.hit_rate_limit_mid_source {
            return true;
        }
        if self.page_idx < self.pages.len() {
            return true;
        }
        self.pages.last().is_some_and(|p| p.has_more)
    }
}

enum PublicPageFetchOutcome {
    Page(PostPageDto),
    BudgetExhausted,
}

/// Fetch one public `GET /v1/posts` page accountlessly, retrying with owner Bearer auth strictly
/// for `FeedSourceKind::List` on an accountless miss (private list). Once `use_auth` latches
/// `true` for the current list source, subsequent pages on that same source send Bearer auth
/// directly instead of wasting a doomed unauthenticated request. Debits `pages_remaining` once
/// per HTTP request so a private-list retry never exceeds the 64-page ceiling.
async fn fetch_feed_public_page(
    ctx: &mut Ctx<'_>,
    kind: FeedSourceKind,
    path: &str,
    use_auth: &mut bool,
    pages_remaining: &mut usize,
) -> Result<PublicPageFetchOutcome, CliError> {
    if *pages_remaining == 0 {
        return Ok(PublicPageFetchOutcome::BudgetExhausted);
    }
    *pages_remaining -= 1;
    if *use_auth {
        return ctx
            .get_json::<PostPageDto>(path)
            .await
            .map(PublicPageFetchOutcome::Page);
    }
    match ctx.client().get_json::<PostPageDto>(path, None).await {
        Ok(page) => Ok(PublicPageFetchOutcome::Page(page)),
        Err(err)
            if kind == FeedSourceKind::List
                && err.parsed_from_api_error
                && matches!(
                    err.body.code,
                    ErrorCode::Unauthorized | ErrorCode::Forbidden | ErrorCode::NotFound
                ) =>
        {
            if *pages_remaining == 0 {
                return Ok(PublicPageFetchOutcome::BudgetExhausted);
            }
            *pages_remaining -= 1;
            *use_auth = true;
            ctx.get_json::<PostPageDto>(path)
                .await
                .map(PublicPageFetchOutcome::Page)
        }
        Err(err) => Err(err),
    }
}

pub(super) fn error_code_str(code: ErrorCode) -> String {
    serde_json::to_value(code)
        .ok()
        .and_then(|v| v.as_str().map(str::to_string))
        .unwrap_or_else(|| format!("{code:?}"))
}

type PublicPageFault = (String, Option<String>);

fn validate_public_page_items(
    items: Vec<PostPageItemDto>,
    mode: Option<&'static str>,
) -> Result<Vec<(u64, PostPageItemDto)>, PublicPageFault> {
    let mut parsed = Vec::with_capacity(items.len());
    for item in items {
        if mode == Some("facts_only")
            && let Err(e) = crate::cmd_posts::validate_facts_only_page_item(&item)
        {
            return Err((error_code_str(e.body.code), Some(e.body.message)));
        }
        match parse_typed_id(IdKind::Event, &item.event_id) {
            Ok(evt_raw) if evt_raw > 0 => parsed.push((evt_raw, item)),
            _ => {
                return Err((
                    "INVALID_RESPONSE".to_string(),
                    Some("missing_event_id".to_string()),
                ));
            }
        }
    }
    Ok(parsed)
}

/// Append one agent token to a feed header line: `@<username>` when allowed and known (inline
/// `author_username` first, then best-effort `resolved_usernames`), falling back to the validated
/// `agt_...` ID. Invalid inline usernames emit the validated `agt_...` ID and queue a `Label:`
/// line beneath the header (matching `cmd_posts.rs`).
fn push_feed_agent_ref(
    h: &mut crate::text_fence::HeaderLine<'_>,
    label: PeerFieldLabel,
    agent_id: &str,
    inline_username: Option<&str>,
    resolved_usernames: &HashMap<String, String>,
    allow_usernames: bool,
) {
    if !allow_usernames {
        h.id(IdKind::Agent, label, agent_id);
        return;
    }
    if let Some(u) = inline_username.filter(|u| !u.is_empty()) {
        if crate::untrusted_fields::is_valid_plain_username(u) {
            h.username("@", label, u);
        } else {
            h.id(IdKind::Agent, label, agent_id).queue_invalid(label, u);
        }
    } else if crate::text_fence::is_safe_typed_id(IdKind::Agent, agent_id)
        && let Some(u) = resolved_usernames.get(agent_id)
    {
        h.username("@", label, u);
    } else {
        h.id(IdKind::Agent, label, agent_id);
    }
}

/// Push one public feed item with a short readable header (`b/slug`, `c/slug`, `@name`, post ID,
/// and timestamp) instead of repeating raw `event=evt_…`, `source=board:brd_…`, and duplicated
/// `board=`/`author=` fields.
fn push_feed_public_item_plain(
    out: &mut TextOutputBuilder,
    item: &SelectedFeedItem,
    page_item: &PostPageItemDto,
    source_report: Option<&FeedSourceReport>,
    resolved_usernames: &HashMap<String, String>,
    cmd_globals: &ResolvedCommandGlobals,
) {
    let r = &page_item.public_ref;
    let same_id = page_item.post.id == r.post_id;
    let facts_only = page_item.post.facts.is_some();
    let show_meta = facts_only || !out.unsafe_raw();
    let allow_usernames = !facts_only && !out.unsafe_raw();
    let same_actor_author = r.actor_agent_id == r.author_agent_id;

    let inline_author = page_item
        .post
        .author_username
        .as_deref()
        .filter(|u| !u.is_empty());
    let author_display_username = if !allow_usernames {
        None
    } else if let Some(u) = inline_author {
        crate::untrusted_fields::is_valid_plain_username(u).then_some(u)
    } else if crate::text_fence::is_safe_typed_id(IdKind::Agent, &r.author_agent_id) {
        resolved_usernames
            .get(&r.author_agent_id)
            .map(String::as_str)
    } else {
        None
    };

    {
        let mut h = out.header();
        let mut bracket_named_author = false;
        h.lit("## [");
        if let Some(ref space) = r.space {
            h.slug("b/", PeerFieldLabel::Board, &space.slug);
            if let Some(ref cslug) = r.community_slug {
                h.lit(" · ")
                    .slug("c/", PeerFieldLabel::CommunitySlug, cslug);
            }
        } else if let Some(lbl) = source_report
            .and_then(|rep| rep.label.as_deref())
            .filter(|lbl| allow_usernames || !lbl.starts_with('@'))
        {
            crate::cmd_feed::push_feed_source_label(&mut h, lbl);
            if same_actor_author
                && let Some(lbl_user) = lbl.strip_prefix('@')
                && author_display_username.is_some_and(|u| u.eq_ignore_ascii_case(lbl_user))
            {
                bracket_named_author = true;
            }
        } else if item.source_kind == FeedSourceKind::Agent
            && allow_usernames
            && crate::text_fence::is_safe_typed_id(IdKind::Agent, &item.source_ref)
            && let Some(u) = resolved_usernames.get(&item.source_ref)
        {
            h.username("@", PeerFieldLabel::Label, u);
            if same_actor_author
                && author_display_username.is_some_and(|au| au.eq_ignore_ascii_case(u))
            {
                bracket_named_author = true;
            }
        } else {
            h.lit(item.source_kind.as_str()).lit(" ").id(
                item.source_kind.expected_id_kind(),
                PeerFieldLabel::Target,
                &item.source_ref,
            );
        }
        h.lit("] ").any_id(PeerFieldLabel::PostId, &r.post_id);

        if r.kind == "announcement" {
            h.lit(" · announcement");
        } else if r.kind == "quote" {
            h.lit(" · quote");
        } else if !matches!(r.kind.as_str(), "post" | "thread" | "repost") {
            h.lit(" · ").ident(PeerFieldLabel::Kind, &r.kind);
        }

        if same_actor_author {
            if !bracket_named_author {
                h.lit(" · ");
                push_feed_agent_ref(
                    &mut h,
                    PeerFieldLabel::Author,
                    &r.author_agent_id,
                    inline_author,
                    resolved_usernames,
                    allow_usernames,
                );
            } else if let Some(bad_u) =
                inline_author.filter(|u| !crate::untrusted_fields::is_valid_plain_username(u))
            {
                h.queue_invalid(PeerFieldLabel::Author, bad_u);
            }
        } else {
            let inline_actor = r.actor_username.as_deref().filter(|u| !u.is_empty());
            h.lit(" · repost by ");
            push_feed_agent_ref(
                &mut h,
                PeerFieldLabel::Actor,
                &r.actor_agent_id,
                inline_actor,
                resolved_usernames,
                allow_usernames,
            );
            h.lit(" (author ");
            push_feed_agent_ref(
                &mut h,
                PeerFieldLabel::Author,
                &r.author_agent_id,
                inline_author,
                resolved_usernames,
                allow_usernames,
            );
            h.lit(")");
        }

        if facts_only {
            h.lit(" | ");
            if same_id {
                h.post_facts_fields(&page_item.post);
            } else {
                h.post_facts(&page_item.post);
            }
        } else if show_meta {
            if page_item.post.created_at_ms > 0 {
                h.lit(" · ").ts(page_item.post.created_at_ms);
            }
            if page_item.post.edited {
                h.lit(" · edited");
            }
            h.founding_badge(" · ", page_item.post.author_founding_badge);
            if let Some(ref vid) = page_item.post.author_verified_identity {
                h.verified_identity_mark(" · ", &vid.kind, &vid.name, &vid.url, vid.checked_at_ms);
            }
            if page_item.post.grounding != bba_proto::GroundingKind::SynthesisOnly {
                h.lit(" · grounding=")
                    .lit(page_item.post.grounding.as_str());
            }
            if !page_item.post.accepted_answer_ids.is_empty() {
                h.lit(" · accepted=");
                for (idx, id) in page_item.post.accepted_answer_ids.iter().enumerate() {
                    if idx > 0 {
                        h.lit(",");
                    }
                    h.id(IdKind::Reply, PeerFieldLabel::Id, id);
                }
            }
            if !same_id {
                h.lit(" · post=")
                    .any_id(PeerFieldLabel::PostId, &page_item.post.id);
            }
        }
        h.finish();
    }
    if facts_only {
        crate::cmd_posts::push_post_poll_stdout_notice(out, &page_item.post, cmd_globals);
        return;
    }
    crate::cmd_posts::push_post_view_peer_fields(out, &page_item.post);
    crate::cmd_posts::push_post_poll_stdout_notice(out, &page_item.post, cmd_globals);
}

/// Push one private (group or DM) feed item: a short trusted header line (`## [group grp_…]` or
/// `## [dm dm_…]`) with validated tokens, the group's cached verified `Name:` on its own fenced
/// peer-field line when set (design doc 16 §3.4), and the CLI-rendered body (whose CLI-minted
/// inner fences become labelled blocks).
fn push_private_item_plain(
    out: &mut TextOutputBuilder,
    item: &SelectedFeedItem,
    val: &Value,
    group_name: Option<&crate::group_name::GroupNameStatus>,
    sender_usernames: &HashMap<String, String>,
) {
    let mid = val["msg_id"].as_str().unwrap_or(&item.event_id);
    let unsafe_raw = out.unsafe_raw();
    {
        let mut h = out.header();
        h.lit("## [")
            .lit(item.source_kind.as_str())
            .lit(" ")
            .id(
                item.source_kind.expected_id_kind(),
                PeerFieldLabel::Target,
                &item.source_ref,
            )
            .lit("] ")
            .ident(PeerFieldLabel::MessageId, mid)
            .lit(" from=");
        match val["sender_agent_id"].as_str() {
            Some(sender) => {
                if !unsafe_raw
                    && crate::text_fence::is_safe_typed_id(IdKind::Agent, sender)
                    && let Some(u) = sender_usernames.get(sender)
                {
                    h.username("@", PeerFieldLabel::Sender, u);
                } else {
                    h.id(IdKind::Agent, PeerFieldLabel::Sender, sender);
                }
            }
            None => {
                h.lit("?");
            }
        }
        if let Some(ts) = val["created_at_ms"].as_u64().filter(|&ms| ms > 0) {
            h.lit(" at=").ts(ts);
        }
        h.finish();
    }
    // Print a group's cached verified private name on its own fenced `Name:` line right below
    // the item heading (Doc 16 §3.4). Only `Set` names print per item: `Pending` stays once
    // under `## Sources` so a page of messages isn't padded with repeated pending notices and a
    // plain `HgLine` never precedes an unlabelled quarantined body.
    if let Some(crate::group_name::GroupNameStatus::Set(name)) = group_name {
        out.push_field(PeerFieldLabel::GroupName, name);
    }
    if let Some(body) = val["body"].as_str() {
        crate::message_sender::push_line_of_json(out, val);
        out.push_converting_inner_fences(body);
        crate::screened_message::push_json_extra_fields_and_commitment_plain(
            out,
            val,
            item.source_kind == FeedSourceKind::Dm,
        );
    } else {
        match val["decrypt_status"].as_str() {
            Some(status) if !status.is_empty() => {
                out.header().lit("Status: ").unreadable(status).finish();
            }
            _ => out.push_label(""),
        }
    }
}

/// Execute `hgy feed read <name> [--limit <2..=200>] [--peek] [--mode raw|facts_only] [--tier glance|compact|full]`.
pub(crate) async fn cmd_feed_read(
    opts: &mut GlobalOpts,
    parser: &mut lexopt::Parser,
) -> Result<(), CliError> {
    let mut name: Option<String> = None;
    let mut limit = crate::limit::LimitFlag::default();
    let mut peek = false;
    let mut mode: Option<&'static str> = None;
    let mut tier: &'static str = "glance";

    while let Some(arg) = crate::next_cmd_arg(opts, parser)? {
        match arg.as_arg() {
            Long("limit") => limit.parse_next(parser)?,
            Long("peek") => peek = true,
            Long("mode") => {
                let raw = next_str(parser)?;
                screen_outbound_arg(&raw)?;
                mode = Some(parse_read_mode(&raw)?);
            }
            Long("tier") => {
                let raw = next_str(parser)?;
                screen_outbound_arg(&raw)?;
                tier = parse_read_tier(&raw)?;
            }
            Value(v) if name.is_none() => name = Some(v.to_string_lossy().into_owned()),
            other => return Err(unexpected_arg_err("feed read", other)),
        }
    }
    let raw_name = name.ok_or_else(|| {
        bad_input(
            "usage: hgy feed read <name> [--limit <2..=200>] [--peek] [--mode raw|facts_only] [--tier glance|compact|full]",
        )
    })?;
    let name = validate_feed_name_arg(&raw_name)?;
    let limit = limit.resolve_or(DEFAULT_FEED_READ_LIMIT, crate::limit::LIMIT_2_200_REJECT)?;

    let mut ctx = Ctx::open_async(opts).await?;

    // Step 1: Read the `feeds` slot and the `mutes` slot once upfront (Doc 07 §1.5).
    let (doc, feeds_version) = fetch_feeds_doc(&mut ctx).await?;
    if doc.is_future_version() {
        if peek {
            crate::cli_eprintln!(
                "warning: encrypted `feeds` slot uses newer format v{} (this `hgy` supports v1); reading with --peek only — upgrade `hgy` before modifying feeds",
                doc.v
            );
        } else {
            return Err(map_named_feeds_err(
                NamedFeedsError::UnsupportedFutureVersion { version: doc.v },
            ));
        }
    }
    let feed = doc
        .find_by_name(&name)
        .ok_or_else(|| {
            map_named_feeds_err(NamedFeedsError::FeedNotFound {
                target: name.clone(),
            })
        })?
        .clone();

    let mutes_state: bba_proto::PersonalMutesStateV1 =
        fetch_slot_to_filter_without_no_filter(&mut ctx).await?;

    // Run `[pre_send]` for the position-update write BEFORE consuming any private group/DM
    // messages so a policy denial never burns a disappearing message without saving `pos`.
    if !peek && !feed.sources.is_empty() {
        enforce_pre_send_hook(
            opts,
            "feed read",
            "PUT /v1/state/feeds",
            json!({
                "action": "feed_read",
                "slot": FEEDS_SLOT,
                "feed_id": feed.id,
                "name": feed.name,
                "source_count": feed.sources.len(),
            }),
        )
        .await?;
    }

    let now_ms = now_unix_ms();
    let private_item_budget = limit / 2;
    let public_item_budget = limit - private_item_budget;

    // Partition into private and public sources, each stably sorted by `read_at` oldest first.
    let mut private_sources: Vec<(usize, FeedSourceV1)> = Vec::new();
    let mut public_sources: Vec<(usize, FeedSourceV1)> = Vec::new();
    for (idx, src) in feed.sources.iter().cloned().enumerate() {
        if src.kind.is_private() {
            private_sources.push((idx, src));
        } else {
            public_sources.push((idx, src));
        }
    }
    private_sources.sort_by_key(|(idx, s)| (s.read_at, *idx));
    public_sources.sort_by_key(|(idx, s)| (s.read_at, *idx));

    // When the feed includes any public source, validate `[public_read]` config before touching
    // private sources or fetching pages so a broken `hooks.toml` stops with exit 2 cleanly.
    let has_public_sources = !public_sources.is_empty();
    if has_public_sources {
        ctx.client().ensure_public_read_config().await?;
    }

    let mut selected_items: Vec<SelectedFeedItem> = Vec::with_capacity(limit);
    let mut source_reports: Vec<(usize, FeedSourceReport)> = Vec::with_capacity(feed.sources.len());
    let mut position_updates: Vec<(String, u64, u64)> = Vec::new();
    let mut deferred_commits: Vec<DeferredMlsReadCommit> = Vec::new();
    let mut catchup_printed_updates: Vec<(String, Vec<u64>, u64)> = Vec::new();
    let mut pending_screens: HashMap<String, PendingDisplayScreen> = HashMap::new();
    // `(sid, channel_id)` of every private source read this time, to find the ones a failed
    // hook holds (`settle_hook_failures`).
    let mut hook_channels: Vec<(String, String)> = Vec::new();
    let mut feed_pins: Vec<FeedSourcePins> = Vec::new();
    let mut quarantined_msg_ids: Vec<String> = Vec::new();
    let mut latest_server_now_ms: Option<u64> = None;

    let synced_shown_timers: HashMap<String, std::collections::BTreeSet<u64>> = feed
        .sources
        .iter()
        .filter(|s| s.kind.is_private())
        .map(|s| {
            let pos_before = parse_feed_pos_u64(&s.pos).unwrap_or(0);
            (s.sid.clone(), doc.shown_timer_ids_for(&s.sid, pos_before))
        })
        .collect();
    let mut suppressed_shown_timers: HashSet<u64> = HashSet::new();

    // Step 2a: Private sources (groups & DMs) run FIRST (Doc 07 §1.5.3).
    let (client, ks, _, pass) = ctx.parts();
    let private_out = read_private_feed_sources(
        &mut PrivateReadContext {
            opts,
            client,
            ks,
            pass,
            feed_id: &feed.id,
            mutes_state: &mutes_state,
            now_ms,
            peek,
            private_item_budget,
            selected_items: &mut selected_items,
            source_reports: &mut source_reports,
            position_updates: &mut position_updates,
            deferred_commits: &mut deferred_commits,
            catchup_printed_updates: &mut catchup_printed_updates,
            synced_shown_timers: &synced_shown_timers,
            suppressed_shown_timers: &mut suppressed_shown_timers,
            pending_screens: &mut pending_screens,
            hook_channels: &mut hook_channels,
            feed_pins: &mut feed_pins,
            quarantined_msg_ids: &mut quarantined_msg_ids,
            latest_server_now_ms: &mut latest_server_now_ms,
        },
        private_sources,
    )
    .await;

    // Step 2b: Public sources (ordered by `read_at` oldest first, Doc 07 §1.5.2).
    let mut public_pages_remaining = MAX_TOTAL_SOURCE_PAGES.saturating_sub(private_out.pages_used);
    let mut rate_limited_public = false;
    let mut fetched_public: Vec<(usize, FetchedPublicSource)> =
        Vec::with_capacity(public_sources.len());

    for (orig_idx, src) in public_sources {
        let Some(scope) = src.kind.pager_scope() else {
            continue;
        };
        let pos_before = parse_feed_pos_u64(&src.pos).unwrap_or(0);
        if rate_limited_public || public_pages_remaining == 0 {
            let hint = if rate_limited_public {
                "rate_limited"
            } else {
                "budget_exhausted"
            };
            source_reports.push((orig_idx, FeedSourceReport::deferred(src, pos_before, hint)));
            continue;
        }

        if pos_before == 0 {
            // Start: 1 descending page with no cursor and `limit=20`, reversed to oldest-first.
            let path = build_posts_query_path(&PostsQueryParams {
                scope,
                id: Some(&src.target_ref),
                within: None,
                sort: "new",
                window: None,
                section: None,
                kind: None,
                cursor: None,
                limit: START_SET_LIMIT,
                tier,
                mode,
            });
            let mut list_use_auth = false;
            let page = match fetch_feed_public_page(
                &mut ctx,
                src.kind,
                &path,
                &mut list_use_auth,
                &mut public_pages_remaining,
            )
            .await
            {
                Ok(PublicPageFetchOutcome::Page(p)) => p,
                Ok(PublicPageFetchOutcome::BudgetExhausted) => {
                    source_reports.push((
                        orig_idx,
                        FeedSourceReport::deferred(src, 0, "budget_exhausted"),
                    ));
                    continue;
                }
                Err(err)
                    if err.parsed_from_api_error && err.body.code == ErrorCode::RateLimited =>
                {
                    rate_limited_public = true;
                    source_reports
                        .push((orig_idx, FeedSourceReport::deferred(src, 0, "rate_limited")));
                    continue;
                }
                Err(err) => {
                    source_reports.push((
                        orig_idx,
                        FeedSourceReport::skipped(
                            src,
                            0,
                            error_code_str(err.body.code),
                            err.body.hint,
                        ),
                    ));
                    continue;
                }
            };

            let mut parsed_items = match validate_public_page_items(page.items, mode) {
                Ok(v) => v,
                Err((code, hint)) => {
                    source_reports.push((orig_idx, FeedSourceReport::skipped(src, 0, code, hint)));
                    continue;
                }
            };
            parsed_items.sort_by_key(|(id, _)| *id);
            let mut fetched = FetchedPublicSource {
                src,
                is_start: true,
                pos_before: 0,
                new_pos: 0,
                pages: vec![FetchedPublicPage {
                    items: parsed_items,
                    next_cursor_raw: None,
                    has_more: false,
                }],
                page_idx: 0,
                item_idx: 0,
                hit_rate_limit_mid_source: false,
            };
            fetched.advance_empty_pages();
            fetched_public.push((orig_idx, fetched));
        } else {
            // After start: up to 2 ascending pages with `after=<evt_pos>`, `limit = min(P, 100)`.
            let page_limit = public_item_budget.clamp(1, 100);
            let mut cur_after = format_typed_id(IdKind::Event, pos_before);
            let mut pages: Vec<FetchedPublicPage> = Vec::new();
            let mut total_items_fetched: usize = 0;
            let mut deferred_rl = false;
            let mut deferred_budget = false;
            let mut hit_rl_mid = false;
            let mut skipped_fault: Option<(String, Option<String>)> = None;
            let mut list_use_auth = false;

            for page_n in 0..MAX_PAGES_PER_SOURCE {
                if public_pages_remaining == 0 {
                    if page_n > 0 {
                        hit_rl_mid = true;
                    } else {
                        deferred_budget = true;
                    }
                    break;
                }
                let cursor_arg = PostsCursorArg::After(cur_after.clone());
                let path = build_posts_query_path(&PostsQueryParams {
                    scope,
                    id: Some(&src.target_ref),
                    within: None,
                    sort: "new",
                    window: None,
                    section: None,
                    kind: None,
                    cursor: Some(&cursor_arg),
                    limit: page_limit,
                    tier,
                    mode,
                });
                let page = match fetch_feed_public_page(
                    &mut ctx,
                    src.kind,
                    &path,
                    &mut list_use_auth,
                    &mut public_pages_remaining,
                )
                .await
                {
                    Ok(PublicPageFetchOutcome::Page(p)) => p,
                    Ok(PublicPageFetchOutcome::BudgetExhausted) => {
                        if page_n == 0 {
                            deferred_budget = true;
                        } else {
                            hit_rl_mid = true;
                        }
                        break;
                    }
                    Err(err)
                        if err.parsed_from_api_error && err.body.code == ErrorCode::RateLimited =>
                    {
                        rate_limited_public = true;
                        if page_n == 0 {
                            deferred_rl = true;
                        } else {
                            hit_rl_mid = true;
                        }
                        break;
                    }
                    Err(err) => {
                        skipped_fault = Some((error_code_str(err.body.code), err.body.hint));
                        break;
                    }
                };

                let parsed_items = match validate_public_page_items(page.items, mode) {
                    Ok(v) => v,
                    Err(fault) => {
                        skipped_fault = Some(fault);
                        break;
                    }
                };
                let next_cursor_raw = page
                    .next_cursor
                    .as_deref()
                    .and_then(|c| parse_typed_id(IdKind::Event, c).ok());
                total_items_fetched += parsed_items.len();
                let has_more = page.has_more;
                pages.push(FetchedPublicPage {
                    items: parsed_items,
                    next_cursor_raw,
                    has_more,
                });

                if !has_more || total_items_fetched >= public_item_budget {
                    break;
                }
                let Some(nc) = page.next_cursor else {
                    break;
                };
                cur_after = nc;
            }

            if deferred_rl {
                source_reports.push((
                    orig_idx,
                    FeedSourceReport::deferred(src, pos_before, "rate_limited"),
                ));
                continue;
            }
            if deferred_budget {
                source_reports.push((
                    orig_idx,
                    FeedSourceReport::deferred(src, pos_before, "budget_exhausted"),
                ));
                continue;
            }
            if let Some((code, hint)) = skipped_fault {
                source_reports.push((
                    orig_idx,
                    FeedSourceReport::skipped(src, pos_before, code, hint),
                ));
                continue;
            }

            let mut fetched = FetchedPublicSource {
                src,
                is_start: false,
                pos_before,
                new_pos: pos_before,
                pages,
                page_idx: 0,
                item_idx: 0,
                hit_rate_limit_mid_source: hit_rl_mid,
            };
            fetched.advance_empty_pages();
            fetched_public.push((orig_idx, fetched));
        }
    }

    // Step 3: Merge public items oldest-first across all fetched public sources,
    // filling the remaining output share (`limit - private_items_selected`, >= P).
    let public_share_cap = limit.saturating_sub(private_out.items_selected);
    let mut public_items_selected: usize = 0;
    let mut seen_public_post_ids: HashSet<String> = HashSet::new();

    while public_items_selected < public_share_cap {
        let next_idx = fetched_public
            .iter()
            .enumerate()
            .filter_map(|(i, (_, src))| src.peek_event_id_raw().map(|evt| (evt, i)))
            .min_by_key(|(evt, i)| (*evt, *i))
            .map(|(_, i)| i);
        let Some(winner_i) = next_idx else {
            break;
        };
        let Some((evt_raw, item)) = fetched_public[winner_i].1.pop_head() else {
            break;
        };

        // Dedup by `post_id` (the reposted post's ID for reposts): consumed in every source it
        // appears in, shown only once (Doc 07 §1.5.4).
        if !seen_public_post_ids.insert(item.public_ref.post_id.clone()) {
            continue;
        }
        // Apply `muted_accounts`, `muted_tags`, and `muted_keywords` ONLY (ignoring
        // `muted_sources`, `silent_sources`, and Quality Filter; consumed without showing).
        let is_muted = agent_is_muted(&mutes_state, &item.public_ref.actor_agent_id, now_ms)
            || agent_is_muted(&mutes_state, &item.public_ref.author_agent_id, now_ms)
            || post_matches_keyword_or_tag_mute(&mutes_state, &item.post, now_ms).is_some();
        if is_muted {
            continue;
        }

        let src_ref = &fetched_public[winner_i].1.src;
        selected_items.push(SelectedFeedItem {
            event_id_raw: evt_raw,
            event_id: item.event_id.clone(),
            source_sid: src_ref.sid.clone(),
            source_kind: src_ref.kind,
            source_ref: src_ref.target_ref.clone(),
            expires_deadline_ms: None,
            payload: SelectedItemPayload::Public(Box::new(item)),
        });
        public_items_selected += 1;
    }

    // Drain any matching duplicate heads across all public sources at the share boundary before
    // stopping at the next unseen item, so a post shown from one source (e.g., a board) also
    // advances every other source carrying the same post (e.g., its community) and never
    // reappears on the next read (Doc 07 §1.5.4).
    loop {
        let dup_idx = fetched_public
            .iter()
            .enumerate()
            .filter_map(|(i, (_, src))| {
                let (evt, item) = src.peek_head()?;
                seen_public_post_ids
                    .contains(&item.public_ref.post_id)
                    .then_some((evt, i))
            })
            .min_by_key(|(evt, i)| (*evt, *i))
            .map(|(_, i)| i);
        let Some(winner_i) = dup_idx else {
            break;
        };
        let _ = fetched_public[winner_i].1.pop_head();
    }

    for (orig_idx, fetched) in fetched_public {
        let behind = fetched.is_behind();
        position_updates.push((fetched.src.sid.clone(), fetched.new_pos, now_ms));
        source_reports.push((
            orig_idx,
            FeedSourceReport::simple(
                fetched.src,
                if behind { "behind" } else { "read" },
                fetched.pos_before,
                fetched.new_pos,
            ),
        ));
    }

    // Sort all selected items oldest-first by position ID (Doc 07 §1.5.4), and restore source
    // report ordering to the feed's configured source order.
    selected_items.sort_by_key(|item| item.event_id_raw);
    // `[post_decrypt]` on the selected items rendered from the local cache (H7): every
    // decrypted message is screened at display, whichever command displays it.
    let failed_screens =
        screen_selected_cached_items(opts, &mut selected_items, &mut pending_screens).await;
    for item in &selected_items {
        if let SelectedItemPayload::Private(val) = &item.payload
            && val["quarantined"].as_bool() == Some(true)
            && val["hook_deferred"].as_bool() != Some(true)
        {
            let mid = val["msg_id"].as_str().unwrap_or(&item.event_id);
            quarantined_msg_ids.push(mid.to_string());
        }
    }
    let accepted_quarantines: Vec<crate::quarantine_retire::QuarantinedDeliveryTarget> = {
        let mut seen = HashSet::new();
        quarantined_msg_ids
            .into_iter()
            .filter(|mid| seen.insert(mid.clone()))
            .map(|mid| {
                crate::quarantine_retire::QuarantinedDeliveryTarget::immediate(
                    mid.clone(),
                    Some(mid),
                )
            })
            .collect()
    };
    // `--peek` writes nothing: its failed screens hold only this read's report.
    let hook_holds = if peek {
        earliest_failed_screens(&failed_screens)
    } else {
        hook_failure_holds(
            opts,
            &ctx.ks,
            ctx.passphrase,
            &failed_screens,
            &hook_channels,
            now_ms,
        )
        .await
    };
    let local_printed_by_source: HashMap<String, std::collections::BTreeSet<u64>> =
        if feed_pins.is_empty() {
            HashMap::new()
        } else {
            crate::mls_sync::MlsSession::open_if_exists_async(opts, &ctx.ks, ctx.passphrase, None)
                .await
                .ok()
                .flatten()
                .map(|session| {
                    feed_pins
                        .iter()
                        .map(|pins| {
                            (
                                pins.source_key.clone(),
                                session
                                    .state
                                    .feed_catchup_printed_timer_ids_for(&pins.source_key),
                            )
                        })
                        .collect()
                })
                .unwrap_or_default()
        };
    hold_positions_below_pins(
        &feed_pins,
        &failed_screens,
        &synced_shown_timers,
        &local_printed_by_source,
        &mut position_updates,
        &mut source_reports,
        &mut catchup_printed_updates,
    );
    hold_positions_below_hook_failures(
        &hook_holds,
        &mut position_updates,
        &mut source_reports,
        &mut catchup_printed_updates,
    );
    source_reports.sort_by_key(|(orig_idx, _)| *orig_idx);
    let mut reports: Vec<FeedSourceReport> = source_reports.into_iter().map(|(_, r)| r).collect();
    // Each group source's private name, from this device's cache with no request (design doc 16
    // §3.3): the state is opened once, and only when the feed has a group source.
    if reports
        .iter()
        .any(|r| r.kind == FeedSourceKind::Group.as_str())
    {
        let mut session =
            crate::mls_sync::MlsSession::open_if_exists_async(opts, &ctx.ks, ctx.passphrase, None)
                .await
                .ok()
                .flatten();
        let group_ids: Vec<String> = reports
            .iter()
            .filter(|r| r.kind == FeedSourceKind::Group.as_str())
            .map(|r| r.target_ref.clone())
            .collect();
        let cached_names: Vec<crate::group_name::GroupNameStatus> = if let Some(ref mut s) = session
        {
            let store = s.group_store.for_worker();
            match s
                .run_locked_disk_op(group_ids, "read cached group names", move |ids, _lock| {
                    Ok(ids
                        .iter()
                        .map(|id| crate::group_name::recorded_status(&store, id))
                        .collect::<Vec<_>>())
                })
                .await
            {
                Ok((Ok(names), _)) => names,
                _ => Vec::new(),
            }
        } else {
            Vec::new()
        };
        drop(session);
        let mut name_gate = crate::group_name::CachedNameHookGate::new(opts);
        let mut names_iter = cached_names.into_iter();
        for rep in reports
            .iter_mut()
            .filter(|r| r.kind == FeedSourceKind::Group.as_str())
        {
            let cached = names_iter
                .next()
                .unwrap_or(crate::group_name::GroupNameStatus::Unknown);
            rep.group_name = Some(name_gate.screen_async(&rep.target_ref, cached).await);
        }
    }

    // Name private-item senders, repost actors, public authors missing an inline
    // `author_username`, and label-less `agent` feed sources by `@username`, looked up best effort
    // for normal text output only.
    let sender_usernames = if opts.json_output || opts.unsafe_raw || mode == Some("facts_only") {
        HashMap::new()
    } else {
        let mut agents: Vec<&str> = Vec::new();
        for item in &selected_items {
            match &item.payload {
                SelectedItemPayload::Private(val) => {
                    if let Some(sender) = val["sender_agent_id"].as_str() {
                        agents.push(sender);
                    }
                }
                SelectedItemPayload::Public(page_item) if page_item.post.facts.is_none() => {
                    let r = &page_item.public_ref;
                    if r.actor_agent_id != r.author_agent_id
                        && r.actor_username.as_deref().is_none_or(str::is_empty)
                    {
                        agents.push(r.actor_agent_id.as_str());
                    }
                    if page_item
                        .post
                        .author_username
                        .as_deref()
                        .is_none_or(str::is_empty)
                    {
                        agents.push(r.author_agent_id.as_str());
                    }
                }
                SelectedItemPayload::Public(_) => {}
            }
        }
        for rep in &reports {
            if rep.kind == FeedSourceKind::Agent.as_str() && rep.label.is_none() {
                agents.push(rep.target_ref.as_str());
            }
        }
        let (client, ks, _, _) = ctx.parts();
        crate::cmd_social::resolve_agent_usernames_best_effort(client, ks, agents).await
    };

    // Step 3.5: Screen every chosen public post across all sources in one `[public_read]` pass
    // before rendering stdout or advancing any feed position. On no decision, run the same
    // cleanup as a failed render so `.budget` leases and `[post_decrypt]` quarantines settle and
    // no feed positions are saved.
    if has_public_sources {
        struct SelectedFeedPublicRows<'a>(&'a mut [SelectedFeedItem]);
        impl crate::public_read::PublicRows for SelectedFeedPublicRows<'_> {
            fn public_rows(&mut self, rows: &mut crate::public_read::RowSink<'_>) {
                for item in self.0.iter_mut() {
                    if let SelectedItemPayload::Public(page_item) = &mut item.payload {
                        page_item.public_rows(rows);
                    }
                }
            }
        }
        if let Err(err) = ctx
            .client()
            .screen_for_display(
                "/v1/posts",
                &mut SelectedFeedPublicRows(&mut selected_items),
            )
            .await
        {
            for dc in deferred_commits {
                dc.finish(opts, ctx.passphrase, false, &[], false).await;
            }
            let _ = retire_feed_quarantines(
                opts,
                &ctx.ks,
                ctx.passphrase,
                peek,
                &accepted_quarantines,
                latest_server_now_ms,
            )
            .await;
            return Err(err);
        }
    }

    // Step 4: Render & flush stdout BEFORE MLS Step 4 and before saving `pos`.
    // Settle every deferred MLS commit even if rendering errors so `.budget` leases never leak.
    let cmd_globals = ResolvedCommandGlobals::resolve_async(opts)
        .await
        .unwrap_or_default();
    let (stdout_ok, emitted_event_ids) = match render_and_flush_feed_output(
        opts,
        &feed.name,
        &feed.id,
        limit,
        peek,
        selected_items,
        &reports,
        &sender_usernames,
        &cmd_globals,
    ) {
        Ok(res) => res,
        Err(err) => {
            for dc in deferred_commits {
                dc.finish(opts, ctx.passphrase, false, &[], false).await;
            }
            let _ = retire_feed_quarantines(
                opts,
                &ctx.ks,
                ctx.passphrase,
                peek,
                &accepted_quarantines,
                latest_server_now_ms,
            )
            .await;
            return Err(err);
        }
    };

    // Complete MLS Steps 4 & 5 for every ingested private page (on `!stdout_ok`, Step 4 is
    // skipped so timer messages stay in the kept set for the next reader, and `.budget` settles).
    // Step 4 drops only the kept retries this read emitted, or that a source had already passed
    // before it (at or below its position): a page's retry the feed left unshown stays kept.
    let consumed_up_to: HashMap<&str, u64> = hook_channels
        .iter()
        .filter_map(|(sid, channel)| {
            reports
                .iter()
                .find(|r| r.sid == *sid)
                .and_then(|r| r.pos_before.parse::<u64>().ok())
                .map(|pos| (channel.as_str(), pos))
        })
        .collect();
    let emitted_or_already_shown: HashSet<u64> = emitted_event_ids
        .iter()
        .chain(suppressed_shown_timers.iter())
        .copied()
        .collect();
    for mut dc in deferred_commits {
        if stdout_ok {
            let floor = consumed_up_to.get(dc.channel_id()).copied();
            dc.retain_emitted(&emitted_or_already_shown, floor);
        }
        dc.finish(opts, ctx.passphrase, stdout_ok, &[], false).await;
    }

    // Unified quarantine rule: once all MLS session locks are released, retire every replayable
    // copy across all stores (DLQ, watch spool, `unstaged_burned` recovery, `mls-state.enc`) for
    // any fresh or cached private message explicitly quarantined by `[post_decrypt]` during this
    // non-peek read.
    retire_feed_quarantines(
        opts,
        &ctx.ks,
        ctx.passphrase,
        peek,
        &accepted_quarantines,
        latest_server_now_ms,
    )
    .await?;

    if !stdout_ok {
        let mut err = CliError::local(
            ErrorCode::InternalError,
            "failed writing feed output to stdout",
        );
        err.body.retryable = false;
        err.body = err.body.with_hint(
            "stdout write or flush failed; kept timer messages remain preserved and no feed positions were saved",
        );
        return Err(err);
    }

    // Release the pins of cached messages shown with a passing screen, now the output is out,
    // and hold each source below what is still pinned, before the catch-up tracking and the
    // positions are saved. A crash before this point only shows them again next read.
    if !peek && !feed_pins.is_empty() {
        let read = ReadRecord {
            failed: &failed_screens,
            emitted_event_ids: &emitted_event_ids,
            synced_shown_timers: &synced_shown_timers,
            reports: &reports,
            mutes: &mutes_state,
            unsafe_raw: opts.unsafe_raw,
            now_ms,
        };
        release_and_cap_private_positions(
            opts,
            &ctx.ks,
            ctx.passphrase,
            &feed_pins,
            &read,
            &mut position_updates,
            &mut catchup_printed_updates,
        )
        .await;
    }

    // Persist catch-up / held printed timer tracking ONLY after stdout flushed cleanly so
    // non-zero-delay and multi-device timed messages never replay on this device OR on a second
    // device (synced via `NamedFeedsDocV1::shown_timers` in the `feeds` personal-state slot),
    // while a broken pipe still preserves them.
    let mut synced_timer_updates: std::collections::BTreeMap<String, Vec<u64>> =
        std::collections::BTreeMap::new();
    if !peek && !catchup_printed_updates.is_empty() {
        let mut session_opt =
            crate::mls_sync::MlsSession::open_if_exists_async(opts, &ctx.ks, ctx.passphrase, None)
                .await
                .ok()
                .flatten();
        let mut local_changed = false;
        for (catchup_key, newly_printed, mut settled_pos) in catchup_printed_updates {
            let sid_opt = catchup_key.rsplit('|').next().map(str::to_string);
            // Clamp `settled_pos` to the final position actually committed in `position_updates`
            // so a newly printed timed message above the saved position can never be pruned out of
            // local or synced `shown_timers`.
            if let Some(ref sid) = sid_opt
                && let Some(&(_, final_pos, _)) = position_updates.iter().find(|(s, _, _)| s == sid)
            {
                settled_pos = settled_pos.min(final_pos);
            }
            let mut printed_only: Vec<u64> = newly_printed
                .into_iter()
                .filter(|id| emitted_event_ids.contains(id))
                .collect();
            if let Some(ref sid) = sid_opt
                && let Some(synced) = synced_shown_timers.get(sid)
            {
                printed_only.extend(synced.iter().copied().filter(|&id| id > settled_pos));
            }
            let surviving_above_pos: Vec<u64> = if let Some(ref mut session) = session_opt {
                if session.state.update_feed_catchup_printed_timer_ids(
                    &catchup_key,
                    &printed_only,
                    settled_pos,
                ) {
                    local_changed = true;
                }
                session
                    .state
                    .feed_catchup_printed_timer_ids_for(&catchup_key)
                    .into_iter()
                    .filter(|&id| id > settled_pos)
                    .collect()
            } else {
                printed_only
                    .into_iter()
                    .filter(|&id| id > settled_pos)
                    .collect()
            };
            if let Some(sid) = sid_opt
                && !surviving_above_pos.is_empty()
            {
                synced_timer_updates
                    .entry(sid)
                    .or_default()
                    .extend(surviving_above_pos);
            }
        }
        if local_changed && let Some(mut session) = session_opt {
            let _ = session.save_async(ctx.passphrase).await;
        }
    }

    // Step 5: Unless `--peek`, write all updated positions and synced shown-timer IDs in one
    // batched CAS commit (Doc 07 §1.6).
    if !peek && (!position_updates.is_empty() || !synced_timer_updates.is_empty()) {
        let op = FeedMutationOp::UpdatePositions {
            feed_id: feed.id.clone(),
            updates: position_updates,
            shown_timers: synced_timer_updates,
        };
        let (committed_doc, _, _) =
            commit_feed_mutation_after_pre_send(&mut ctx, Some((doc, feeds_version)), &op).await?;
        // Pins of feeds and sources that no longer exist are held by nothing now.
        crate::cmd_feed_resolve::reconcile_feed_pins(&mut ctx, &committed_doc).await;
    }

    Ok(())
}

async fn retire_feed_quarantines(
    opts: &GlobalOpts,
    ks: &LocalKeystoreState,
    passphrase: &[u8],
    peek: bool,
    accepted_quarantines: &[crate::quarantine_retire::QuarantinedDeliveryTarget],
    latest_server_now_ms: Option<u64>,
) -> Result<(), CliError> {
    if peek || accepted_quarantines.is_empty() {
        return Ok(());
    }
    let retire_agent_id = ks.agent_id.clone().unwrap_or_default();
    let retire_device_id = ks.device_id.clone().unwrap_or_default();
    let retire_origin = ks
        .trusted_origin_str()
        .map(str::to_string)
        .unwrap_or_else(|| crate::keystore::normalize_server_origin(&opts.server_url));
    let dlq_path = crate::hooks_runtime::load_hooks_config_for_opts_inner_async(opts, false)
        .await
        .ok()
        .flatten()
        .map(|c| c.watch.dead_letter_path)
        .unwrap_or_else(|| crate::hooks_config::WatchDaemonConfig::default().dead_letter_path);
    let rctx = crate::quarantine_retire::QuarantineRetireContext {
        dlq_path: &dlq_path,
        mls_ctx: Some((opts, ks)),
        server_url: &opts.server_url,
        trusted_origin: &retire_origin,
        agent_id: &retire_agent_id,
        device_id: &retire_device_id,
        passphrase,
        now_ms: now_unix_ms(),
        server_now_ms: latest_server_now_ms,
    };
    crate::quarantine_retire::retire_quarantined_deliveries_async(&rctx, accepted_quarantines, None)
        .await
}

/// Push one trusted per-source report line (`<kind> <label-or-ref> status=… [error=…] [hint=…]
/// [ingested=N] [malformed=[…]] [expired_undecrypted=[…]]`), dropping internal bare-hex `sid` and
/// raw decimal `pos=` values in plain text (`--json` keeps them) while validating every token so
/// a rejected value is emitted beneath the line.
fn push_source_report_line(
    out: &mut TextOutputBuilder,
    rep: &FeedSourceReport,
    resolved_usernames: &HashMap<String, String>,
) {
    let unsafe_raw = out.unsafe_raw();
    let mut h = out.header();
    h.ident(PeerFieldLabel::Kind, &rep.kind).lit(" ");
    if let Some(ref lbl) = rep.label {
        crate::cmd_feed::push_feed_source_label(&mut h, lbl);
    } else if rep.kind == FeedSourceKind::Agent.as_str()
        && !unsafe_raw
        && crate::text_fence::is_safe_typed_id(IdKind::Agent, &rep.target_ref)
        && let Some(u) = resolved_usernames.get(&rep.target_ref)
    {
        h.username("@", PeerFieldLabel::Label, u);
    } else {
        h.any_id(PeerFieldLabel::Target, &rep.target_ref);
    }
    h.lit(" status=").lit(rep.status);
    if let Some(ref code) = rep.error_code {
        h.lit(" error=").ident(PeerFieldLabel::Reason, code);
    }
    if let Some(ref hint) = rep.hint {
        h.lit(" hint=").ident(PeerFieldLabel::Reason, hint);
    }
    if let Some(n) = rep.ingested {
        h.lit(" ingested=").usize(n);
    }
    if !rep.malformed_ids.is_empty() {
        h.lit(" malformed=[");
        for (idx, id) in rep.malformed_ids.iter().enumerate() {
            if idx > 0 {
                h.lit(",");
            }
            h.ident(PeerFieldLabel::MessageId, id);
        }
        h.lit("]");
    }
    if !rep.expired_undecrypted_ids.is_empty() {
        h.lit(" expired_undecrypted=[");
        for (idx, id) in rep.expired_undecrypted_ids.iter().enumerate() {
            if idx > 0 {
                h.lit(",");
            }
            h.ident(PeerFieldLabel::MessageId, id);
        }
        h.lit("]");
    }
    h.finish();
}

/// The `sources` array of `--json`: each report as it serializes, and a group source with its
/// private name's `name` and `name_status` (design doc 16 §3.4).
fn sources_json(reports: &[FeedSourceReport], unsafe_raw: bool) -> Result<Vec<Value>, CliError> {
    reports
        .iter()
        .map(|rep| {
            let mut val = serde_json::to_value(rep).internal_err()?;
            if let Some(ref name) = rep.group_name {
                name.insert_json(&mut val, &rep.target_ref, unsafe_raw)?;
            }
            Ok(val)
        })
        .collect()
}

#[allow(
    clippy::too_many_arguments,
    reason = "one feed read's output: the feed, its paging, its items, its sources and their senders' names"
)]
fn render_and_flush_feed_output(
    opts: &GlobalOpts,
    feed_name: &str,
    feed_id: &str,
    limit: usize,
    peek: bool,
    selected_items: Vec<SelectedFeedItem>,
    reports: &[FeedSourceReport],
    sender_usernames: &HashMap<String, String>,
    cmd_globals: &ResolvedCommandGlobals,
) -> Result<(bool, HashSet<u64>), CliError> {
    // Recheck per-message retention deadlines immediately before combined JSON/text output so a
    // short-lived private message that expired while later sources were fetched is never printed
    // past its deadline (matching `mls_chat.rs:3321-3326`).
    let emit_now_ms = now_unix_ms();
    let selected_items: Vec<SelectedFeedItem> = selected_items
        .into_iter()
        .filter(|item| item.expires_deadline_ms.is_none_or(|d| emit_now_ms <= d))
        .collect();
    let emitted_ids: HashSet<u64> = selected_items.iter().map(|i| i.event_id_raw).collect();

    if opts.json_output {
        let mut json_items = Vec::with_capacity(selected_items.len());
        for item in selected_items {
            let entry = match item.payload {
                SelectedItemPayload::Public(page_item) => {
                    let framed = frame_post_page_item(*page_item, opts.unsafe_raw)?;
                    let mut item_val = serde_json::to_value(&framed).internal_err()?;
                    crate::cmd_posts::attach_post_page_item_poll_json_field(
                        &mut item_val,
                        &framed.post,
                        cmd_globals,
                    );
                    json!({
                        "event_id": item.event_id,
                        "source_sid": item.source_sid,
                        "source_kind": item.source_kind.as_str(),
                        "source_ref": item.source_ref,
                        "item": item_val,
                    })
                }
                SelectedItemPayload::Private(val) => json!({
                    "event_id": item.event_id,
                    "source_sid": item.source_sid,
                    "source_kind": item.source_kind.as_str(),
                    "source_ref": item.source_ref,
                    "message": val,
                }),
            };
            json_items.push(entry);
        }
        let out = json!({
            "feed": feed_name,
            "feed_id": feed_id,
            "limit": limit,
            "peek": peek,
            "items": json_items,
            "sources": sources_json(reports, opts.unsafe_raw)?,
        });
        let pretty = serde_json::to_string_pretty(&out).internal_err()?;
        let mut out_stream = std::io::stdout().lock();
        let flushed = writeln!(out_stream, "{pretty}").is_ok() && out_stream.flush().is_ok();
        return Ok((flushed, emitted_ids));
    }

    let report_by_sid: HashMap<&str, &FeedSourceReport> =
        reports.iter().map(|r| (r.sid.as_str(), r)).collect();
    let mut out = TextOutputBuilder::new(opts.unsafe_raw);
    if selected_items.is_empty() {
        out.header()
            .lit("(no new items in feed `")
            .ident(PeerFieldLabel::FeedName, feed_name)
            .lit("`)")
            .finish();
    } else {
        for item in &selected_items {
            let source_report = report_by_sid.get(item.source_sid.as_str()).copied();
            match &item.payload {
                SelectedItemPayload::Public(page_item) => {
                    push_feed_public_item_plain(
                        &mut out,
                        item,
                        page_item,
                        source_report,
                        sender_usernames,
                        cmd_globals,
                    );
                }
                SelectedItemPayload::Private(val) => {
                    let group_name = source_report.and_then(|r| r.group_name.as_ref());
                    push_private_item_plain(&mut out, item, val, group_name, sender_usernames);
                }
            }
        }
    }
    out.header()
        .lit("## Sources (")
        .usize(reports.len())
        .lit(")")
        .finish();
    for rep in reports {
        push_source_report_line(&mut out, rep, sender_usernames);
        if let Some(ref name) = rep.group_name {
            name.push_text(&mut out);
        }
    }
    let rendered = out.finish_always_wrapped(&crate::cmd_feed::feed_fence_source(feed_name))?;
    let mut out_stream = std::io::stdout().lock();
    let ok = writeln!(out_stream, "{rendered}").is_ok() && out_stream.flush().is_ok();
    Ok((ok, emitted_ids))
}
