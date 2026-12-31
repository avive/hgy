//! `hgy group read --latest <n>` and `hgy dm read --latest <n>`.
//!
//! The read has two parts, both paged through [`ingest_mls_channel_page_with_options`] in
//! [`MlsIngestMode::InteractiveCatchupPage`]. The new part goes forward from the last message this
//! device has read, to the end or to its own limit (40 pages, 512 messages, 4 MiB). When that
//! gives fewer than `n` readable messages, the old part goes back through messages read before,
//! newest first, in windows ([`crate::mls_latest_window`]), for at most 40 pages. Held items are
//! trimmed to the newest `n` after every page, reactions are folded once at the end, and
//! [`emit_and_finish_mls_read`] prints.

use crate::blocking_io::load_keystore_async;
use crate::client::CliError;
use crate::cmd_dm_opening::opening_counts_as_read;
use crate::cmd_doctor::ResolvedCommandGlobals;
use crate::cmd_inbox_unread::state::{
    dm_id_of_group_async, explicit_ack_raw, resolve_unread_cursor,
};
use crate::ctx::Ctx;
use crate::inbox_filter::InboxFilterEngine;
use crate::key_check::signers::Signers;
use crate::keystore::LocalKeystoreState;
use crate::member_notice::JoinedAgents;
use crate::mls_cache_render::{ReactionDecodeInput, fold_latest_reactions_async};
use crate::mls_chat::{
    ForegroundReadProofContext, LatestBacklogJsonMeta, MlsChatTarget, MlsIngestMode,
    MlsIngestOutcome, MlsIngestedPage, MlsLoopReactionEvent, MlsOutputTimerMeta, MlsReadArgs,
    MlsReadCommitHandle, MlsReadExecOptions, MlsReadPrintInput, OutputDeadlineSpec,
    emit_and_finish_mls_read, ingest_mls_channel_page_with_options, is_retryable_decrypt_status,
};
use crate::mls_latest_window::{
    CachedHistory, NextWindow, OldWindow, WindowRequest, start_of_missing,
};
use crate::mls_state::{
    MAX_CACHED_MLS_MESSAGE_BYTES, SERVER_MAX_MESSAGES_PAGE_BYTES,
    WORST_CASE_PENDING_MSG_JSON_BYTES, max_cached_mls_messages,
};
use crate::mls_sync::{MlsSession, now_unix_ms};
use crate::payment_commitment_cli::fetch_self_payable_x402_address_best_effort;
use crate::{GlobalOpts, require_passphrase_async};
use bba_proto::{DmViewDto, ErrorCode, IdKind, MlsOrphanReaction, format_typed_id, parse_typed_id};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use zeroize::Zeroizing;

/// How many pages the new part and the old part may each take.
pub(crate) const MAX_LATEST_PART_PAGES: usize = 40;
/// The most messages one page can ask for.
const MAX_PAGE_MESSAGES: usize = 200;

#[cfg(feature = "test-doubles")]
fn max_latest_part_pages() -> usize {
    std::env::var("HGY_TEST_MAX_LATEST_PAGES")
        .ok()
        .and_then(|v| v.parse::<usize>().ok())
        .filter(|&n| n > 0)
        .map(|n| n.min(MAX_LATEST_PART_PAGES))
        .unwrap_or(MAX_LATEST_PART_PAGES)
}

#[cfg(not(feature = "test-doubles"))]
const fn max_latest_part_pages() -> usize {
    MAX_LATEST_PART_PAGES
}

#[derive(Debug, Clone)]
pub(crate) struct MlsLatestReadArgs {
    pub latest: usize,
    /// `--unread` was given, also when nothing is acknowledged yet.
    pub unread: bool,
    /// The acknowledged message `--unread` starts from.
    pub unread_ack: Option<String>,
    pub suppress_opening_message: bool,
    pub include_filtered: bool,
    pub no_filter: bool,
    pub topic: Option<String>,
    pub opening_dm: Option<DmViewDto>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum StopReason {
    Count,
    Bytes,
    Pages,
    /// The store for messages that wait to be printed is full. The server may hold newer ones.
    StoreFull,
}

struct CaughtUpItem {
    msg_id: String,
    raw_id: Option<u64>,
    seq: usize,
    deadline: Option<u64>,
    server_deadline: OutputDeadlineSpec,
    val: Value,
    timer_meta: Option<MlsOutputTimerMeta>,
    is_clean_countable: bool,
    must_print: bool,
    /// Its stored copy goes once this row was printed: a message shown from the kept store, or the
    /// final notice that it can't be decrypted any more. Never one a hook held back.
    drop_kept_after_print: bool,
}

impl CaughtUpItem {
    /// A readable message outside the part read without a hole: a page took it from a local store,
    /// or its window was not finished. It counts once a window has reached it.
    fn is_held_apart(&self, read_from_raw: u64) -> bool {
        self.raw_id.is_some_and(|raw| raw <= read_from_raw)
    }

    fn counts(&self, read_from_raw: u64) -> bool {
        self.is_clean_countable && !self.is_held_apart(read_from_raw)
    }
}

/// A window of older messages while its pages are read.
struct OldPart {
    window: OldWindow,
    cursor: String,
    on_first_page: bool,
    start_is_contiguous: bool,
    fresh_wire_items: Vec<(u64, String)>,
}

fn target_channel_id(target: &MlsChatTarget) -> &str {
    match target {
        MlsChatTarget::Dm { channel_id, .. } | MlsChatTarget::Channel { channel_id } => channel_id,
    }
}

fn target_dm_id(target: &MlsChatTarget) -> Option<&str> {
    match target {
        MlsChatTarget::Dm { dm_id, .. } => Some(dm_id.as_str()),
        MlsChatTarget::Channel { .. } => None,
    }
}

fn page_limit_from_budget(
    used_msgs: usize,
    used_bytes: usize,
    cache_cap: usize,
) -> Result<usize, StopReason> {
    let rem_slots = cache_cap.saturating_sub(used_msgs);
    if rem_slots == 0 {
        return Err(StopReason::Count);
    }
    let rem_bytes = MAX_CACHED_MLS_MESSAGE_BYTES.saturating_sub(used_bytes);
    let max_by_bytes = if rem_bytes >= SERVER_MAX_MESSAGES_PAGE_BYTES {
        rem_slots
    } else {
        rem_slots.min(rem_bytes / WORST_CASE_PENDING_MSG_JSON_BYTES)
    };
    if max_by_bytes == 0 {
        return Err(StopReason::Bytes);
    }
    Ok(max_by_bytes.min(MAX_PAGE_MESSAGES))
}

/// Keep the newest `latest` countable messages and everything that must be printed. With
/// `--unread`, nothing at or below the acknowledgement stays: it is neither shown nor counted, and
/// its stored copy waits for an ordinary read. A message cut here that still takes a place in the
/// kept store moves to `cut_but_stored`: if that store fills up, it has to be printed after all.
fn trim_caught_up(
    caught_up: &mut Vec<CaughtUpItem>,
    latest: usize,
    unread_raw_bound: Option<u64>,
    read_from_raw: u64,
    cut_but_stored: &mut Vec<CaughtUpItem>,
) {
    if let Some(bound) = unread_raw_bound {
        caught_up.retain(|it| it.raw_id.is_none_or(|raw| raw > bound));
    }
    caught_up.sort_by_key(|it| (it.raw_id.unwrap_or(u64::MAX), it.seq));
    let counted = count_messages(caught_up, read_from_raw);
    if counted < latest {
        return;
    }
    let mut surplus = counted - latest;
    let (kept, cut): (Vec<_>, Vec<_>) = std::mem::take(caught_up).into_iter().partition(|it| {
        if !it.counts(read_from_raw) {
            // What is held apart is older than the `latest` messages found.
            return it.must_print;
        }
        let is_surplus = surplus > 0;
        surplus = surplus.saturating_sub(1);
        it.must_print || !is_surplus
    });
    *caught_up = kept;
    cut_but_stored.extend(cut.into_iter().filter(|it| it.drop_kept_after_print));
}

/// See [`CachedHistory::older_messages`]. A held message that prints in any case needs no window.
fn older_messages(
    cached: &CachedHistory,
    caught_up: &[CaughtUpItem],
    prepared_ids: &HashSet<String>,
    read_from_raw: u64,
    unread_raw_bound: Option<u64>,
) -> Vec<u64> {
    let held = caught_up
        .iter()
        .filter(|it| it.is_clean_countable && !it.must_print && it.is_held_apart(read_from_raw))
        .filter_map(|it| it.raw_id);
    cached.older_messages(prepared_ids, held, read_from_raw, unread_raw_bound)
}

/// Whether `--unread` hides what this ID names.
fn is_acked(msg_id: &str, unread_raw_bound: Option<u64>) -> bool {
    unread_raw_bound
        .is_some_and(|bound| parse_typed_id(IdKind::Event, msg_id).is_ok_and(|raw| raw <= bound))
}

fn count_messages(caught_up: &[CaughtUpItem], read_from_raw: u64) -> usize {
    caught_up
        .iter()
        .filter(|it| it.counts(read_from_raw))
        .count()
}

pub(crate) async fn run_mls_read_latest(
    opts: &GlobalOpts,
    target: &MlsChatTarget,
    args: &MlsLatestReadArgs,
    ks: LocalKeystoreState,
) -> Result<(), CliError> {
    let pass = require_passphrase_async(opts).await?;
    let cmd_globals = ResolvedCommandGlobals::resolve_async(opts).await?;
    let _post_decrypt_cfg = crate::hooks_runtime::load_post_decrypt_config_async(opts).await?;
    let mut ctx = Ctx::from_keystore(opts, pass, ks);
    let channel_id = target_channel_id(target).to_string();
    let unread_cursor = match args.unread_ack.as_deref() {
        Some(ack) => resolve_unread_cursor(&mut ctx, &channel_id, ack).await?,
        None => None,
    };
    let unread_explicit_ack_raw = explicit_ack_raw(args.unread_ack.as_deref());
    let dm_id = target_dm_id(target).map(str::to_string);

    let filter_engine = if args.no_filter {
        None
    } else {
        let self_agent_id = ctx.ks.agent_id.clone().unwrap_or_default();
        Some(InboxFilterEngine::load(self_agent_id, &mut ctx).await?)
    };

    let cache_cap = max_cached_mls_messages();
    let max_part_pages = max_latest_part_pages();
    let unread_cursor_raw = unread_cursor
        .as_deref()
        .and_then(|id| parse_typed_id(IdKind::Event, id).ok());
    let unread_raw_bound = unread_explicit_ack_raw.or(unread_cursor_raw);

    // `wm_raw` is the last message this device has read without a gap, 0 before its first read.
    let (wm_raw, kept_ids_at_start) =
        if let Some(sess) = MlsSession::open_if_exists_async(opts, &ctx.ks, pass, None).await? {
            let wm = sess
                .state
                .unfiltered_read_watermark(&channel_id)
                .map_or(0, |w| w.max_event_id);
            let kept_keys: HashSet<String> = sess
                .state
                .pending_undecrypted_messages
                .get(&channel_id)
                .map(|list| {
                    list.iter()
                        .filter(|e| !crate::mls_state::is_staged_burned_pending_entry(e))
                        .map(|e| e.msg_id.clone())
                        .collect()
                })
                .unwrap_or_default();
            (wm, kept_keys)
        } else {
            (0, HashSet::new())
        };
    let is_topic_read = args.topic.is_some();

    // The new part. Its cursor and flags never come from a window of older messages, unless that
    // window ran on into messages that arrived meanwhile.
    let mut new_cursor: Option<String> = if is_topic_read {
        unread_cursor.clone()
    } else {
        (wm_raw > 0).then(|| format_typed_id(IdKind::Event, wm_raw))
    };
    let mut last_saved_next_since: Option<String> = new_cursor.clone();
    let mut newest_read_raw = wm_raw;
    let mut new_pages = 0usize;
    let mut new_msgs = 0usize;
    let mut new_bytes = 0usize;

    // The old part. Everything after `read_from_raw` was read without a hole. A topic read has no
    // old part.
    let mut old_part: Option<OldPart> = None;
    let mut old_pages = 0usize;
    let mut read_from_raw = if is_topic_read { 0 } else { wm_raw };
    let mut old_end_raw = wm_raw;
    let mut newest_only = false;
    let mut history: Option<CachedHistory> = None;
    let mut left_out_older = false;
    let mut read_whole_history = is_topic_read || wm_raw == 0;

    let mut page_idx = 0usize;
    let mut prepared_ids: HashSet<String> = HashSet::new();
    // Messages that could not be kept for a later read, so this one prints them.
    let mut unpinned_ids: HashSet<String> = HashSet::new();

    // What the read proof is built from: the rows of the new part and of every finished window.
    let mut proof_usable = true;
    let mut proof_start_is_contiguous = false;
    let mut proven_raw: Option<u64> = None;
    let mut proof_wire_items: Vec<(u64, String)> = Vec::new();
    let mut proof_reaction_targets: HashMap<String, String> = HashMap::new();
    let mut proof_cached_targets: BTreeSet<String> = BTreeSet::new();

    let mut caught_up: Vec<CaughtUpItem> = Vec::new();
    let mut cut_but_stored: Vec<CaughtUpItem> = Vec::new();
    let mut seq_counter = 0usize;
    let mut loop_reaction_events: BTreeMap<String, MlsLoopReactionEvent> = BTreeMap::new();
    let mut this_read_reaction_ids: HashSet<String> = HashSet::new();
    let mut all_recovered_displayed: HashMap<String, (Option<u64>, String)> = HashMap::new();
    let mut new_announcement_ids: HashSet<String> = HashSet::new();
    let mut joined_agents = JoinedAgents::default();
    let mut name_lookup_budget = crate::key_check::names::NameLookupBudget::new();
    let mut suppressed_filtered_ids: HashSet<String> = HashSet::new();

    let mut page_emitted_stderr_command = false;
    let mut saw_invalid_msg_id = false;
    let mut last_epoch: Option<u64> = None;
    let mut last_first_join_epoch: Option<u64> = None;
    let mut is_1on1_dm = dm_id.is_some();
    let mut server_clock = None;
    let mut last_drain_local_pending_only = false;
    let mut last_epoch_advance_deferred = false;
    let mut last_pagination_epoch_advance_deferred = false;
    let mut last_topic_epoch_advance_deferred = false;
    let mut last_deferred_by_scheduled_dm = false;
    let mut oldest_set_aside_msg_id: Option<String> = None;
    let mut stop_reason: Option<StopReason> = None;
    let mut opening_item_from_page0: Option<Value> = None;
    let mut is_unbootstrapped_opening_dm = false;

    let mut sync_error: Option<CliError> = None;
    let mut first_key_lookup_error: Option<CliError> = None;
    let mut save_error: Option<CliError> = None;
    let mut recovery_save_err: Option<CliError> = None;
    let mut step1_failed_write_err: Option<CliError> = None;
    let mut ingest_loop_err: Option<CliError> = None;
    let mut failed_in_old_part = false;
    let mut store_is_blocked = false;
    let mut screening_freed_places = false;

    loop {
        let (since, page_limit, starts_part) = if let Some(ref part) = old_part {
            if old_pages >= max_part_pages {
                left_out_older = true;
                break;
            }
            (
                Some(part.cursor.clone()),
                MAX_PAGE_MESSAGES,
                part.on_first_page,
            )
        } else {
            let within_limits = if new_pages >= max_part_pages {
                Err(StopReason::Pages)
            } else {
                page_limit_from_budget(new_msgs, new_bytes, cache_cap)
            };
            match within_limits {
                Ok(limit) => (new_cursor.clone(), limit, new_pages == 0),
                Err(reason) => {
                    stop_reason = Some(reason);
                    break;
                }
            }
        };

        let page_args = MlsReadArgs {
            since,
            limit: Some(page_limit),
            include_filtered: args.include_filtered,
            no_filter: args.no_filter,
            topic: args.topic.clone(),
            stream_owner_agent_id: None,
            opening_dm: (page_idx == 0).then(|| args.opening_dm.clone()).flatten(),
        };
        let recovery_since = if args.unread { unread_raw_bound } else { None };
        let load_recovery = page_idx == 0 && (args.include_filtered || args.no_filter);
        let exec_opts = MlsReadExecOptions {
            unread_verified_since: starts_part && unread_cursor.is_some(),
            unread_explicit_ack_raw: starts_part.then_some(unread_explicit_ack_raw).flatten(),
            suppress_opening_message: args.suppress_opening_message,
            preloaded_filter_engine: filter_engine.as_ref(),
            recovery_since_override: Some(recovery_since),
            load_recovery_items_override: Some(load_recovery),
            skip_prepared_ids: Some(&prepared_ids),
            name_lookup_budget: Some(&mut name_lookup_budget),
            cmd_globals: Some(&cmd_globals),
            ..Default::default()
        };

        let outcome = match ingest_mls_channel_page_with_options(
            opts,
            target,
            &page_args,
            MlsIngestMode::InteractiveCatchupPage,
            exec_opts,
        )
        .await
        {
            Ok(o) => o,
            Err(err) => {
                if page_idx == 0 {
                    return Err(err);
                }
                failed_in_old_part = old_part.is_some();
                ingest_loop_err = Some(err);
                break;
            }
        };

        let mut page: MlsIngestedPage = match outcome {
            MlsIngestOutcome::NoSpace {
                reason,
                kept_avail_slots,
                kept_avail_bytes,
                muted_avail_slots,
                muted_avail_bytes,
                holding_channels,
            } => {
                let hint_chns = if holding_channels.is_empty() {
                    "other groups/DMs".to_string()
                } else {
                    holding_channels.join(", ")
                };
                let err = CliError::local(
                    ErrorCode::ServiceUnavailable,
                    format!(
                        "local kept/muted store is at irreplaceable capacity ({reason}; kept_slots={kept_avail_slots}, kept_bytes={kept_avail_bytes}, muted_slots={muted_avail_slots}, muted_bytes={muted_avail_bytes}; held by {hint_chns}); read or drain those groups/DMs first before consuming more pages on {channel_id}"
                    ),
                )
                .with_hint("retention_full");
                if page_idx == 0 {
                    return Err(err);
                }
                failed_in_old_part = old_part.is_some();
                ingest_loop_err = Some(err);
                break;
            }
            MlsIngestOutcome::Page(p) => *p,
        };

        let page_size = page.page_limit;
        let last_row_raw = page
            .server_wire_rows
            .iter()
            .map(|&(raw, _)| raw)
            .max()
            .unwrap_or(0);
        let reads_new_rows = old_part.is_none() || last_row_raw > newest_read_raw;
        if old_part.is_some() {
            old_pages += 1;
        } else {
            new_pages += 1;
        }
        for &(raw, bytes) in &page.server_wire_rows {
            if old_part.is_none() || raw > newest_read_raw {
                new_msgs += 1;
                new_bytes = new_bytes.saturating_add(bytes);
            }
        }
        newest_read_raw = newest_read_raw.max(last_row_raw);

        page_emitted_stderr_command |= page.emitted_stderr_command;
        let page_has_invalid_msg_id = page.has_invalid_msg_id;
        saw_invalid_msg_id |= page_has_invalid_msg_id;
        last_epoch = page.mls_epoch;
        if last_first_join_epoch.is_none() {
            last_first_join_epoch = page.first_join_epoch;
        }
        is_1on1_dm = is_1on1_dm || page.is_1on1_dm;
        if page.server_clock.is_some() {
            server_clock = page.server_clock;
        }
        new_announcement_ids.extend(std::mem::take(&mut page.new_announcement_ids));
        joined_agents.add(std::mem::take(&mut page.joined_agents));
        suppressed_filtered_ids.extend(std::mem::take(&mut page.suppressed_filtered_ids));

        let page_step1_failed = page.step1_failed_write_err.is_some();
        let page_save_failed = page.save_error.is_some();
        if let Some(err) = page.step1_failed_write_err.take()
            && step1_failed_write_err.is_none()
        {
            step1_failed_write_err = Some(err);
        }
        if let Some(err) = page.recovery_save_err.take()
            && recovery_save_err.is_none()
        {
            recovery_save_err = Some(err);
        }
        if let Some(err) = page.sync_error.take()
            && sync_error.is_none()
        {
            sync_error = Some(err);
        }
        if let Some(err) = page.first_key_lookup_error.take()
            && first_key_lookup_error.is_none()
        {
            first_key_lookup_error = Some(err);
        }
        if let Some(err) = page.save_error.take()
            && save_error.is_none()
        {
            save_error = Some(err);
        }

        let any_page_err = step1_failed_write_err.is_some()
            || recovery_save_err.is_some()
            || sync_error.is_some()
            || first_key_lookup_error.is_some()
            || save_error.is_some();

        last_drain_local_pending_only |= page.drain_local_pending_only;
        if reads_new_rows {
            last_epoch_advance_deferred = page.epoch_advance_deferred;
            last_pagination_epoch_advance_deferred = page.pagination_epoch_advance_deferred;
            last_topic_epoch_advance_deferred = page.topic_epoch_advance_deferred;
            last_deferred_by_scheduled_dm = page.deferred_by_scheduled_dm;
        }
        oldest_set_aside_msg_id = page.oldest_set_aside_msg_id.clone();

        if page_idx == 0 && page.is_unbootstrapped_opening_dm {
            is_unbootstrapped_opening_dm = true;
            opening_item_from_page0 = page.opening_item.take();
        }
        match page.fg_proof_context.take() {
            Some(proof) => {
                if page_idx == 0 {
                    proof_start_is_contiguous = proof.start_is_contiguous;
                    proven_raw = proof.prev_foreground_read_raw;
                }
                proof_reaction_targets.extend(proof.fresh_reaction_targets);
                proof_cached_targets.extend(proof.earlier_cached_targets);
                match old_part {
                    Some(ref mut part) => {
                        if part.on_first_page {
                            part.start_is_contiguous = proof.start_is_contiguous;
                        }
                        part.fresh_wire_items.extend(proof.fresh_wire_items);
                    }
                    None => proof_wire_items.extend(proof.fresh_wire_items),
                }
            }
            None => proof_usable = false,
        }

        for ev in page.run_reaction_events {
            this_read_reaction_ids.insert(ev.msg_id.clone());
            loop_reaction_events.insert(ev.msg_id.clone(), ev);
        }
        let page_expired_set: HashSet<String> =
            page.expired_undecrypted_ids.iter().cloned().collect();
        let page_recovered_set: HashSet<String> = page
            .recovered_displayed_msg_ids
            .iter()
            .map(|(dl, id)| {
                all_recovered_displayed.insert(id.clone(), (*dl, id.clone()));
                id.clone()
            })
            .collect();
        let page_drop_after_print: HashSet<String> = page
            .commit_handle
            .printed_timer_msg_ids()
            .iter()
            .cloned()
            .collect();
        // A message that is in plaintext now replaces the notice an earlier page gave for it, also
        // when it turns out to be muted or a reaction and so has no item of its own.
        let page_prepared: HashSet<String> = std::mem::take(&mut page.prepared_msg_ids)
            .into_iter()
            .collect();
        caught_up.retain(|it| !page_prepared.contains(&it.msg_id));
        prepared_ids.extend(page_prepared.iter().cloned());
        let page_unpinned = std::mem::take(&mut page.unpinned_msg_ids);

        let (cached_keys_after_page, kept_keys_after_page, store_can_be_freed) = {
            let st = page.commit_handle.state();
            let cached_keys: HashSet<String> = st.cached_messages.keys().cloned().collect();
            let kept_keys: HashSet<String> = st
                .pending_undecrypted_messages
                .get(&channel_id)
                .map(|list| {
                    list.iter()
                        .filter(|e| !crate::mls_state::is_staged_burned_pending_entry(e))
                        .map(|e| e.msg_id.clone())
                        .collect()
                })
                .unwrap_or_default();
            let can_be_freed = st
                .pending_undecrypted_messages
                .get(&channel_id)
                .is_some_and(|list| {
                    list.iter().any(|e| {
                        !crate::mls_state::is_staged_burned_pending_entry(e)
                            && ((e.decrypted_plaintext.is_some() && !e.hook_deferred)
                                || crate::mls_state::is_past_gen_unreadable_pending_entry(e))
                    })
                });
            (cached_keys, kept_keys, can_be_freed)
        };

        for (deadline, val) in page.output_items {
            let Some(mid) = val["msg_id"].as_str().map(str::to_string) else {
                continue;
            };
            let raw_id = parse_typed_id(IdKind::Event, &mid).ok();
            let timer_meta = page.output_timer_meta.get(&mid).copied();
            let server_deadline = page
                .output_server_deadlines
                .get(&mid)
                .copied()
                .unwrap_or_default();
            let is_clean_countable = page.output_clean_readable_ids.contains(&mid);
            let is_dar0 = timer_meta.is_some_and(|m| m.delete_after_read_ms == Some(0));
            let is_explicit_timer = timer_meta
                .is_some_and(|m| m.delete_after_read_ms.is_some() || m.expires_in_ms.is_some());
            let is_recovered = page_recovered_set.contains(&mid);
            let is_quarantined_or_deferred_hook = val["quarantined"].as_bool() == Some(true)
                || val["hook_deferred"].as_bool() == Some(true);
            let is_expired_notice = page_expired_set.contains(&mid);
            let is_deferred_notice = val["decrypt_status"]
                .as_str()
                .is_some_and(is_retryable_decrypt_status);
            let drop_kept_after_print = page_drop_after_print.contains(&mid)
                && val["hook_deferred"].as_bool() != Some(true);
            let is_past_gen_notice = val["decrypt_status"].as_str()
                == Some("unavailable_past_generation_forward_secrecy");
            let is_above_old_wm = raw_id.is_none_or(|r| r > wm_raw);
            let is_notice = !is_clean_countable;
            let still_cached = cached_keys_after_page.contains(&mid);
            let still_kept = kept_keys_after_page.contains(&mid);
            let not_saved_this_page = page_step1_failed || page_save_failed;
            let must_print = is_dar0
                || is_recovered
                || is_quarantined_or_deferred_hook
                || is_expired_notice
                || is_deferred_notice
                || is_past_gen_notice
                || (is_notice && (is_above_old_wm || kept_ids_at_start.contains(&mid)))
                || (is_explicit_timer && (not_saved_this_page || !still_kept))
                || (!is_explicit_timer
                    && kept_ids_at_start.contains(&mid)
                    && (is_clean_countable || !still_kept || not_saved_this_page))
                || (is_clean_countable && !still_cached)
                || page_unpinned.contains(&mid);

            // A notice about a message that an earlier read already reported.
            if is_notice && !must_print {
                continue;
            }

            if let Some(pos) = caught_up.iter().position(|it| it.msg_id == mid) {
                caught_up[pos] = CaughtUpItem {
                    msg_id: mid,
                    raw_id,
                    seq: caught_up[pos].seq,
                    deadline,
                    server_deadline,
                    val,
                    timer_meta,
                    is_clean_countable,
                    must_print,
                    drop_kept_after_print,
                };
            } else {
                let seq = seq_counter;
                seq_counter += 1;
                caught_up.push(CaughtUpItem {
                    msg_id: mid,
                    raw_id,
                    seq,
                    deadline,
                    server_deadline,
                    val,
                    timer_meta,
                    is_clean_countable,
                    must_print,
                    drop_kept_after_print,
                });
            }
        }

        let page_next_since = if page_has_invalid_msg_id {
            None
        } else {
            page.effective_next_since
                .as_deref()
                .and_then(crate::mls_chat::checked_event_cursor)
                .map(|(_, canon)| canon)
        };
        let server_has_more = page
            .server_page_has_more
            .unwrap_or(page.server_page_msg_count >= page.page_limit);
        let page_empty = page.server_page_empty;
        let page_drain_only = page.drain_local_pending_only;

        page.commit_handle
            .settle_budget_reservation_only(pass)
            .await;

        if reads_new_rows
            && !page_step1_failed
            && !page_save_failed
            && !page_has_invalid_msg_id
            && let Some(ref ns) = page_next_since
        {
            last_saved_next_since = Some(ns.clone());
        }
        unpinned_ids.extend(page_unpinned);
        page_idx += 1;

        if any_page_err || page_has_invalid_msg_id {
            failed_in_old_part = old_part.is_some();
            break;
        }
        if page_drain_only {
            left_out_older = old_part.is_some();
            if old_part.is_none() {
                // The kept store is full. Only what is printed leaves it, so every message that
                // takes a place there prints, whichever page prepared it.
                caught_up.append(&mut cut_but_stored);
                for it in &mut caught_up {
                    it.must_print |= it.drop_kept_after_print;
                }
                read_whole_history = true;
                // Printing one of them frees a place, in this read or, for one that `--unread`
                // hides, in an ordinary one. A hook that rejected one has freed a place already.
                // Without either, the same read would end here again.
                screening_freed_places = page_prepared
                    .iter()
                    .any(|id| !kept_keys_after_page.contains(id));
                if store_can_be_freed || screening_freed_places {
                    stop_reason = Some(StopReason::StoreFull);
                } else {
                    store_is_blocked = true;
                    let mut err = CliError::local(
                        ErrorCode::ServiceUnavailable,
                        format!(
                            "the local store is full on {channel_id}, and nothing in it can be shown now: a `[post_decrypt]` hook held the messages back, or they can't be decrypted yet; repair the hook, then read again"
                        ),
                    )
                    .with_hint("retention_full");
                    err.body.retryable = false;
                    ingest_loop_err = Some(err);
                }
            }
            break;
        }

        match old_part.take() {
            None => {
                history = None;
                let next_cursor = page_next_since.filter(|next| {
                    let next_raw = parse_typed_id(IdKind::Event, next).unwrap_or(0);
                    let prev_raw = new_cursor
                        .as_deref()
                        .and_then(|s| parse_typed_id(IdKind::Event, s).ok())
                        .unwrap_or(0);
                    server_has_more && !page_empty && next_raw > prev_raw
                });
                if next_cursor.is_some() {
                    new_cursor = next_cursor;
                    trim_caught_up(
                        &mut caught_up,
                        args.latest,
                        unread_raw_bound,
                        read_from_raw,
                        &mut cut_but_stored,
                    );
                    continue;
                }
            }
            Some(mut part) => {
                if page_empty || !server_has_more || last_row_raw >= old_end_raw {
                    read_from_raw = part.window.start_raw;
                    old_end_raw = read_from_raw.saturating_add(1);
                    newest_only = false;
                    proof_start_is_contiguous |= part.start_is_contiguous;
                    proof_wire_items.append(&mut part.fresh_wire_items);
                    if reads_new_rows && server_has_more {
                        new_cursor = last_saved_next_since.clone();
                        trim_caught_up(
                            &mut caught_up,
                            args.latest,
                            unread_raw_bound,
                            read_from_raw,
                            &mut cut_but_stored,
                        );
                        continue;
                    }
                } else if part.window.holds_several {
                    // Its messages stay held apart, already prepared, until a window reaches them.
                    newest_only = true;
                } else if let Some(next) = page_next_since {
                    part.cursor = next;
                    part.on_first_page = false;
                    old_part = Some(part);
                    continue;
                }
            }
        }

        trim_caught_up(
            &mut caught_up,
            args.latest,
            unread_raw_bound,
            read_from_raw,
            &mut cut_but_stored,
        );
        if read_whole_history {
            break;
        }
        if history.is_none() {
            let snapshot = MlsSession::open_if_exists_async(opts, &ctx.ks, pass, None)
                .await?
                .map(|sess| {
                    let now_hist = now_unix_ms();
                    (
                        CachedHistory::snapshot_inputs(&sess.state, &channel_id, now_hist),
                        now_hist,
                    )
                });
            if let Some((inputs, now_hist)) = snapshot {
                let filter_snap = (!args.include_filtered && !args.no_filter)
                    .then(|| {
                        filter_engine
                            .as_ref()
                            .map(InboxFilterEngine::local_unread_snapshot)
                    })
                    .flatten();
                history = Some(
                    CachedHistory::load_from_inputs_async(
                        inputs,
                        dm_id.is_some(),
                        filter_snap,
                        args.include_filtered,
                        args.no_filter,
                        now_hist,
                    )
                    .await?,
                );
            }
        }
        let Some(ref cached) = history else {
            break;
        };
        let older = older_messages(
            cached,
            &caught_up,
            &prepared_ids,
            read_from_raw,
            unread_raw_bound,
        );
        match cached.next_window(&WindowRequest {
            older: &older,
            missing: args
                .latest
                .saturating_sub(count_messages(&caught_up, read_from_raw)),
            end_raw: old_end_raw,
            page_limit: page_size,
            pages_left: max_part_pages.saturating_sub(old_pages),
            newest_only,
            settled_raw: proven_raw.max(unread_explicit_ack_raw),
        }) {
            NextWindow::Read(window) => {
                old_part = Some(OldPart {
                    window,
                    cursor: format_typed_id(IdKind::Event, window.start_raw),
                    on_first_page: true,
                    start_is_contiguous: false,
                    fresh_wire_items: Vec::new(),
                });
            }
            NextWindow::Enough => break,
            NextWindow::NothingOlder => {
                read_whole_history = older.is_empty() && !saw_invalid_msg_id;
                left_out_older = !older.is_empty();
                break;
            }
            NextWindow::OutOfPages => {
                left_out_older = true;
                break;
            }
        }
    }

    let missing = args
        .latest
        .saturating_sub(count_messages(&caught_up, read_from_raw));
    let missing_from: Option<String> = history
        .as_ref()
        .filter(|_| left_out_older || failed_in_old_part)
        .and_then(|cached| {
            let older = older_messages(
                cached,
                &caught_up,
                &prepared_ids,
                read_from_raw,
                unread_raw_bound,
            );
            start_of_missing(&older, missing)
        })
        .map(|raw| format_typed_id(IdKind::Event, raw));
    if !read_whole_history {
        caught_up.retain(|it| it.must_print || !it.is_held_apart(read_from_raw));
    } else {
        read_from_raw = 0;
    }

    let any_err = step1_failed_write_err.is_some()
        || recovery_save_err.is_some()
        || sync_error.is_some()
        || first_key_lookup_error.is_some()
        || save_error.is_some()
        || ingest_loop_err.is_some();
    let offline_partial = any_err;
    let backlog_limit_reached = !any_err
        && !saw_invalid_msg_id
        && (stop_reason == Some(StopReason::StoreFull)
            || (stop_reason.is_some() && last_saved_next_since.is_some()));

    // Reload keystore once after catch-up so token changes during the loop are preserved, then
    // snapshot non-expired cached_messages, release the MLS state lock, and fold reactions once in
    // a blocking worker from cached_messages + loop reaction events.
    ctx.ks = load_keystore_async(&opts.keystore_path, pass).await?;
    let now_fold = now_unix_ms();
    let known_target_ids: BTreeSet<String> = caught_up.iter().map(|it| it.msg_id.clone()).collect();
    let mut cached_reaction_inputs: Vec<ReactionDecodeInput> = Vec::new();

    let mut most_skipped_in: Option<String> = None;
    if let Some(sess) = MlsSession::open_if_exists_async(opts, &ctx.ks, pass, None).await? {
        most_skipped_in = sess
            .state
            .channel_with_most_latest_pins()
            .map(str::to_string);
        let final_cached_ids: HashSet<String> =
            sess.state.cached_messages.keys().cloned().collect();
        let final_kept_ids: HashSet<String> = sess
            .state
            .pending_undecrypted_messages
            .get(&channel_id)
            .map(|list| {
                list.iter()
                    .filter(|e| !crate::mls_state::is_staged_burned_pending_entry(e))
                    .map(|e| e.msg_id.clone())
                    .collect()
            })
            .unwrap_or_default();
        for it in &mut caught_up {
            let is_explicit_timer = it
                .timer_meta
                .is_some_and(|m| m.delete_after_read_ms.is_some() || m.expires_in_ms.is_some());
            if (it.is_clean_countable && !final_cached_ids.contains(&it.msg_id))
                || (is_explicit_timer && !final_kept_ids.contains(&it.msg_id))
            {
                it.must_print = true;
            }
        }
        for cached in sess.state.cached_messages.values() {
            if cached.channel_id != channel_id
                || cached.is_scheduled_placeholder
                || cached.expires_at_ms.is_some_and(|exp| exp <= now_fold)
            {
                continue;
            }
            cached_reaction_inputs.push(ReactionDecodeInput {
                msg_id: cached.event_id.clone(),
                sender_agent_id: cached.sender_agent_id.clone(),
                created_at_ms: cached.created_at_ms,
                expires_at_ms: cached.expires_at_ms,
                raw_payload_bytes: Zeroizing::new(cached.raw_payload_bytes.clone()),
            });
        }
    }
    let loop_reaction_inputs: Vec<ReactionDecodeInput> = loop_reaction_events
        .into_values()
        .map(|ev| ReactionDecodeInput {
            msg_id: ev.msg_id,
            sender_agent_id: ev.sender_agent_id,
            created_at_ms: ev.created_at_ms,
            expires_at_ms: None,
            raw_payload_bytes: Zeroizing::new(ev.payload_bytes),
        })
        .collect();
    let (folded, known_target_ids) = fold_latest_reactions_async(
        cached_reaction_inputs,
        loop_reaction_inputs,
        known_target_ids,
        now_unix_ms(),
    )
    .await?;
    for it in &mut caught_up {
        if it.val["quarantined"].as_bool() != Some(true)
            && it.val["decrypt_status"].is_null()
            && let Some(map) = it.val.as_object_mut()
        {
            if let Some(counts) = folded.counts_by_target.get(&it.msg_id)
                && !counts.is_empty()
            {
                map.insert("reactions".into(), json!(counts));
            } else {
                map.remove("reactions");
            }
        }
    }
    let filtered_orphans: Vec<MlsOrphanReaction> = folded
        .orphan_reactions
        .into_iter()
        .filter(|o| {
            this_read_reaction_ids.contains(&o.msg_id)
                && !is_acked(&o.msg_id, unread_raw_bound)
                && !known_target_ids.contains(&o.target_msg_id)
        })
        .collect();

    trim_caught_up(
        &mut caught_up,
        args.latest,
        unread_raw_bound,
        read_from_raw,
        &mut cut_but_stored,
    );

    let show_dm_opening = !args.suppress_opening_message
        && unread_raw_bound.is_none()
        && unread_cursor.is_none()
        && !backlog_limit_reached
        && read_whole_history
        && !last_drain_local_pending_only
        && !any_err
        && count_messages(&caught_up, read_from_raw) < args.latest;

    let mut opening_item: Option<Value> = None;
    let mut dm_opening_rendered_dm_id: Option<String> = None;
    if show_dm_opening {
        if is_unbootstrapped_opening_dm {
            if let Some(json_open) = opening_item_from_page0.take() {
                if opening_counts_as_read(&json_open)
                    && let Some(ref d_id) = dm_id
                {
                    dm_opening_rendered_dm_id = Some(d_id.clone());
                }
                opening_item = Some(json_open);
            }
        } else if let Some(ref dm_view) = args.opening_dm {
            let post_decrypt_cfg =
                crate::hooks_runtime::load_post_decrypt_config_async(opts).await?;
            let self_wallet = {
                let (client, ks, _, _) = ctx.parts();
                fetch_self_payable_x402_address_best_effort(client, ks).await
            };
            let self_wallet_ref = self_wallet.as_ref().map(|o| o.as_deref());
            if let Some(rendered_open) =
                crate::cmd_dm_opening::decrypt_and_render_dm_opening_with_wallet(
                    &mut ctx,
                    &mut Signers::default(),
                    dm_view,
                    post_decrypt_cfg.as_ref(),
                    filter_engine.as_ref(),
                    args.include_filtered,
                    self_wallet_ref,
                    now_unix_ms(),
                )
                .await?
            {
                let json_open = crate::cmd_dm_opening::dm_opening_to_json(&rendered_open);
                if opening_counts_as_read(&json_open)
                    && let Some(ref d_id) = dm_id
                {
                    dm_opening_rendered_dm_id = Some(d_id.clone());
                }
                opening_item = Some(json_open);
            }
        }
    }

    new_announcement_ids.retain(|id| !is_acked(id, unread_raw_bound));
    suppressed_filtered_ids.retain(|id| !is_acked(id, unread_raw_bound));
    let total_suppressed_filtered = suppressed_filtered_ids.len();
    // With `--unread`, the oldest message still set aside is one that `--unread` covers.
    if oldest_set_aside_msg_id
        .as_deref()
        .is_some_and(|id| is_acked(id, unread_raw_bound))
    {
        oldest_set_aside_msg_id = caught_up
            .iter()
            .find(|it| {
                it.val["hook_deferred"].as_bool() == Some(true)
                    || it.val["decrypt_status"]
                        .as_str()
                        .is_some_and(is_retryable_decrypt_status)
            })
            .map(|it| it.msg_id.clone());
    }
    if !args.include_filtered && total_suppressed_filtered > 0 {
        crate::cli_eprintln!(
            "filtered {total_suppressed_filtered} message(s) locally; pass --include-filtered or --no-filter within 15 min to inspect"
        );
    }

    let globals_prefix = cmd_globals.prefix();
    let mut emitted_stderr_command = page_emitted_stderr_command;
    let (read_cmd, target_arg) = match dm_id.as_deref() {
        Some(d_id) => (format!("hgy {globals_prefix}dm read"), d_id),
        None => (
            format!("hgy {globals_prefix}group read"),
            channel_id.as_str(),
        ),
    };
    if last_deferred_by_scheduled_dm {
        let resolved_dm = match dm_id {
            Some(ref d) => Some(d.clone()),
            None if !offline_partial => {
                if let Ok(Some(mut sess)) =
                    MlsSession::open_if_exists_async(opts, &ctx.ks, pass, None).await
                {
                    sess.resolve_dm_id_for_channel(&mut ctx, &channel_id).await
                } else {
                    None
                }
            }
            None => None,
        };
        let dm_arg = resolved_dm.as_deref().unwrap_or("<dm_id>");
        emitted_stderr_command = true;
        crate::cli_eprintln!(
            "hgy mls: received scheduled DM message(s) on channel {channel_id}; deferred epoch advance and retained encrypted delivery — run `hgy {globals_prefix}dm read {dm_arg}` to decrypt"
        );
    }

    let printed_unasked = count_messages(&caught_up, read_from_raw).saturating_sub(args.latest);
    let unpinned_printed = caught_up
        .iter()
        .filter(|it| it.counts(read_from_raw))
        .take(printed_unasked)
        .filter(|it| unpinned_ids.contains(&it.msg_id))
        .count();
    if unpinned_printed > 0
        && let Some(ref holder) = most_skipped_in
    {
        let holder_dm = if *holder == channel_id {
            dm_id.clone()
        } else {
            dm_id_of_group_async(opts, &ctx.ks, holder).await
        };
        let (read_holder, ack_target) = match holder_dm {
            Some(d) => (
                format!("hgy {globals_prefix}dm read {d}"),
                format!("dm:{d}"),
            ),
            None => (
                format!("hgy {globals_prefix}group read {holder}"),
                format!("group:{holder}"),
            ),
        };
        emitted_stderr_command = true;
        crate::cli_eprintln!(
            "hgy mls: also printed {unpinned_printed} older message(s) on {channel_id}: this device keeps no more skipped messages; to free room, read the ones skipped before with `{read_holder}`, or run `hgy {globals_prefix}inbox --unread` and acknowledge them with `hgy {globals_prefix}inbox --ack {ack_target}`"
        );
    }

    let filter_flags = match (args.include_filtered, args.no_filter) {
        (_, true) => " --no-filter",
        (true, false) => " --include-filtered",
        (false, false) => "",
    };
    let since_command = |since: &str| match args.topic {
        Some(ref slug) => {
            format!("{read_cmd} {target_arg} --topic {slug} --since {since}{filter_flags}")
        }
        None => format!("{read_cmd} {target_arg} --since {since}{filter_flags}"),
    };
    // Continuing with `--latest` starts at the last message this device has read, so it needs no
    // cursor. It keeps `--unread`, which can't be combined with `--since`. The one exception: when
    // the store is full of acknowledged messages alone, only an ordinary read can print them.
    let frees_no_place = stop_reason == Some(StopReason::StoreFull)
        && !screening_freed_places
        && !caught_up.iter().any(|it| it.drop_kept_after_print);
    let unread_flag = if args.unread && !frees_no_place {
        " --unread"
    } else {
        ""
    };
    let latest_command = format!(
        "{read_cmd} {target_arg}{unread_flag} --latest {}{filter_flags}",
        args.latest
    );
    // A topic read continues by its cursor, never before the acknowledgement.
    let topic_cursor = if saw_invalid_msg_id {
        None
    } else {
        last_saved_next_since
            .as_deref()
            .and_then(crate::mls_chat::checked_event_cursor)
            .map(|(_, saved)| {
                match unread_raw_bound.filter(|_| is_acked(&saved, unread_raw_bound)) {
                    Some(ack) => format_typed_id(IdKind::Event, ack),
                    None => saved,
                }
            })
    };
    let continue_command = if saw_invalid_msg_id {
        None
    } else if is_topic_read {
        topic_cursor.as_deref().map(since_command)
    } else {
        Some(latest_command)
    };
    let next_command = continue_command.clone().filter(|_| backlog_limit_reached);

    if let (Some(reason), Some(cmd)) = (
        backlog_limit_reached.then_some(stop_reason).flatten(),
        next_command.as_deref(),
    ) {
        let cap_desc = match reason {
            StopReason::Count => format!("the {cache_cap}-message local cache limit"),
            StopReason::Bytes => format!(
                "the {} MiB local cache byte limit",
                MAX_CACHED_MLS_MESSAGE_BYTES / (1024 * 1024)
            ),
            StopReason::Pages => format!("the {max_part_pages}-page catch-up limit"),
            StopReason::StoreFull => {
                "the local limit for disappearing messages that wait to be shown".to_string()
            }
        };
        let topic = match args.topic {
            Some(ref slug) => format!(" topic {slug}"),
            None => String::new(),
        };
        let at = match last_saved_next_since {
            Some(ref ns) => format!(" at {ns}"),
            None => String::new(),
        };
        let by_cursor = match last_saved_next_since {
            Some(ref ns) if !args.unread && !is_topic_read => {
                format!(" (or `{}`)", since_command(ns))
            }
            _ => String::new(),
        };
        emitted_stderr_command = true;
        crate::cli_eprintln!(
            "hgy mls: backlog reached {cap_desc} on {channel_id}{topic}{at}; showing what was caught up so far — run `{cmd}`{by_cursor} to continue forward"
        );
    } else if !any_err
        && last_pagination_epoch_advance_deferred
        && let Some(ref cmd) = continue_command
    {
        emitted_stderr_command = true;
        crate::cli_eprintln!(
            "hgy mls: newer MLS commits exist past the current local epoch on {channel_id}; deferred epoch advance — continue with `{cmd}` (or `hgy {globals_prefix}group sync-mls {channel_id} --skip-unread`)"
        );
    }

    let effective_next_since = if saw_invalid_msg_id {
        None
    } else if failed_in_old_part {
        missing_from
            .clone()
            .or_else(|| last_saved_next_since.clone())
    } else if backlog_limit_reached || any_err {
        if is_topic_read {
            topic_cursor
        } else {
            last_saved_next_since.clone()
        }
    } else {
        None
    };
    if left_out_older && !any_err {
        if let Some(ref from) = missing_from {
            emitted_stderr_command = true;
            crate::cli_eprintln!(
                "hgy mls: older messages were left out on {channel_id}; run `{}` to read from there",
                since_command(from)
            );
        }
    } else if any_err && !store_is_blocked && !opts.json_output && !caught_up.is_empty() {
        let command = if args.unread && !is_topic_read {
            continue_command
        } else {
            effective_next_since.as_deref().map(since_command)
        };
        if let Some(cmd) = command {
            emitted_stderr_command = true;
            crate::cli_eprintln!(
                "hgy mls: this read of {channel_id} stopped before its end; run `{cmd}` to continue"
            );
        }
    } else if caught_up.is_empty()
        && opening_item.is_none()
        && !any_err
        && !args.unread
        && !is_topic_read
        && total_suppressed_filtered == 0
        && wm_raw > 0
        && history.as_ref().is_some_and(CachedHistory::is_empty)
    {
        crate::cli_eprintln!(
            "hgy mls: nothing new on {channel_id}; the messages this device read before can't be decrypted again, because it no longer stores them"
        );
    }

    let drop_kept_ids: Vec<String> = caught_up
        .iter()
        .filter(|it| it.drop_kept_after_print)
        .map(|it| it.msg_id.clone())
        .collect();
    let selected_ids: HashSet<&str> = caught_up.iter().map(|it| it.msg_id.as_str()).collect();
    let recovered_displayed_msg_ids: Vec<(Option<u64>, String)> = all_recovered_displayed
        .into_values()
        .filter(|(_, id)| selected_ids.contains(id.as_str()))
        .collect();
    let mut output_server_deadlines: HashMap<String, OutputDeadlineSpec> = HashMap::new();
    let mut output_timer_meta: HashMap<String, MlsOutputTimerMeta> = HashMap::new();
    let mut output_items: Vec<(Option<u64>, Value)> = Vec::with_capacity(caught_up.len());
    for it in caught_up {
        output_server_deadlines.insert(it.msg_id.clone(), it.server_deadline);
        if let Some(meta) = it.timer_meta {
            output_timer_meta.insert(it.msg_id, meta);
        }
        output_items.push((it.deadline, it.val));
    }

    // Rows this read cut end the proof by themselves: the walk over the fetched rows stops at the
    // first one that is new, readable and was not printed.
    let truncated_for_fg_proof = is_topic_read
        || last_drain_local_pending_only
        || backlog_limit_reached
        || any_err
        || saw_invalid_msg_id;
    let fg_proof_context =
        (proof_usable && proof_start_is_contiguous && !proof_wire_items.is_empty()).then(|| {
            proof_wire_items.sort_by_key(|(raw, _)| *raw);
            proof_wire_items.dedup_by_key(|(raw, _)| *raw);
            ForegroundReadProofContext {
                start_is_contiguous: true,
                prev_foreground_read_raw: proven_raw,
                fresh_wire_items: proof_wire_items,
                fresh_reaction_targets: proof_reaction_targets,
                earlier_cached_targets: proof_cached_targets,
            }
        });

    let mut handle = MlsReadCommitHandle::open_for_latest_finish_async(
        ctx,
        target,
        drop_kept_ids,
        server_clock,
        dm_opening_rendered_dm_id,
        now_unix_ms(),
        step1_failed_write_err.is_some(),
    )
    .await?;

    // What `--unread` hides was acknowledged, so it needs no pin.
    handle.release_latest_pins(|id| is_acked(id, unread_raw_bound));

    let print_input = MlsReadPrintInput {
        channel_id,
        is_group_read: dm_id.is_none(),
        dm_id,
        is_1on1_dm,
        first_join_epoch: last_first_join_epoch,
        mls_epoch: last_epoch,
        group_name: None,
        output_items,
        output_server_deadlines,
        output_timer_meta,
        opening_item,
        new_announcements: new_announcement_ids.len(),
        joined_agents,
        orphan_reactions: filtered_orphans,
        effective_next_since: effective_next_since.clone(),
        continue_hint: None,
        oldest_set_aside_msg_id,
        drain_local_pending_only: last_drain_local_pending_only,
        epoch_advance_deferred: last_epoch_advance_deferred,
        topic_epoch_advance_deferred: last_topic_epoch_advance_deferred,
        show_no_visible_continue_hint: effective_next_since.is_some() && !args.unread,
        suppress_empty_on_err: any_err,
        offline_partial,
        include_filtered_or_no_filter: args.include_filtered || args.no_filter,
        recovered_displayed_msg_ids,
        server_clock,
        fg_proof_context,
        truncated_for_fg_proof,
        sync_error,
        first_key_lookup_error,
        save_error,
        recovery_save_err,
        step1_failed_write_err,
        extra_return_err: ingest_loop_err,
        backlog_limit: backlog_limit_reached.then_some(LatestBacklogJsonMeta {
            cache_limit: cache_cap,
            next_command,
        }),
        name_lookup_budget: Some(name_lookup_budget),
        cmd_globals,
        has_invalid_msg_id: saw_invalid_msg_id,
        emitted_stderr_command,
    };

    emit_and_finish_mls_read(opts, pass, handle, print_input).await
}
