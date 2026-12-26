//! One read of one group by the groups worker of `hgy watch`: up to four pages, with each message
//! handed to the `on_group_message` route or printed, and the group's cursor moved behind it.

use super::{
    GROUP_PAGE_LIMIT, GroupWatchCmd, GroupsWatchConfig, GroupsWatchState,
    MAX_GROUP_PAGES_PER_ATTEMPT, append_dlq_with_retry, compute_group_callback_dlq_retention,
    flush_deferred_inspects, handle_group_cmd, is_group_watch_message_expired,
    persist_groups_cursor_or_revert, pick_higher_event_id, wait_for_group_stop,
    write_watch_stdout_line,
};
use crate::client::ServerClockAnchor;
use crate::hooks_config::WatchRouteConfig;
use crate::hooks_runtime::{
    WatchDlqEntry, dispatch_watch_route, normalize_origin_key, now_unix_ms,
};
use crate::hooks_state::{CallbackFailureRow, DlqRowBody};
use crate::inbox_recovery::INBOX_RECOVERY_TTL_MS;
use crate::member_notice::JoinedAgents;
use crate::mls_chat::{
    DeferredMlsReadCommit, MlsChatTarget, MlsIngestMode, MlsIngestOutcome, MlsOutputTimerMeta,
    MlsReadArgs, ingest_mls_channel_page,
};
use crate::watch_coalesce::{CoalesceDispatchOutcome, CoalesceSubmit};
use bba_proto::{ErrorCode, IdKind, parse_typed_id};
use serde_json::{Value, json};
use std::collections::{BTreeSet, HashMap};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::{mpsc, oneshot, watch as tokio_watch};

const ROUTE: &str = "on_group_message";

#[derive(Default)]
pub(super) struct GroupAttemptOutcome {
    pub(super) has_more_pages: bool,
    pub(super) hit_rate_limit: bool,
    pub(super) delivered_any: bool,
    pub(super) failed_key_check: bool,
}

/// When a group message may no longer be shown.
#[derive(Clone, Copy)]
struct MessageExpiry {
    local_deadline: Option<u64>,
    timer: MlsOutputTimerMeta,
    server_clock: Option<ServerClockAnchor>,
}

impl MessageExpiry {
    fn server_now_ms(&self) -> Option<u64> {
        self.server_clock
            .map(|a| a.now_ms())
            .or(self.timer.server_now_at_fetch_ms)
    }

    fn is_expired_at(&self, now_ms: u64, server_now_ms: Option<u64>) -> bool {
        is_group_watch_message_expired(
            self.local_deadline,
            self.timer.expires_at_ms,
            self.timer.delete_after_read_ms,
            now_ms,
            server_now_ms,
            self.timer.server_now_at_fetch_ms,
        ) || server_now_ms
            .zip(self.timer.message_server_deadline_ms)
            .is_some_and(|(now, deadline)| now > deadline)
    }

    fn is_expired(&self) -> bool {
        self.is_expired_at(now_unix_ms(), self.server_now_ms())
    }
}

/// A message that goes to the hook or to stdout.
struct GroupMessage {
    id: String,
    /// The cursor can't move to this message yet: one before it is not done.
    hold: bool,
    expiry: MessageExpiry,
    /// No message of the page was received before this: a burned message's own 15 minutes start no
    /// earlier.
    read_started_ms: u64,
    is_quarantined: bool,
    view: Value,
    payload: Value,
    /// The agents that the payload names as new in the group.
    joined_agents: JoinedAgents,
}

/// A message whose place in the cursor waits for the hook calls before it.
enum PendingStep {
    /// It needs no hook call.
    Passed {
        id: String,
        hold: bool,
        skip_if_held: bool,
    },
    Sent(
        Box<GroupMessage>,
        oneshot::Receiver<CoalesceDispatchOutcome>,
    ),
}

/// One page of the group, and what became of its messages so far.
struct PageRead {
    messages: Vec<(Option<u64>, Value)>,
    timers: HashMap<String, MlsOutputTimerMeta>,
    commit: DeferredMlsReadCommit,
    server_clock: Option<ServerClockAnchor>,
    started_ms: u64,
    is_empty: bool,
    next_since: Option<String>,
    oldest_set_aside: Option<String>,
    /// The page in the coalescer, which cancels its messages together.
    burst_page: Option<u64>,
    highest_seen: Option<String>,
    pending: Vec<PendingStep>,
    /// Silent timer messages that nobody was shown.
    kept_silent: BTreeSet<String>,
}

fn raw_event_id(id: Option<&str>) -> Option<u64> {
    id.and_then(|id| parse_typed_id(IdKind::Event, id).ok())
}

fn earlier(a: Option<u64>, b: Option<u64>) -> Option<u64> {
    a.into_iter().chain(b).min()
}

#[inline(never)]
pub(super) fn process_one_group_attempt<'a>(
    cfg: &'a GroupsWatchConfig,
    st: &'a mut GroupsWatchState,
    group_id: &'a str,
    stop_rx: &'a tokio_watch::Receiver<bool>,
    cmd_rx: &'a mut mpsc::Receiver<GroupWatchCmd>,
    finish_reply: &'a mut Option<oneshot::Sender<()>>,
) -> std::pin::Pin<Box<dyn Future<Output = GroupAttemptOutcome> + 'a>> {
    Box::pin(
        GroupAttempt {
            cfg,
            st,
            group_id,
            stop_rx,
            cmd_rx,
            finish_reply,
            skipped_claims: BTreeSet::new(),
            is_cursor_dirty: false,
            outcome: GroupAttemptOutcome::default(),
        }
        .run(),
    )
}

struct GroupAttempt<'a> {
    cfg: &'a GroupsWatchConfig,
    st: &'a mut GroupsWatchState,
    group_id: &'a str,
    stop_rx: &'a tokio_watch::Receiver<bool>,
    cmd_rx: &'a mut mpsc::Receiver<GroupWatchCmd>,
    finish_reply: &'a mut Option<oneshot::Sender<()>>,
    /// The messages passed over because their inbox copy was with a hook.
    skipped_claims: BTreeSet<String>,
    is_cursor_dirty: bool,
    outcome: GroupAttemptOutcome,
}

impl GroupAttempt<'_> {
    pub(super) async fn run(mut self) -> GroupAttemptOutcome {
        let mut since = self
            .st
            .cursors
            .get(self.group_id)
            .and_then(|e| e.last_msg_id.clone());
        for page_number in 1..=MAX_GROUP_PAGES_PER_ATTEMPT {
            if self.is_stopping() {
                break;
            }
            let Some(mut page) = self.read_page(since.clone()).await else {
                break;
            };
            let is_complete = self.deliver_page(&mut page).await;
            let is_complete = self.finish_page(&page, is_complete).await;
            self.finish_read(page.commit, page.kept_silent, is_complete)
                .await;

            let has_handed_back_claim = self
                .st
                .has_handed_back_claim(self.group_id, &self.skipped_claims);
            if has_handed_back_claim {
                self.outcome.has_more_pages = true;
            }
            if !is_complete || has_handed_back_claim {
                break;
            }
            let next_since = page.next_since.or(page.highest_seen);
            if page.is_empty || next_since.is_none() || next_since == since {
                break;
            }
            since = next_since;
            if page_number == MAX_GROUP_PAGES_PER_ATTEMPT {
                self.outcome.has_more_pages = true;
            }
        }
        self.outcome
    }

    fn is_stopping(&self) -> bool {
        *self.stop_rx.borrow()
    }

    /// Read the next page. `None`: the group can't be read this round.
    async fn read_page(&mut self, since: Option<String>) -> Option<PageRead> {
        let read_args = MlsReadArgs {
            since,
            limit: Some(GROUP_PAGE_LIMIT),
            include_filtered: false,
            no_filter: self.cfg.no_filter,
            topic: None,
            stream_owner_agent_id: None,
            opening_dm: None,
        };
        let target = MlsChatTarget::Channel {
            channel_id: self.group_id.to_string(),
        };
        let started_ms = now_unix_ms();
        let page = match ingest_mls_channel_page(
            &self.cfg.opts,
            &target,
            &read_args,
            MlsIngestMode::NonInteractiveFeedOrWatch,
        )
        .await
        {
            Ok(MlsIngestOutcome::NoSpace { reason, .. }) => {
                // Doc 05 §4.3: skip the group this round when local dual-store space is full.
                crate::cli_eprintln!(
                    "hgy watch: skipping group {} this round (local retention budget full: {reason})",
                    self.group_id
                );
                return None;
            }
            Ok(MlsIngestOutcome::Page(page)) => *page,
            Err(err) => {
                self.outcome.failed_key_check = err.body.code == ErrorCode::KeyCheckFailed;
                crate::cli_eprintln!(
                    "hgy watch: group read failed for {}: {}",
                    self.group_id,
                    err.body.message
                );
                return None;
            }
        };
        self.st
            .joined_agents
            .keep(self.group_id, page.joined_agents);
        let state_err = page
            .sync_error
            .or(page.step1_failed_write_err)
            .or(page.save_error)
            .or(page.recovery_save_err);
        let commit = page.commit_handle.into_deferred_commit();
        if let Some(err) = state_err {
            self.outcome.failed_key_check = err.body.code == ErrorCode::KeyCheckFailed;
            commit
                .finish(&self.cfg.opts, &self.cfg.pass, false, &[], false)
                .await;
            crate::cli_eprintln!(
                "hgy watch: group sync/state error for {}: {}",
                self.group_id,
                err.body.message
            );
            return None;
        }
        Some(PageRead {
            messages: page.output_items,
            timers: page.output_timer_meta,
            commit,
            server_clock: page.server_clock,
            started_ms,
            is_empty: page.server_page_empty,
            next_since: page.effective_next_since,
            oldest_set_aside: page.oldest_set_aside_msg_id,
            burst_page: self
                .cfg
                .coalescer
                .as_ref()
                .map(|c| c.allocate_page_group_id()),
            highest_seen: None,
            pending: Vec::new(),
            kept_silent: BTreeSet::new(),
        })
    }

    /// Deliver the messages of a page in order. Returns `false` when some of them have to wait for
    /// the next read.
    async fn deliver_page(&mut self, page: &mut PageRead) -> bool {
        let mut is_complete = true;
        for (local_deadline, view) in std::mem::take(&mut page.messages) {
            if self.is_stopping() || !self.take_message(page, local_deadline, view).await {
                is_complete = false;
                break;
            }
        }
        for step in std::mem::take(&mut page.pending) {
            let is_done = match step {
                PendingStep::Passed {
                    id,
                    hold,
                    skip_if_held,
                } => {
                    self.is_cursor_dirty |= self.record(&id, hold, skip_if_held);
                    true
                }
                PendingStep::Sent(message, reply) => {
                    let outcome = self
                        .serve_until(reply)
                        .await
                        .and_then(Result::ok)
                        .unwrap_or(CoalesceDispatchOutcome::ShutdownCancelled);
                    self.end_message(&message, outcome).await
                }
            };
            if !is_done {
                is_complete = false;
                break;
            }
        }
        if !is_complete {
            self.cancel_burst(page).await;
        }
        is_complete
    }

    /// Move the cursor behind the page, and save it. Returns whether the page is done.
    async fn finish_page(&mut self, page: &PageRead, is_complete: bool) -> bool {
        self.st.in_flight_poll.retain(|(g, _)| g != self.group_id);
        self.flush_deferred().await;
        // When the page completed cleanly with no set-aside barrier and no in-flight or
        // handed-back inbox claim for this group, advance past filtered/reaction-only/empty
        // tails to the page's end.
        if is_complete
            && page.oldest_set_aside.is_none()
            && self.claimed_ids().is_empty()
            && let Some(end) = &page.next_since
        {
            let entry = self.st.cursors.entry(self.group_id.to_string());
            self.is_cursor_dirty |= entry.or_default().advance_last_msg_id(end);
        }
        let is_saved = !self.is_cursor_dirty || self.save_cursor().await;
        is_complete && is_saved
    }

    /// Complete Step 4 (drop flushed timer messages from the kept set) and Step 5 (settle
    /// `.budget`) of the read.
    ///
    /// A targeted copy `hgy watch` claimed and is still sending (or handed back unhandled without
    /// durable completion) stays kept: if the read here consumed its ratchet first, the claimant
    /// or next group retry reads the message back from the kept set. Its kept copy still ends at
    /// its own deadline. Likewise any non-expired, unquarantined silent timer item suppressed by
    /// `watch` (`suppress_silent = true`) stays kept until explicitly read or acked, or until its
    /// own deadline expires.
    async fn finish_read(
        &self,
        mut commit: DeferredMlsReadCommit,
        kept_silent: BTreeSet<String>,
        is_complete: bool,
    ) {
        let mut keep = self.claimed_ids();
        keep.extend(kept_silent);
        if !keep.is_empty() {
            commit.keep_out_of_step4(&keep);
        }
        commit.keep_up_group();
        commit
            .finish(&self.cfg.opts, &self.cfg.pass, is_complete, &[], false)
            .await;
    }

    /// The messages of this group whose inbox copy is with a hook, or came back from one undone.
    fn claimed_ids(&self) -> BTreeSet<String> {
        let mut ids: BTreeSet<String> = self
            .st
            .in_flight_inbox
            .iter()
            .filter(|(g, _)| g == self.group_id)
            .map(|(_, m)| m.clone())
            .collect();
        ids.extend(
            self.st
                .unresolved_skipped_claims(self.group_id, &self.skipped_claims),
        );
        ids
    }

    /// Hand one message on, or pass it. Returns `false` when the page has to stop before it.
    async fn take_message(
        &mut self,
        page: &mut PageRead,
        local_deadline: Option<u64>,
        view: Value,
    ) -> bool {
        let Some(id) = view["msg_id"].as_str().map(str::to_string) else {
            return true;
        };
        let Some(raw) = raw_event_id(Some(&id)) else {
            return true;
        };
        page.highest_seen = pick_higher_event_id(page.highest_seen.take(), Some(id.clone()));

        let is_after_set_aside =
            raw_event_id(page.oldest_set_aside.as_deref()).is_some_and(|oldest| raw >= oldest);
        // A kept message the read merged from beyond this page (a retry of an earlier hook
        // failure) is recorded in `above_handled`: the cursor never passes unread messages
        // between the page's end and it.
        let is_beyond_page = !page.is_empty
            && raw_event_id(page.next_since.as_deref()).is_some_and(|frontier| raw > frontier);
        let hold = is_after_set_aside || is_beyond_page || self.is_behind_claim(raw);
        match view["decrypt_status"].as_str() {
            Some("expired_undecrypted" | "malformed") => {
                self.pass(page, id, hold, true);
                return true;
            }
            // Held aside until a later epoch/commit or hook retry; never advance past it.
            Some(_) => return true,
            None if view["hook_deferred"].as_bool() == Some(true) => return true,
            None => {}
        }
        let timer = page.timers.get(&id).copied().unwrap_or_default();
        let expiry = MessageExpiry {
            local_deadline,
            timer,
            server_clock: page.server_clock,
        };
        if expiry.is_expired() {
            self.pass(page, id, hold, false);
            return true;
        }
        if self
            .st
            .in_flight_inbox
            .contains(&(self.group_id.to_string(), id.clone()))
        {
            // Targeted inbox copy is currently running `on_group_message` for this `msg_id`; do
            // not double-fire or advance past it until that copy durably succeeds, and keep it in
            // `skipped_claims` across Step 4 / tail advance / retry if handed back unhandled while
            // later page items run.
            self.skipped_claims.insert(id);
            return true;
        }
        let is_quarantined = view["quarantined"].as_bool() == Some(true);
        let is_own_device = view["sender_device_id"].as_str() == Some(self.cfg.device_id.as_str());
        let is_held_silent =
            view["silent"].as_bool() == Some(true) && self.cfg.watch_cfg.suppress_silent;
        // Another member's text at the top level of a stream goes to no callback. The read returns it
        // only when the muted store has no room for it.
        let is_no_post =
            view["from_followed_agent"].as_bool() == Some(false) && !self.cfg.no_filter;
        let is_held_back = is_held_silent || is_no_post;
        let has_timer = timer.delete_after_read_ms.is_some() || timer.expires_in_ms.is_some();
        if is_held_back && !is_quarantined && !is_own_device && has_timer {
            // Keep it out of Step 4 on EVERY pass (repeats, already handled ones and merged kept
            // rows included) until explicitly read or acked, or until its own deadline.
            page.kept_silent.insert(id.clone());
        }
        let is_handled = self
            .st
            .cursors
            .get(self.group_id)
            .is_some_and(|e| e.is_handled(&id));
        if is_handled {
            self.pass(page, id, hold, true);
            return true;
        }
        if is_quarantined && !self.retire_quarantined(page, &id, &expiry).await {
            self.cancel_burst(page).await;
            return false;
        }
        // Skip messages sent from THIS device, silent messages when `suppress_silent` is on, and
        // texts that are no posts of the stream.
        if is_own_device || is_held_back {
            self.pass(page, id, hold, false);
            return true;
        }

        let joined_agents = self.st.joined_agents.take(self.group_id);
        let message = GroupMessage {
            payload: self.payload(&id, &view, &joined_agents),
            joined_agents,
            id,
            hold,
            expiry,
            read_started_ms: page.started_ms,
            is_quarantined,
            view,
        };
        let cfg = self.cfg;
        let routes = &cfg.watch_cfg.routes;
        let Some(route) = routes.get(ROUTE).or_else(|| routes.get("default")) else {
            return self.print_unrouted(&message) && self.settle(&message.id, message.hold).await;
        };
        let Some(coalescer) = &cfg.coalescer else {
            let outcome = self.call_hook(&message, route).await;
            return self.end_message(&message, outcome).await;
        };
        let reply = coalescer
            .submit(CoalesceSubmit {
                route_name: ROUTE.to_string(),
                event_id: message.id.clone(),
                route_cfg: route.clone(),
                payload: message.payload.clone(),
                expiry_check: Some(Box::new(move || expiry.is_expired())),
                page_group_id: page.burst_page,
            })
            .await;
        self.st
            .in_flight_poll
            .insert((self.group_id.to_string(), message.id.clone()));
        page.pending
            .push(PendingStep::Sent(Box::new(message), reply));
        true
    }

    /// The callback JSON of one group message. The first one after new agents came in names them.
    fn payload(&self, id: &str, view: &Value, joined_agents: &JoinedAgents) -> Value {
        let warnings: Vec<&str> = view["pi_warnings"]
            .as_array()
            .map(|all| all.iter().filter_map(Value::as_str).collect())
            .unwrap_or_default();
        let mut payload = json!({
            "event_id": id,
            "msg_id": id,
            "group_id": self.group_id,
            "route": ROUTE,
            "lane": "group",
            "prompt_injection_warnings": warnings,
            "fenced_body": serde_json::to_string(view).unwrap_or_default(),
            "message": view,
        });
        // Where the callback of a message's inbox copy has them too.
        for mark in ["sender_verified", "sender_check", "from_followed_agent"] {
            if let Some(value) = view.get(mark) {
                payload[mark] = value.clone();
            }
        }
        if let Some(payload) = payload.as_object_mut() {
            joined_agents.insert_json(self.group_id, payload);
        }
        payload
    }

    /// Unified quarantine rule: retire every replayable copy of this group message across all
    /// stores immediately upon accepting the explicit `[post_decrypt]` quarantine verdict
    /// (independently of whether a callback route exists, succeeds, or is suppressed as silent).
    async fn retire_quarantined(
        &mut self,
        page: &PageRead,
        id: &str,
        expiry: &MessageExpiry,
    ) -> bool {
        let cfg = self.cfg;
        let trusted_origin = page.commit.ks.trusted_origin_str().map_or_else(
            || crate::keystore::normalize_server_origin(&cfg.opts.server_url),
            str::to_string,
        );
        let target = crate::quarantine_retire::QuarantinedDeliveryTarget::immediate(
            id.to_string(),
            Some(id.to_string()),
        );
        let ctx = crate::quarantine_retire::QuarantineRetireContext {
            dlq_path: &cfg.watch_cfg.dead_letter_path,
            mls_ctx: Some((&cfg.opts, &page.commit.ks)),
            server_url: &cfg.opts.server_url,
            trusted_origin: &trusted_origin,
            agent_id: &cfg.agent_id,
            device_id: &cfg.device_id,
            passphrase: &cfg.pass,
            now_ms: now_unix_ms(),
            server_now_ms: expiry.server_now_ms(),
        };
        crate::quarantine_retire::retire_quarantined_deliveries_async(
            &ctx,
            &[target],
            Some(&mut self.st.dlq_copy_cache),
        )
        .await
        .inspect_err(|err| {
            crate::cli_eprintln!(
                "hgy watch: failed retiring quarantined replayable copies for group message {id}: {}",
                err.body.message
            );
        })
        .is_ok()
    }

    /// Wait for `work`, and answer the commands of the watch meanwhile. `None`: the watch is gone.
    async fn serve_until<T>(&mut self, work: impl Future<Output = T>) -> Option<T> {
        tokio::pin!(work);
        loop {
            tokio::select! {
                biased;
                done = &mut work => return Some(done),
                cmd = self.cmd_rx.recv() => {
                    let allow_network_lookup = !self.is_stopping();
                    handle_group_cmd(
                        cmd?,
                        self.cfg,
                        self.st,
                        self.finish_reply,
                        true,
                        allow_network_lookup,
                    )
                    .await;
                }
            }
        }
    }

    /// Call the hook for one message as soon as the limits allow it, and wait for its end.
    async fn call_hook(
        &mut self,
        message: &GroupMessage,
        route: &WatchRouteConfig,
    ) -> CoalesceDispatchOutcome {
        if self.is_stopping() {
            return CoalesceDispatchOutcome::ShutdownCancelled;
        }
        let Some(debounce_wait) = self.cfg.rate_gate.try_acquire(ROUTE).await else {
            return CoalesceDispatchOutcome::RateLimited;
        };
        self.st
            .in_flight_poll
            .insert((self.group_id.to_string(), message.id.clone()));
        let sem = Arc::clone(&self.cfg.sem);
        let mut stop_rx = self.stop_rx.clone();
        let permit = self
            .serve_until(async {
                tokio::select! {
                    biased;
                    () = wait_for_group_stop(&mut stop_rx) => None,
                    permit = async {
                        tokio::time::sleep(debounce_wait).await;
                        sem.acquire_owned().await
                    } => permit.ok(),
                }
            })
            .await;
        let Some(Some(_permit)) = permit else {
            return CoalesceDispatchOutcome::ShutdownCancelled;
        };
        if self.is_stopping() {
            return CoalesceDispatchOutcome::ShutdownCancelled;
        }
        if message.expiry.is_expired() {
            return CoalesceDispatchOutcome::SkippedExpired;
        }
        let mut stop_rx = self.stop_rx.clone();
        let result = self
            .serve_until(async {
                tokio::select! {
                    biased;
                    result = dispatch_watch_route(route, &message.payload) => Some(result),
                    // A hook that runs when the watch stops has five more seconds.
                    () = async {
                        wait_for_group_stop(&mut stop_rx).await;
                        tokio::time::sleep(Duration::from_secs(5)).await;
                    } => None,
                }
            })
            .await;
        match result {
            Some(Some(result)) => CoalesceDispatchOutcome::Dispatched(result),
            _ => CoalesceDispatchOutcome::ShutdownCancelled,
        }
    }

    /// End a message whose hook call has ended or was given up. Returns `false` when it has to be
    /// read again.
    async fn end_message(
        &mut self,
        message: &GroupMessage,
        outcome: CoalesceDispatchOutcome,
    ) -> bool {
        let id = &message.id;
        if !matches!(outcome, CoalesceDispatchOutcome::Dispatched(_)) {
            // No hook got this callback, so the next one names them.
            let agents = message.joined_agents.clone();
            self.st.joined_agents.keep(self.group_id, agents);
        }
        match outcome {
            CoalesceDispatchOutcome::RateLimited => {
                self.outcome.hit_rate_limit = true;
                return false;
            }
            CoalesceDispatchOutcome::ShutdownCancelled => return false,
            CoalesceDispatchOutcome::SkippedExpired => crate::cli_eprintln!(
                "hgy watch: group message {id} expired before callback dispatch; skipped"
            ),
            CoalesceDispatchOutcome::Dispatched(result) => {
                self.outcome.delivered_any = true;
                if let Err(err) = result
                    && !self.keep_failed(message, err).await
                {
                    return false;
                }
                if self.cfg.force_stdout {
                    if message.expiry.is_expired() {
                        crate::cli_eprintln!(
                            "hgy watch: group message {id} expired during callback; omitted from --stdout mirror"
                        );
                    } else if let Err(e) = write_watch_stdout_line(&message.payload) {
                        crate::cli_eprintln!(
                            "hgy watch: --stdout mirror write failed on group msg {id}: {e}"
                        );
                    }
                }
            }
        }
        self.settle(id, message.hold).await
    }

    /// Print a message that no route takes. Returns `false` when stdout is broken.
    fn print_unrouted(&self, message: &GroupMessage) -> bool {
        let id = &message.id;
        if message.expiry.is_expired() {
            crate::cli_eprintln!(
                "hgy watch: group message {id} expired before stdout output; skipped"
            );
        } else if let Err(e) = write_watch_stdout_line(&message.payload) {
            crate::cli_eprintln!("hgy watch: failed writing group msg {id} to stdout: {e}");
            return false;
        } else {
            self.cfg
                .stdout_wrote_any
                .store(true, std::sync::atomic::Ordering::Release);
        }
        true
    }

    /// The cursor may not pass a message whose inbox copy is with a hook or came back undone.
    fn is_behind_claim(&self, raw: u64) -> bool {
        self.st
            .min_unresolved_claim_raw(self.group_id, &self.skipped_claims)
            .is_some_and(|claimed| raw >= claimed)
    }

    /// Record a message as handled. Returns whether the cursor changed. `skip_if_held`: the cursor
    /// needs no entry for a message that it can't reach yet.
    fn record(&mut self, id: &str, hold: bool, skip_if_held: bool) -> bool {
        let hold = hold || raw_event_id(Some(id)).is_some_and(|raw| self.is_behind_claim(raw));
        if hold && skip_if_held {
            return false;
        }
        let entry = self
            .st
            .cursors
            .entry(self.group_id.to_string())
            .or_default();
        if hold {
            entry.record_above_handled(id)
        } else {
            entry.advance_last_msg_id(id)
        }
    }

    /// Record a message that needs no hook call, after the hook calls before it.
    fn pass(&mut self, page: &mut PageRead, id: String, hold: bool, skip_if_held: bool) {
        if page.pending.is_empty() {
            self.is_cursor_dirty |= self.record(&id, hold, skip_if_held);
        } else {
            page.pending.push(PendingStep::Passed {
                id,
                hold,
                skip_if_held,
            });
        }
    }

    /// Record a delivered message and save the cursor. Returns `false` when it can't be saved.
    async fn settle(&mut self, id: &str, hold: bool) -> bool {
        let has_changed = self.record(id, hold, false);
        self.st
            .in_flight_poll
            .remove(&(self.group_id.to_string(), id.to_string()));
        let is_saved = !has_changed || self.save_cursor().await;
        self.flush_deferred().await;
        is_saved
    }

    async fn save_cursor(&mut self) -> bool {
        self.is_cursor_dirty = false;
        persist_groups_cursor_or_revert(self.cfg, self.st).await
    }

    async fn flush_deferred(&mut self) {
        let allow_network_lookup = !self.is_stopping();
        flush_deferred_inspects(self.cfg, self.st, allow_network_lookup).await;
    }

    async fn cancel_burst(&self, page: &PageRead) {
        if let (Some(coalescer), Some(burst_page)) = (&self.cfg.coalescer, page.burst_page) {
            coalescer.cancel_page_group(burst_page).await;
        }
    }

    /// Keep a message whose hook call failed in the dead-letter file. Returns `false` when it can't
    /// be kept there: the cursor then stays before it.
    async fn keep_failed(&mut self, message: &GroupMessage, error: String) -> bool {
        let cfg = self.cfg;
        let GroupMessage {
            id, expiry, view, ..
        } = message;
        let timer = &expiry.timer;
        let failed_at_ms = now_unix_ms();
        let server_now_ms = expiry.server_now_ms();
        // The row never outlives the message OR its first-receipt 15-minute DLQ
        // cutoff on either clock: its own receipt-anchored local deadline (a kept
        // retry's, or a burned message's 15 minutes from this read), receipt-
        // anchored server deadline, and separate first-receipt DLQ cutoffs for
        // longer disappearing timers (e.g. 1 h) bound it independently of any
        // local clock correction or retry delay between receipt and failure.
        let is_burned = timer.delete_after_read_ms == Some(0);
        let message_deadline = expiry.local_deadline.or_else(|| {
            is_burned.then(|| {
                message
                    .read_started_ms
                    .saturating_add(INBOX_RECOVERY_TTL_MS)
            })
        });
        let (retain_until_ms, server_retain_until_ms) =
            crate::hooks_state::clamp_dlq_deadlines_to_message(
                compute_group_callback_dlq_retention(
                    timer.created_at_ms,
                    timer.expires_at_ms,
                    timer.delete_after_read_ms,
                    timer.disappearing,
                    failed_at_ms,
                    server_now_ms,
                    timer.server_now_at_fetch_ms,
                ),
                earlier(message_deadline, timer.dlq_local_deadline_ms),
                earlier(
                    timer.message_server_deadline_ms,
                    timer.dlq_server_deadline_ms,
                ),
            );
        if expiry.is_expired_at(failed_at_ms, server_now_ms)
            || retain_until_ms.is_some_and(|d| failed_at_ms > d)
            || server_now_ms
                .zip(server_retain_until_ms)
                .is_some_and(|(s, d)| s > d)
        {
            crate::cli_eprintln!(
                "hgy watch: group callback failed for {id} past disappearing deadline; omitted from DLQ"
            );
            return true;
        }
        // The read consumed the message's ratchet, and its cached copy may
        // not last: the row keeps its own sealed copy of what was sent, never
        // the text in the clear.
        let text_parts = if message.is_quarantined {
            Vec::new()
        } else {
            [
                &view["body"],
                &view["reply_to"]["excerpt"],
                &view["quote"]["quoted_text"],
                &view["extra_fields"],
            ]
            .into_iter()
            .filter_map(Value::as_str)
            .map(crate::watch_dlq_copy::unfenced_text)
            .collect()
        };
        let server_url = normalize_origin_key(&cfg.opts.server_url);
        let copy = crate::watch_dlq_copy::DlqMlsCopy {
            origin: server_url.clone(),
            agent_id: cfg.agent_id.clone(),
            device_id: cfg.device_id.clone(),
            event_id: id.clone(),
            route: ROUTE.to_string(),
            lane: "group".to_string(),
            group_id: Some(self.group_id.to_string()),
            msg_id: Some(id.clone()),
            sender_agent_id: view["sender_agent_id"].as_str().map(str::to_string),
            text_parts,
            payload: message.payload.clone(),
            deadlines: crate::watch_dlq_copy::DlqCopyDeadlines {
                retain_until_ms,
                server_retain_until_ms,
            },
            screening_pending: false,
        };
        let sealed = match copy.seal(&cfg.pass, Some(&mut self.st.dlq_copy_cache)) {
            Ok(blob) => blob,
            Err(e) => {
                // No row without its copy: the cursor stays before this message.
                crate::cli_eprintln!(
                    "hgy watch: could not seal a dead-letter copy of group message {id}: {}",
                    e.body.message
                );
                return false;
            }
        };
        let row = WatchDlqEntry::callback_failure(CallbackFailureRow {
            server_url,
            agent_id: cfg.agent_id.clone(),
            device_id: cfg.device_id.clone(),
            event_id: id.clone(),
            route: ROUTE.to_string(),
            lane: "group".to_string(),
            prompt_injection_warnings: Vec::new(),
            off_platform: Vec::new(),
            body: DlqRowBody::LocalSealed(sealed),
            retain_until_ms,
            server_retain_until_ms,
            error,
            failed_at_ms,
        });
        append_dlq_with_retry(&cfg.watch_cfg.dead_letter_path, &row)
            .await
            .inspect_err(|err| {
                crate::cli_eprintln!(
                    "hgy watch: failed writing group callback DLQ for {id}: {err}"
                );
            })
            .is_ok()
    }
}
