//! The callbacks that `hgy watch` has under way, and how each one ends: for the cursor, for the
//! dead-letter file and for the copies kept until then.

use super::{
    RATE_LIMIT_REACHED, SHUTDOWN_DRAIN_TIMEOUT, append_watch_dlq_with_retry, write_watch_stdout,
};
use crate::cmd_doctor::ResolvedCommandGlobals;
use crate::hooks_runtime::{WatchDlqEntry, now_unix_ms};
use crate::hooks_state::DlqMlsReplay;
use crate::message_delivery::{BurnedMessage, DeliveryStore};
use crate::watch_coalesce::WatchCoalescerHandle;
use crate::watch_hints::GroupWatchCmd;
use crate::watch_stream::{CompleteJobDlqState, WatchAckTracker, WatchJobOutcome};
use serde_json::Value;
use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::time::Duration;
use tokio::sync::watch as tokio_watch;
use tokio::task::{JoinError, JoinHandle, JoinSet};
use tokio::time::Instant;

/// In-memory context retained ONLY until a coalesced job settles so rate-limited expired
/// non-group items fall back once to fenced stdout even when `WatchDlqEntry` is sealed or omits
/// unscreened plaintext, while skipping duplicate output if `--stdout` mirror already emitted it.
pub(super) struct CoalescedJobFallbackContext {
    pub(super) is_targeted_group: bool,
    pub(super) is_live_hook_unscreened: bool,
    pub(super) payload: Value,
    pub(super) stdout_already_mirrored: bool,
}

/// Whether a replay of `row` needs no protected copy, because the row holds the text itself.
pub(super) fn has_own_text(row: &WatchDlqEntry) -> bool {
    matches!(row.mls_replay, Some(DlqMlsReplay::LocalSealed))
}

/// The callbacks under way, what is kept for each of them, and the cursor they move.
pub(super) struct WatchJobs {
    pub(super) running: JoinSet<(u64, WatchJobOutcome)>,
    /// The heartbeat, the hint pollers and the other work beside the stream.
    pub(super) workers: JoinSet<()>,
    pub(super) tracker: WatchAckTracker,
    /// At most one in-flight blocking `save_watch_cursor` worker, retained here so a `drain`
    /// timeout or caller drop never detaches a write or overlaps two saves on
    /// `watch-cursor.json`.
    pub(super) pending_cursor_save: Option<(String, JoinHandle<Result<(), String>>)>,
    /// Targeted group copies awaiting the durable `groups_cursor_path` ack: group and message ID.
    pub(super) group_msgs: HashMap<u64, (String, String)>,
    /// Burn-on-read `SealedItem` deliveries protected in `<mls-state>.burned-watch.enc` BEFORE
    /// callback processing so ordinary failures and shutdown dead-lettering preserve decryption
    /// keys, while successful delivery or non-persisted expiry removes protection cleanly.
    pub(super) burned_spooled: HashMap<u64, BurnedMessage>,
    pub(super) rate_limit_fallbacks: HashMap<u64, CoalescedJobFallbackContext>,
    /// The callbacks that don't go through the coalescer, to abort them at shutdown.
    pub(super) non_coalesced_abort_handles: HashMap<u64, tokio::task::AbortHandle>,
    pub(super) stdout_broken_reason: Option<String>,
    pub(super) store: DeliveryStore,
    pub(super) coalescer: Option<WatchCoalescerHandle>,
    pub(super) groups_tx: Option<tokio::sync::mpsc::Sender<GroupWatchCmd>>,
    pub(super) stop_tx: tokio_watch::Sender<bool>,
    /// When the signal to stop came.
    pub(super) shutdown_rx: tokio_watch::Receiver<Option<Instant>>,
    pub(super) cursor_path: PathBuf,
    /// The caller's global options, for the commands that the watch names on stderr. They never go
    /// into what a hook gets.
    pub(super) cmd_globals: ResolvedCommandGlobals,
    pub(super) server_url: String,
    pub(super) agent_id: String,
    pub(super) device_id: String,
    pub(super) lanes: Vec<String>,
    pub(super) exclude_silent: bool,
    /// A callback that ended during [`Self::settle_during`] means that the watch has to stop.
    pub(super) must_stop: bool,
}

impl WatchJobs {
    pub(super) fn is_shutting_down(&self) -> bool {
        self.shutdown_rx.borrow().is_some()
    }

    /// Finish any in-flight blocking cursor save without detaching it, publishing `acked_cursor`
    /// only when the save succeeds. Cancel-safe: `pending_cursor_save` keeps ownership of the
    /// `JoinHandle` across `handle.await`.
    async fn finish_pending_cursor_save(&mut self) {
        let Some((_, handle)) = self.pending_cursor_save.as_mut() else {
            return;
        };
        let result = handle.await;
        let Some((cursor, _)) = self.pending_cursor_save.take() else {
            return;
        };
        match result {
            Ok(Ok(())) => self.tracker.mark_cursor_saved(cursor),
            Ok(Err(e)) => crate::cli_eprintln!("hgy watch: failed saving cursor: {e}"),
            Err(e) => {
                crate::cli_eprintln!("hgy watch: failed saving cursor: blocking worker failed: {e}")
            }
        }
    }

    pub(super) async fn flush_cursor(&mut self) {
        self.finish_pending_cursor_save().await;
        let Some(cursor) = self.tracker.advance_frontier() else {
            return;
        };
        let cursor_path = self.cursor_path.clone();
        let server_url = self.server_url.clone();
        let agent_id = self.agent_id.clone();
        let device_id = self.device_id.clone();
        let lanes = self.lanes.clone();
        let exclude_silent = self.exclude_silent;
        let cur_for_worker = cursor.clone();
        let handle = tokio::task::spawn_blocking(move || {
            crate::watch_stream::save_watch_cursor(
                &cursor_path,
                &server_url,
                &agent_id,
                &device_id,
                &lanes,
                exclude_silent,
                &cur_for_worker,
            )
        });
        self.pending_cursor_save = Some((cursor, handle));
        self.finish_pending_cursor_save().await;
    }

    /// Move the cursor past an event that needs no callback any more.
    pub(super) async fn pass(&mut self, cursor: &str) {
        self.tracker.record_immediate(cursor);
        self.flush_cursor().await;
    }

    /// Print an event on stdout. After a failed write nothing more is printed, and every later call
    /// returns that first error.
    pub(super) fn print(&mut self, payload: &Value) -> Result<(), String> {
        if let Some(reason) = &self.stdout_broken_reason {
            return Err(reason.clone());
        }
        write_watch_stdout(payload)
            .inspect_err(|reason| self.stdout_broken_reason = Some(reason.clone()))
    }

    /// Hand a claimed targeted group copy back to the groups worker without waiting for it: the
    /// worker reads that group again and delivers the message itself.
    pub(super) async fn hand_back_group_msg(&self, (group_id, msg_id): (String, String)) {
        let Some(tx) = &self.groups_tx else {
            return;
        };
        let (reply, _) = tokio::sync::oneshot::channel();
        let _ = tx
            .send(GroupWatchCmd::CompleteInboxMsg {
                group_id,
                msg_id,
                handled: false,
                reply,
            })
            .await;
    }

    /// Tell the groups worker how a claimed group copy ended, and wait until its cursor is on disk,
    /// before the inbox cursor moves. Returns whether it is.
    pub(super) async fn end_group_msg(
        &self,
        (group_id, msg_id): (String, String),
        handled: bool,
    ) -> bool {
        let Some(tx) = &self.groups_tx else {
            return true;
        };
        let (reply_tx, reply_rx) = tokio::sync::oneshot::channel();
        if tx
            .send(GroupWatchCmd::CompleteInboxMsg {
                group_id,
                msg_id,
                handled,
                reply: reply_tx,
            })
            .await
            .is_err()
        {
            return false;
        }
        reply_rx.await.unwrap_or(false)
    }

    async fn ack_job_group_msg(&mut self, job_id: u64) -> bool {
        if let Some(group_msg) = self.group_msgs.get(&job_id).cloned() {
            let handled = self.tracker.is_job_done(job_id);
            let durably_acked = self.end_group_msg(group_msg, handled).await;
            // Remove ONLY after `end_group_msg` returns so bounded shutdown timeout never drops a
            // pending handback before `drain` completes it.
            self.group_msgs.remove(&job_id);
            if handled {
                if durably_acked {
                    self.tracker.confirm_job_group_ack(job_id);
                } else {
                    self.tracker.revoke_job_completion(job_id);
                    return true;
                }
            }
        }
        false
    }

    async fn release_burned(&mut self, job_id: u64) {
        if let Some(message) = self.burned_spooled.remove(&job_id) {
            self.store.release_burned(vec![message]).await;
        }
    }

    /// The dead-letter row is on disk. Its message stays protected as long as the row needs it.
    async fn finish_persisted(&mut self, job_id: u64, row: &WatchDlqEntry, appended: usize) {
        let hold_for_group_ack = self.group_msgs.contains_key(&job_id);
        let state = self
            .tracker
            .finish_dlq_persisted(job_id, appended, hold_for_group_ack);
        let Some(message) = self.burned_spooled.remove(&job_id) else {
            return;
        };
        if state != CompleteJobDlqState::PersistedToDlq {
            self.store.release_burned(vec![message]).await;
        } else if has_own_text(row) {
            self.store.release_set_aside(message).await;
        }
    }

    async fn complete_rate_limited_expired(&mut self, job_id: u64, entry: &WatchDlqEntry) -> bool {
        self.release_burned(job_id).await;
        let fallback = self.rate_limit_fallbacks.remove(&job_id);
        let is_targeted_group = fallback.as_ref().is_some_and(|fb| fb.is_targeted_group);
        let is_live_hook_unscreened = fallback
            .as_ref()
            .is_some_and(|fb| fb.is_live_hook_unscreened);
        if is_targeted_group || is_live_hook_unscreened {
            let what = if is_live_hook_unscreened {
                "expired event with failed [post_decrypt]"
            } else {
                "expired targeted group message"
            };
            crate::cli_eprintln!(
                "hgy watch: max_callbacks_per_min rate limit exceeded for {what} {}; omitted from DLQ and stdout",
                entry.event_id
            );
        } else if fallback
            .as_ref()
            .is_some_and(|fb| fb.stdout_already_mirrored)
        {
            crate::cli_eprintln!(
                "hgy watch: max_callbacks_per_min rate limit exceeded for expired disappearing event {}; omitted from DLQ (already emitted via --stdout mirror)",
                entry.event_id
            );
        } else {
            let printed = match fallback {
                Some(fb) => self.print(&fb.payload),
                None => Err(self
                    .stdout_broken_reason
                    .clone()
                    .unwrap_or_else(|| "missing rate-limited stdout fallback payload".to_string())),
            };
            if let Err(reason) = printed {
                crate::cli_eprintln!(
                    "hgy watch: failed stdout fallback for rate-limit expired event {}: {reason}",
                    entry.event_id
                );
                self.tracker.stdout_write_failed = true;
                self.tracker.fail_job_permanent_barrier(job_id);
                return true;
            }
            crate::cli_eprintln!(
                "hgy watch: max_callbacks_per_min rate limit exceeded for expired disappearing event {}; omitted from DLQ and delivering once on stdout",
                entry.event_id
            );
        }
        let hold_for_group_ack = self.group_msgs.contains_key(&job_id);
        let _ = self
            .tracker
            .finish_not_persisted_done(job_id, hold_for_group_ack);
        false
    }

    /// End one callback. Returns `true` when the watch has to stop.
    async fn complete(&mut self, job_id: u64, outcome: WatchJobOutcome) -> bool {
        self.non_coalesced_abort_handles.remove(&job_id);
        match outcome {
            WatchJobOutcome::ShutdownCancelled => {
                self.rate_limit_fallbacks.remove(&job_id);
                // Leave entry in `tracker.in_flight`, `burned_spooled`, and `group_msgs` for
                // `drain` to dead-letter and acknowledge once.
                false
            }
            WatchJobOutcome::Dispatched(Ok(())) | WatchJobOutcome::SkippedExpired => {
                self.rate_limit_fallbacks.remove(&job_id);
                let hold_for_group_ack = self.group_msgs.contains_key(&job_id);
                let _ = self
                    .tracker
                    .complete_job_success(job_id, hold_for_group_ack);
                self.release_burned(job_id).await;
                self.ack_job_group_msg(job_id).await
            }
            WatchJobOutcome::Dispatched(Err(err)) => {
                self.rate_limit_fallbacks.remove(&job_id);
                let Some(mut entry) = self.tracker.clone_in_flight(job_id) else {
                    return false;
                };
                let fail_now = now_unix_ms();
                if entry
                    .retain_until_ms
                    .is_some_and(|deadline| fail_now > deadline)
                {
                    // Disappearing item already expired while the callback was in flight; never
                    // persist expired plaintext into the DLQ, and emit only a fixed category plus
                    // event ID on stderr (never callback URLs or socket response text from `err`).
                    crate::cli_eprintln!(
                        "hgy watch: callback failed for event {} past disappearing deadline; omitted from DLQ",
                        entry.event_id
                    );
                    let hold_for_group_ack = self.group_msgs.contains_key(&job_id);
                    let _ = self
                        .tracker
                        .finish_not_persisted_done(job_id, hold_for_group_ack);
                    self.release_burned(job_id).await;
                    return self.ack_job_group_msg(job_id).await;
                }
                entry.error = err;
                entry.failed_at_ms = fail_now;
                // Keep `job_id` inside `tracker.in_flight` across async DLQ retry sleeps so
                // bounded shutdown cancellation never loses an unpersisted row.
                let mut fatal_stop = false;
                match append_watch_dlq_with_retry(self.store.dlq_path(), &entry).await {
                    Ok(append_out) => {
                        if append_out.skipped_expired > 0 {
                            crate::cli_eprintln!(
                                "hgy watch: callback failed for event {} past disappearing deadline; omitted from DLQ",
                                entry.event_id
                            );
                        }
                        self.finish_persisted(job_id, &entry, append_out.appended)
                            .await;
                    }
                    Err(e) => {
                        crate::cli_eprintln!("hgy watch: failed writing DLQ: {e}");
                        // Preserve unacknowledged state so cursor never skips an unrecorded failure.
                        self.tracker.record_dlq_write_failure(job_id, entry);
                        fatal_stop = true;
                    }
                }
                fatal_stop |= self.ack_job_group_msg(job_id).await;
                fatal_stop
            }
            WatchJobOutcome::RateLimited => {
                let Some(mut entry) = self.tracker.clone_in_flight(job_id) else {
                    self.rate_limit_fallbacks.remove(&job_id);
                    return false;
                };
                entry.error = RATE_LIMIT_REACHED.to_string();
                entry.failed_at_ms = now_unix_ms();
                let mut fatal_stop = if crate::hooks_state::is_expired_dlq_entry_at_server_time(
                    &entry,
                    entry.failed_at_ms,
                    None,
                ) {
                    self.complete_rate_limited_expired(job_id, &entry).await
                } else {
                    match append_watch_dlq_with_retry(self.store.dlq_path(), &entry).await {
                        Ok(append_out) if append_out.skipped_expired > 0 => {
                            self.complete_rate_limited_expired(job_id, &entry).await
                        }
                        Ok(append_out) => {
                            self.rate_limit_fallbacks.remove(&job_id);
                            self.finish_persisted(job_id, &entry, append_out.appended)
                                .await;
                            false
                        }
                        Err(dlq_err) => {
                            crate::cli_eprintln!(
                                "hgy watch: failed writing rate-limit DLQ: {dlq_err}"
                            );
                            self.release_burned(job_id).await;
                            if let Some(fb) = self.rate_limit_fallbacks.remove(&job_id)
                                && !fb.is_targeted_group
                                && !fb.is_live_hook_unscreened
                                && !fb.stdout_already_mirrored
                            {
                                let _ = self.print(&fb.payload);
                            }
                            self.tracker.dlq_write_failed = true;
                            self.tracker.fail_job_permanent_barrier(job_id);
                            true
                        }
                    }
                };
                fatal_stop |= self.ack_job_group_msg(job_id).await;
                fatal_stop
            }
        }
    }

    /// End a callback that has returned, and move the cursor as far as it can go. Returns `true`
    /// when the watch has to stop.
    pub(super) async fn settle(
        &mut self,
        returned: Result<(u64, WatchJobOutcome), JoinError>,
    ) -> bool {
        let Ok((job_id, outcome)) = returned else {
            return false;
        };
        let fatal_stop = self.complete(job_id, outcome).await;
        self.flush_cursor().await;
        fatal_stop
    }

    /// [`Self::settle`] for every callback that has returned by now.
    pub(super) async fn reap(&mut self) -> bool {
        let mut fatal_stop = false;
        while let Some(returned) = self.running.try_join_next() {
            fatal_stop |= self.settle(returned).await;
        }
        fatal_stop
    }

    /// Do `work`, and end the callbacks that return meanwhile. Otherwise a kill during the work makes
    /// the next start call them again.
    ///
    /// The end of a callback can wait for the groups worker, and the worker for something that `work`
    /// holds. So the two run side by side, and an end that has begun is always completed.
    pub(super) async fn settle_during<T>(&mut self, work: impl Future<Output = T>) -> T {
        let (done_tx, mut done_rx) = tokio::sync::oneshot::channel::<()>();
        let work = async move {
            let output = work.await;
            drop(done_tx);
            output
        };
        let settling = async {
            loop {
                tokio::select! {
                    biased;
                    _ = &mut done_rx => break,
                    Some(returned) = self.running.join_next(), if !self.running.is_empty() => {
                        let must_stop = self.settle(returned).await;
                        self.must_stop |= must_stop;
                    }
                }
            }
        };
        tokio::join!(work, settling).0
    }

    /// Stop all work and end what is under way: wait a bounded time for the callbacks that run,
    /// write the others to the dead-letter file, and save the cursor.
    pub(super) async fn drain(&mut self) {
        let _ = self.stop_tx.send(true);
        let shutdown_started_at = *self.shutdown_rx.borrow();
        if let Some(ref c) = self.coalescer {
            // Cancel open, debounced, and permit-waiting coalescer bursts right away so bounded
            // shutdown never waits out e.g. a 60s debounce while still draining started callbacks.
            c.begin_bounded_shutdown().await;
        }
        let drain_timeout = shutdown_started_at.map_or(SHUTDOWN_DRAIN_TIMEOUT, |sig_at| {
            SHUTDOWN_DRAIN_TIMEOUT.saturating_sub(sig_at.elapsed())
        });
        if !drain_timeout.is_zero() {
            let _ = tokio::time::timeout(drain_timeout, async {
                while let Some(returned) = self.running.join_next().await {
                    let _ = self.settle(returned).await;
                }
            })
            .await;
        }
        // Abort any still-running coalescer callbacks FIRST so zero callbacks remain active before
        // DLQ ownership transfers AND `GroupsWatchPoller` unblocks before pending
        // `CompleteInboxMsg` acks.
        if let Some(ref c) = self.coalescer {
            c.cutoff_now().await;
        }
        // Abort non-coalesced callback tasks while keeping coalesced `rx.await` waiters alive so
        // any callback result that finished right at the cutoff is still settled once rather than
        // duplicated into DLQ.
        for (_, handle) in self.non_coalesced_abort_handles.drain() {
            handle.abort();
        }
        while let Some(returned) = self.running.join_next().await {
            if let Ok((job_id, outcome)) = returned {
                let _ = self.complete(job_id, outcome).await;
            }
        }
        self.rate_limit_fallbacks.clear();
        // If `drain_timeout` dropped `settle` mid-`flush_cursor`, finish that retained save before
        // shutdown dead-lettering, group acknowledgements, or any final cursor save.
        self.finish_pending_cursor_save().await;
        // Any still-in-flight callback whose task was aborted is durably dead-lettered BEFORE
        // flushing the cursor so no event is ever silently lost across shutdown. Retain
        // burned-watch spool protection for every job durably persisted to DLQ; release it for
        // expired/unpersisted ones.
        let with_text: HashSet<u64> = self
            .burned_spooled
            .keys()
            .filter(|id| {
                self.tracker
                    .clone_in_flight(**id)
                    .is_some_and(|row| has_own_text(&row))
            })
            .copied()
            .collect();
        let group_msg_jobs: HashSet<u64> = self.group_msgs.keys().copied().collect();
        let persisted_dlq_jobs = self
            .tracker
            .dead_letter_remaining_in_flight(self.store.dlq_path(), &group_msg_jobs)
            .await;
        let mut release_after_shutdown: Vec<BurnedMessage> = Vec::new();
        for (job_id, message) in std::mem::take(&mut self.burned_spooled) {
            if !persisted_dlq_jobs.contains(&job_id) {
                release_after_shutdown.push(message);
            } else if with_text.contains(&job_id) {
                self.store.release_set_aside(message).await;
            }
        }
        if !release_after_shutdown.is_empty() {
            self.store.release_burned(release_after_shutdown).await;
        }
        // Durably acknowledge any targeted group inbox copies that were just dead-lettered while
        // `GroupsWatchPoller` is still alive in its shutdown-drain loop, so restarting `hgy watch`
        // does not replay them on top of the DLQ entry (H3).
        let pending_group_msgs: Vec<(u64, (String, String))> = self.group_msgs.drain().collect();
        for (job_id, group_msg) in pending_group_msgs {
            let handled = self.tracker.is_job_done(job_id);
            let durably_acked = self.end_group_msg(group_msg, handled).await;
            if handled {
                if durably_acked {
                    self.tracker.confirm_job_group_ack(job_id);
                } else {
                    self.tracker.revoke_job_completion(job_id);
                }
            }
        }
        drop(self.groups_tx.take());
        drop(self.coalescer.take());
        let _ = tokio::time::timeout(Duration::from_secs(2), async {
            while self.workers.join_next().await.is_some() {}
        })
        .await;
        self.workers.abort_all();
        while self.workers.join_next().await.is_some() {}
        self.flush_cursor().await;
    }
}
