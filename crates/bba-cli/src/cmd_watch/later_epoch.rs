//! A burn-on-read group message from after a change of the group that this device has not followed.
//!
//! The stream's copy is the only one, and it opens only after the change. So the watch follows the
//! change, up to the message's epoch and no further, and then opens the copy. It reads no message
//! from after the change: that would use up the keys of the other copies that wait.
//!
//! First the copy is on disk, as a dead-letter row and in the protected store beside the MLS state.
//! The row goes when the hook has the text. When the watch is killed before that, or the change
//! can't be followed, `hgy watch --replay-dlq` sends the message.
//!
//! Only a watch with `hints = ["groups"]` does this. Its groups worker follows changes anyway.

use super::event::{GroupCopyClaim, StreamEvent, group_msg_id};
use super::{WatchRun, append_watch_dlq_with_retry, wait_for_shutdown_signal_value};
use crate::hooks_runtime::now_unix_ms;
use crate::inbox_decrypt::{DecryptedInboxItem, MlsReadOnlyBatch};
use crate::message_delivery::BurnedMessage;
use crate::mls_keep_unread::UnreadOnLeave;
use crate::mls_sync::{CatchUpOptions, MlsSession};
use std::time::Duration;
use tokio::time::Instant;

/// For the whole step: the wait for the MLS state, the requests, and the wait to open it again.
const TIME_LIMIT: Duration = Duration::from_secs(5);

pub(super) const NOT_FOLLOWED: &str =
    "burn-on-read message from after a group change not followed yet";

impl WatchRun<'_> {
    /// Put the copy on disk. `None` when that isn't possible: the caller then goes on without
    /// following the change, and handles the failed write where it handles every other one.
    pub(super) async fn set_aside(
        &mut self,
        event: &StreamEvent<'_>,
        dec: &DecryptedInboxItem,
        claim: &GroupCopyClaim,
    ) -> Option<BurnedMessage> {
        let group_expiry = Some(self.clock.targeted_group_expiry(dec));
        let mut row = self.dead_letter_row(event, dec, group_expiry);
        row.error = NOT_FOLLOWED.to_string();
        row.failed_at_ms = now_unix_ms();
        let store = &mut self.jobs.store;
        let server_now_ms = event.received_server_now_ms;
        store
            .seal_deadlines(&mut row, self.clock.wall_now_ms(), server_now_ms)
            .await
            .ok()?;
        let message = store
            .protect_burned(&row, event.item, group_msg_id(event.item, claim))
            .await
            .ok()??;
        match append_watch_dlq_with_retry(store.dlq_path(), &row).await {
            Ok(outcome) if outcome.appended > 0 => {
                store.remember_set_aside(&row);
                Some(message)
            }
            _ => None,
        }
    }

    /// Follow the changes of `group_id` up to `epoch`. Returns whether `mls_batch` can open a
    /// message from there now.
    ///
    /// The MLS state has one lock, for the groups worker, for this step and for every other `hgy`.
    /// The watch holds it only in here, and this step waits for nothing of the worker while it does:
    /// the callbacks that end meanwhile do, so they end beside the step and not within it. The
    /// worker holds the lock while it reads one page, and lets it go before it calls a hook or waits
    /// for an answer of the watch. So neither can wait for the other in a circle, and the time limit
    /// is used up only by work on the state or by another `hgy`.
    pub(super) async fn follow_change(
        &mut self,
        group_id: &str,
        epoch: u64,
        mls_batch: &mut MlsReadOnlyBatch,
    ) -> bool {
        let deadline = Instant::now() + TIME_LIMIT;
        let (opts, client, ks, pass) = (self.opts, &self.client, &mut self.ks, &self.pass);
        let work = Box::pin(async {
            let Some(mut session) =
                MlsSession::open_if_exists_async(opts, ks, pass, Some(TIME_LIMIT)).await?
            else {
                return Ok(());
            };
            // It sends nothing: no new join of the group, and no commit of this device again.
            let options = CatchUpOptions {
                allow_external_commit: false,
                unread: UnreadOnLeave::KeepForWatch,
                ..CatchUpOptions::default()
            };
            session
                .catch_up_commits_with_epoch_hook(
                    client,
                    ks,
                    opts,
                    pass,
                    group_id,
                    None,
                    Some(epoch),
                    options,
                    |_, _| {},
                )
                .await
                .map(|_| ())
        });
        let mut shutdown_rx = self.jobs.shutdown_rx.clone();
        let step = async {
            tokio::select! {
                biased;
                _ = wait_for_shutdown_signal_value(&mut shutdown_rx) => None,
                followed = tokio::time::timeout_at(deadline, work) => Some(followed),
            }
        };
        let Some(followed) = self.jobs.settle_during(step).await else {
            return false;
        };
        let why = match followed {
            Ok(Ok(())) => {
                mls_batch.reopen_waiting(deadline.saturating_duration_since(Instant::now()));
                return true;
            }
            Ok(Err(err)) => err.body.message,
            Err(_) => "it took too long".to_string(),
        };
        crate::cli_eprintln!("hgy watch: could not follow the last change of {group_id}: {why}");
        false
    }
}
