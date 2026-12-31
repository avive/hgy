//! One event of the inbox stream, from its receipt to its callback: read it, apply the mutes, keep
//! what a failure would lose, and hand it to the route.

use super::jobs::{CoalescedJobFallbackContext, has_own_text};
use super::later_epoch::NOT_FOLLOWED;
use super::payload::EventPayload;
use super::{
    MAX_WATCH_PENDING_QUEUE, RATE_LIMIT_REACHED, TargetedGroupExpiryCtx, WatchRun,
    append_watch_dlq_with_retry, build_callback_payload, dlq_entry_for_item,
    dlq_entry_for_suppressed_recovery_fallback, item_payload, keep_refused_burned_item,
    resolved_callback_dm_id, wait_for_shutdown_signal_value, wait_for_stop_flag,
};
use crate::client::{CliError, HTTP_DATE_TRUNCATION_SLACK_MS};
use crate::dm_places::remember_shown_request;
use crate::hooks_config::WatchRouteConfig;
use crate::hooks_runtime::{
    WatchDlqAppendOutcome, WatchDlqEntry, dispatch_watch_route, now_unix_ms,
};
use crate::inbox_decrypt::{
    ClaimedMlsRawRead, DecryptedInboxItem, MlsReadOnlyBatch, MlsReplayRawRead, OpenItemError,
};
use crate::inbox_filter::FilterDecision;
use crate::inbox_recovery::INBOX_RECOVERY_TTL_MS;
use crate::message_delivery::{BurnedMessage, KeptMessage};
use crate::screened_message::ScreenedKeptForRetry;
use crate::watch_coalesce::{CoalesceDispatchOutcome, CoalesceSubmit};
use crate::watch_hints::{GroupInspect, GroupWatchCmd, InboxMlsGroupDisposition};
use crate::watch_stream::WatchJobOutcome;
use bba_proto::{IdKind, InboxLane, SealedInboxItemDto, parse_typed_id};
use serde_json::{Value, json};
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

/// How the work on one event ended.
enum EventEnd {
    /// Nothing is left to do for it.
    Done,
    /// Its callback is under way and moves the cursor when it ends.
    Started,
    /// hgy could not read it. The cursor stays before it and the stream goes on.
    Blocked,
    /// It could be neither delivered nor kept. The cursor stays before it and the watch stops.
    Stop,
}

/// The group copy that this event has claimed from the groups worker: group and message ID.
pub(super) type GroupCopyClaim = Option<(String, String)>;

pub(super) struct StreamEvent<'e> {
    cursor: &'e str,
    pub(super) item: &'e SealedInboxItemDto,
    /// A burned item's 15-minute window runs from its receipt here on both clocks.
    received_at_ms: u64,
    pub(super) received_server_now_ms: Option<u64>,
}

/// The text of an MLS message as its dead-letter row keeps it. Empty after a quarantine.
#[derive(Default)]
struct ShownText {
    parts: Vec<String>,
    prose: Vec<String>,
}

/// The waits before the keys of a DM request's sender are asked for again.
const SENDER_KEY_WAITS: [Duration; 2] = [Duration::from_secs(2), Duration::from_secs(10)];

/// Why the text of a burn-on-read message has to wait. The server has no copy any more, so the
/// sealed one goes to the dead-letter file, or to stdout without a route.
#[derive(Clone, Copy)]
enum Unopened {
    /// Another `hgy` step held the local MLS state.
    StateLocked,
    /// It is from this epoch, after a change of the group that this device has not followed.
    NewerEpoch(u64),
}

impl Unopened {
    fn row_error(self) -> &'static str {
        match self {
            Self::StateLocked => "local MLS state locked during burn-on-read message delivery",
            Self::NewerEpoch(_) => NOT_FOLLOWED,
        }
    }

    fn cause(self) -> &'static str {
        match self {
            Self::StateLocked => "another hgy holds the local MLS state",
            Self::NewerEpoch(_) => "this device could not follow the group's last change yet",
        }
    }
}

/// What opening an MLS item in memory gave.
#[derive(Default)]
struct OpenedMls {
    dm_id: Option<String>,
    /// Set once the item's text is shown: a failed callback's row then keeps a sealed copy of what
    /// was sent, not the envelope.
    text: Option<ShownText>,
    kept_for_dlq: Option<ScreenedKeptForRetry>,
    /// Live `[post_decrypt]` failed to run on a decrypted MLS message. Nothing is sent; the row
    /// keeps the text sealed for a screened replay.
    is_unscreened: bool,
    /// Live `[post_decrypt]` accepted an explicit quarantine verdict on this MLS item.
    is_quarantined: bool,
    /// Set for a burn-on-read message that can't be opened yet. Its claim is never handed back: no
    /// read of the group has it.
    unopened: Option<Unopened>,
    /// The sealed row and the protected copy of this message are on disk already.
    set_aside: Option<BurnedMessage>,
    /// The groups worker has the message back and delivers it from its own read.
    is_handed_back: bool,
    /// The mute that matches the decrypted text.
    muted: Option<&'static str>,
}

/// One event that goes to a route or to stdout.
struct Delivery<'e> {
    event: &'e StreamEvent<'e>,
    dec: DecryptedInboxItem,
    payload: Value,
    group_expiry: Option<TargetedGroupExpiryCtx>,
    burned: Option<BurnedMessage>,
    is_unscreened: bool,
    unopened: Option<Unopened>,
    is_set_aside: bool,
}

/// The message ID in the group, from the claim or from the item itself.
pub(super) fn group_msg_id(item: &SealedInboxItemDto, claim: &GroupCopyClaim) -> Option<String> {
    claim
        .as_ref()
        .map(|(_, m)| m.clone())
        .or_else(|| item.msg_id.clone())
}

/// The end of the recovery window that starts at `server_now_ms`, on the server's clock.
fn server_recovery_end(server_now_ms: u64) -> u64 {
    server_now_ms
        .saturating_add(HTTP_DATE_TRUNCATION_SLACK_MS)
        .saturating_add(INBOX_RECOVERY_TTL_MS)
}

/// [`server_recovery_end`] for a burned item. Without the server's clock the window starts when the
/// item would have expired.
fn burned_server_deadline(received_server_now_ms: Option<u64>, expires_at_ms: u64) -> Option<u64> {
    received_server_now_ms.map(server_recovery_end).or_else(|| {
        (expires_at_ms > 0).then(|| expires_at_ms.saturating_add(INBOX_RECOVERY_TTL_MS))
    })
}

/// The callback JSON of one inbox event.
fn event_payload(
    item: &SealedInboxItemDto,
    dec: &DecryptedInboxItem,
    claim: &GroupCopyClaim,
    dm_id: Option<&str>,
    quality_filter_status: Option<&'static str>,
) -> Value {
    let is_group = dec.route == "on_group_message";
    let (group_id, msg_id) = match claim {
        _ if !is_group => (None, None),
        Some((gid, mid)) => (Some(gid.as_str()), Some(mid.as_str())),
        None => (
            item.context_id
                .as_deref()
                .filter(|g| parse_typed_id(IdKind::Channel, g).is_ok()),
            item.msg_id
                .as_deref()
                .filter(|m| parse_typed_id(IdKind::Event, m).is_ok()),
        ),
    };
    let effective_dm_id = resolved_callback_dm_id(dec, item.context_id.as_deref(), dm_id);
    let fields = EventPayload {
        group_id,
        msg_id,
        dm_id: effective_dm_id,
        ..item_payload(dec)
    };
    let mut payload = build_callback_payload(dec, &fields);
    if let Some(status) = quality_filter_status {
        payload.insert("quality_filter_status".into(), json!(status));
    }
    Value::Object(payload)
}

/// What the dead-letter row keeps of a decrypted MLS message: its ratchet may be gone, and the
/// cached copy may not last.
fn kept_message(
    item: &SealedInboxItemDto,
    dec: &DecryptedInboxItem,
    claim: &GroupCopyClaim,
    text: ShownText,
    kept_for_dlq: Option<&ScreenedKeptForRetry>,
    is_unscreened: bool,
    payload: &Value,
) -> KeptMessage {
    // Signature-free payload (`payment_commitment_omitted: true`) for both allowed callbacks and
    // failed `[post_decrypt]` hook retries.
    let mut payload = payload.clone();
    if let Some(kept) = kept_for_dlq
        && let Some(obj) = payload.as_object_mut()
    {
        let callback_parts = if text.prose.is_empty() {
            &text.parts
        } else {
            &text.prose
        };
        if kept.screening_pending
            && !callback_parts.is_empty()
            && let Ok(combined) = crate::inbox_decrypt::fence_combined_mls_callback_text(
                &dec.lane,
                &dec.event_id,
                callback_parts,
            )
        {
            obj.insert("fenced_body".into(), json!(combined));
        }
        kept.apply_to_watch_callback_json(obj, &format!("{}:{}", dec.lane, dec.event_id));
    }
    KeptMessage {
        group_id: claim
            .as_ref()
            .map(|(g, _)| g.clone())
            .or_else(|| item.context_id.clone()),
        msg_id: group_msg_id(item, claim),
        sender_agent_id: dec.sender_agent_id.clone(),
        text_parts: text.parts,
        payload,
        screening_pending: is_unscreened,
    }
}

impl WatchRun<'_> {
    /// Work on one event of the stream, and move the cursor when nothing is left to do for it.
    /// Returns `true` when the watch has to stop.
    pub(super) async fn take_event(
        &mut self,
        cursor: &str,
        item: &SealedInboxItemDto,
        mls_batch: &mut MlsReadOnlyBatch,
    ) -> bool {
        let event = StreamEvent {
            cursor,
            item,
            received_at_ms: now_unix_ms(),
            received_server_now_ms: self.clock.server_now_ms(),
        };
        let mut claim: GroupCopyClaim = None;
        let mut end = self.deliver_event(&event, mls_batch, &mut claim).await;
        // A started callback has taken the claim along and ends it itself.
        if let Some(group_msg) = claim.take() {
            let handled = matches!(end, EventEnd::Done);
            if !self.jobs.end_group_msg(group_msg, handled).await && handled {
                self.jobs.tracker.dlq_write_failed = true;
                end = EventEnd::Stop;
            }
        }
        match end {
            EventEnd::Done => self.jobs.pass(cursor).await,
            EventEnd::Started => {}
            EventEnd::Blocked | EventEnd::Stop => self.jobs.tracker.record_failed_blocking(cursor),
        }
        matches!(end, EventEnd::Stop) || std::mem::take(&mut self.jobs.must_stop)
    }

    async fn deliver_event(
        &mut self,
        event: &StreamEvent<'_>,
        mls_batch: &mut MlsReadOnlyBatch,
        claim: &mut GroupCopyClaim,
    ) -> EventEnd {
        let item = event.item;
        if self.seen.contains(&item.event_id) {
            return EventEnd::Done;
        }
        self.seen.insert(item.event_id.clone());
        let lane = InboxLane::from_name(&item.lane).map(InboxLane::as_name);
        if !self.jobs.lanes.is_empty()
            && !lane.is_some_and(|canon| self.jobs.lanes.iter().any(|l| l == canon))
        {
            return EventEnd::Done;
        }
        self.tighten_kept_deadline(item).await;

        let mut dec = match self.open_item(item).await {
            Ok(d) => d,
            // Later requests would meet it too, and the cursor could never pass this one.
            Err(OpenItemError::OwnFiles(e)) => {
                self.local_error.get_or_insert(e);
                return EventEnd::Stop;
            }
            Err(OpenItemError::ThisItem(e)) => {
                crate::cli_eprintln!(
                    "hgy watch: decrypt error on {}: {}",
                    item.event_id,
                    e.body.message
                );
                return EventEnd::Blocked;
            }
        };
        let (mut suppressed, quality_filter_status) = match self.filter(&dec, item).await {
            FilterDecision::Suppress { reason } => (Some(reason), None),
            FilterDecision::Pass {
                quality_filter_status,
            } => (None, quality_filter_status),
        };
        let is_held_silent = dec.silent && self.watch_cfg.suppress_silent;

        // A targeted group copy is claimed from the groups worker BEFORE anything slow
        // (opening the local MLS state below): the worker's own sweep of the group must
        // see this message in flight, or it dispatches the message itself and, awaiting
        // that callback, holds back every later message in the group.
        let mut is_group_worker_copy = false;
        if suppressed.is_none()
            && !is_held_silent
            && item.envelope_kind.as_deref() == Some("mls_group")
        {
            is_group_worker_copy = self.claim_group_copy(item, &mut dec, claim).await;
        }
        let mut opened = OpenedMls::default();
        if suppressed.is_none()
            && !is_group_worker_copy
            && dec.is_opaque
            && crate::inbox_decrypt::is_mls_inbox_item(item)
        {
            opened = match self.open_or_follow(event, &mut dec, mls_batch, claim).await {
                Ok(opened) => opened,
                Err(e) => {
                    crate::cli_eprintln!(
                        "hgy watch: [post_decrypt] error on {}: {}",
                        item.event_id,
                        e.body.message
                    );
                    return EventEnd::Blocked;
                }
            };
            is_group_worker_copy = opened.is_handed_back;
            suppressed = opened.muted;
        }
        if opened.is_quarantined {
            // Unified quarantine rule: retire every replayable copy across all stores
            // immediately upon accepting an explicit `[post_decrypt]` quarantine verdict
            // (independently of whether a callback route exists or succeeds). Fail closed
            // without advancing the watch cursor if retirement fails.
            let target = crate::quarantine_retire::QuarantinedDeliveryTarget::immediate(
                item.event_id.clone(),
                group_msg_id(item, claim),
            );
            if let Err(err) = self
                .jobs
                .store
                .retire_quarantined(target, event.received_server_now_ms)
                .await
            {
                crate::cli_eprintln!(
                    "hgy watch: failed retiring quarantined replayable copies for {}: {}",
                    item.event_id,
                    err.body.message
                );
                self.jobs.tracker.dlq_write_failed = true;
                return EventEnd::Stop;
            }
        }
        if let Some(reason) = suppressed {
            if !self.keep_suppressed(event, reason, claim).await {
                self.jobs.tracker.dlq_write_failed = true;
                return EventEnd::Stop;
            }
            if let Some(message) = opened.set_aside.take() {
                self.jobs.store.release_burned(vec![message]).await;
            }
        }

        // Trigger an immediate `[items] auto_deliver` round on `on_item_sold` or
        // `on_item_redeliver_requested` alerts (Doc 06 §3.2 *Delivery policy*).
        if matches!(dec.route, "on_item_sold" | "on_item_redeliver_requested")
            && let Some(ref tx) = self.item_deliver_tx
        {
            let _ = tx.try_send(());
        }
        if suppressed.is_some() || is_held_silent || is_group_worker_copy {
            return EventEnd::Done;
        }
        if let Some(line) = dec.held_back_line() {
            crate::cli_eprintln!("hgy watch: {}: {line}", item.event_id);
            // The next watch gets the request again. After the last wait of a running one it stays
            // unread in the inbox instead: a cursor that stops here would repeat every later event.
            return if dec.stays_unread() && self.jobs.is_shutting_down() {
                EventEnd::Blocked
            } else {
                EventEnd::Done
            };
        }
        self.hand_over(event, dec, opened, quality_filter_status, claim)
            .await
    }

    /// Decrypt an item. The stream brings a DM request once, and the keys of its sender can be
    /// unreadable for a moment, as when the server starts again. So they are asked for again before
    /// the watch goes on without the request.
    async fn open_item(
        &mut self,
        item: &SealedInboxItemDto,
    ) -> Result<DecryptedInboxItem, OpenItemError> {
        let mut waits = SENDER_KEY_WAITS.into_iter();
        loop {
            let dec = self
                .decrypt_ctx
                .decrypt_and_frame(item, &mut self.ctx, self.post_decrypt_cfg.as_ref(), true)
                .await?;
            if !dec.stays_unread() {
                return Ok(dec);
            }
            let Some(wait) = waits.next() else {
                return Ok(dec);
            };
            let mut shutdown_rx = self.jobs.shutdown_rx.clone();
            let step = async {
                tokio::select! {
                    biased;
                    _ = wait_for_shutdown_signal_value(&mut shutdown_rx) => {}
                    () = tokio::time::sleep(wait) => {}
                }
            };
            self.jobs.settle_during(step).await;
            if self.jobs.is_shutting_down() {
                return Ok(dec);
            }
        }
    }

    /// The server shows this item again: a copy kept for recovery never outlives the deadline it
    /// has now.
    async fn tighten_kept_deadline(&mut self, item: &SealedInboxItemDto) {
        let Some(&(stored_burned, stored_exp)) = self.retained_inbox_deadlines.get(&item.event_id)
        else {
            return;
        };
        let merged_burned = match (stored_burned, item.burned_on_read) {
            (Some(true), _) | (_, Some(true)) => Some(true),
            (Some(false), _) | (_, Some(false)) => Some(false),
            (None, None) => None,
        };
        let merged_exp = stored_exp.min(item.expires_at_ms);
        if merged_burned == stored_burned && merged_exp >= stored_exp {
            return;
        }
        let observed = [(
            item.event_id.clone(),
            item.burned_on_read,
            item.expires_at_ms,
        )];
        match self
            .jobs
            .store
            .tighten_recovery(&observed, now_unix_ms(), self.clock.server_now_ms())
            .await
        {
            Ok(()) => {
                self.retained_inbox_deadlines
                    .insert(item.event_id.clone(), (merged_burned, merged_exp));
            }
            Err(err) => crate::cli_eprintln!(
                "hgy watch: warning: failed persisting tightened recovery deadline for {}: {}",
                item.event_id,
                err.body.message
            ),
        }
    }

    async fn filter(
        &mut self,
        dec: &DecryptedInboxItem,
        item: &SealedInboxItemDto,
    ) -> FilterDecision {
        let Some(ref mut engine) = self.filter_engine else {
            return FilterDecision::Pass {
                quality_filter_status: None,
            };
        };
        engine.maybe_refresh_for_watch(&mut self.ctx).await;
        engine
            .evaluate(dec, item, &mut self.ctx, now_unix_ms())
            .await
    }

    /// Find out whether an `mls_group` item belongs to a group, and claim it from the groups worker
    /// when there is one. Returns `true` when that worker has already handled the message.
    async fn claim_group_copy(
        &mut self,
        item: &SealedInboxItemDto,
        dec: &mut DecryptedInboxItem,
        claim: &mut GroupCopyClaim,
    ) -> bool {
        if let Some(ref tx) = self.jobs.groups_tx
            && let (Some(gid), Some(mid)) = (item.context_id.as_deref(), item.msg_id.as_deref())
        {
            let (reply, disposition) = tokio::sync::oneshot::channel();
            if tx
                .send(GroupWatchCmd::InspectInboxMlsGroup(GroupInspect {
                    group_id: gid.to_string(),
                    msg_id: mid.to_string(),
                    is_burned: item.burned_on_read == Some(true),
                    reply,
                }))
                .await
                .is_err()
            {
                return false;
            }
            match disposition.await {
                Ok(InboxMlsGroupDisposition::AlreadyHandled) => return true,
                Ok(InboxMlsGroupDisposition::DispatchAsGroup) => {
                    dec.route = "on_group_message";
                    *claim = Some((gid.to_string(), mid.to_string()));
                }
                Ok(InboxMlsGroupDisposition::NotAGroup) | Err(_) => {}
            }
        } else if item.lane == "dm"
            && let Some(gid) = item.context_id.as_deref()
            && self.group_classifier.is_group(gid, &mut self.ctx).await
        {
            dec.route = "on_group_message";
        }
        false
    }

    /// [`Self::open_mls_item`]. For a burn-on-read message from after a change of its group, it
    /// follows the change and opens the message then.
    async fn open_or_follow(
        &mut self,
        event: &StreamEvent<'_>,
        dec: &mut DecryptedInboxItem,
        mls_batch: &mut MlsReadOnlyBatch,
        claim: &mut GroupCopyClaim,
    ) -> Result<OpenedMls, CliError> {
        let item = event.item;
        let mut opened = self.open_mls_item(item, dec, mls_batch, claim).await?;
        if let Some(Unopened::NewerEpoch(epoch)) = opened.unopened
            && let Some((group_id, _)) = claim.clone()
            && let Some(message) = self.set_aside(event, dec, claim).await
        {
            if self.follow_change(&group_id, epoch, mls_batch).await {
                opened = self.open_mls_item(item, dec, mls_batch, claim).await?;
            }
            opened.set_aside = Some(message);
        }
        Ok(opened)
    }

    /// An `mls_group` item this device can decrypt in memory shows its text, screened by
    /// `[post_decrypt]` and fenced as `hgy inbox` shows it, and stays unread for `hgy dm read` /
    /// `hgy group read`. One a discreet mute matches is suppressed as an HPKE item is (a claimed
    /// group copy is then recorded as handled, so the worker never delivers it either); one it
    /// can't decrypt shows a pointer to the read command, the sealed envelope kept only for a burned
    /// or disappearing item. A copy the groups worker already handled is never decrypted: it is not
    /// shown again.
    ///
    /// # Errors
    /// `[post_decrypt]` could not decide about the text.
    async fn open_mls_item(
        &mut self,
        item: &SealedInboxItemDto,
        dec: &mut DecryptedInboxItem,
        mls_batch: &mut MlsReadOnlyBatch,
        claim: &mut GroupCopyClaim,
    ) -> Result<OpenedMls, CliError> {
        let dm_id = self
            .decrypt_ctx
            .callback_dm_id(
                dec.route,
                &item.lane,
                item.context_id.as_deref(),
                &mut self.ctx,
            )
            .await;
        let mut opened = OpenedMls {
            dm_id,
            ..OpenedMls::default()
        };
        crate::inbox_decrypt::slow_in_memory_decrypt_for_tests().await;
        // A claimed group copy the groups worker read first (its ratchet consumed)
        // is read back from the worker's verified cached or kept copy. One whose MLS
        // state is locked (the worker is reading that group) is handed back at once:
        // the worker delivers it from its own read, never hg's pointer line.
        let mut already_decrypted_locally = false;
        let is_group_or_stream = dec.route == "on_group_message" || item.lane != "dm";
        let is_burned = item.burned_on_read == Some(true);
        let raw = match claim {
            _ if crate::inbox_decrypt::in_memory_decrypt_off_for_tests() => Ok(None),
            Some((gid, mid)) => mls_batch
                .decrypt_claimed_raw_async(
                    self.ctx.opts,
                    &self.ctx.ks,
                    self.ctx.passphrase,
                    item,
                    gid,
                    mid,
                )
                .await
                .map(|read| match read {
                    ClaimedMlsRawRead::Readable(raw) => Some(raw),
                    ClaimedMlsRawRead::Locked => {
                        // The server already burned its copy when SSE delivered a burn-on-read
                        // message, so the groups worker can never refetch it. Keep the claim and
                        // preserve the sealed envelope locally (DLQ when routed, intact stdout when
                        // unrouted) instead of handing back and advancing the cursor past it.
                        opened.unopened = is_burned.then_some(Unopened::StateLocked);
                        opened.is_handed_back = !is_burned;
                        None
                    }
                    ClaimedMlsRawRead::NewerEpoch(epoch) => {
                        opened.unopened = is_burned.then_some(Unopened::NewerEpoch(epoch));
                        opened.is_handed_back = !is_burned;
                        None
                    }
                    ClaimedMlsRawRead::AlreadyDecryptedLocally => {
                        already_decrypted_locally = true;
                        None
                    }
                    ClaimedMlsRawRead::NotReadable => None,
                }),
            None => mls_batch
                .replay_sealed_raw_async(self.ctx.opts, &self.ctx.ks, self.ctx.passphrase, item)
                .await
                .map(|read| match read {
                    MlsReplayRawRead::Readable(raw) => Some(raw),
                    MlsReplayRawRead::AlreadyDecryptedLocally => {
                        already_decrypted_locally = true;
                        None
                    }
                    MlsReplayRawRead::Unavailable => {
                        opened.unopened = (is_burned && mls_batch.is_lock_blocked())
                            .then_some(Unopened::StateLocked);
                        None
                    }
                    MlsReplayRawRead::NoText
                    | MlsReplayRawRead::Passed
                    | MlsReplayRawRead::Gone => None,
                }),
        };
        if opened.is_handed_back
            && let Some(group_msg) = claim.take()
        {
            self.jobs.hand_back_group_msg(group_msg).await;
            return Ok(opened);
        }
        let decrypted = match raw {
            Ok(Some(raw)) => {
                raw.render_with_ctx(is_group_or_stream, &mut self.decrypt_ctx, &mut self.ctx)
                    .await
            }
            Ok(None) => None,
            Err(e) => {
                if crate::mls_state::is_mls_state_of_other_device_or_origin(&e) {
                    self.mls_state_belongs_to_other = true;
                }
                crate::cli_eprintln!(
                    "hgy watch: could not open local MLS state to decrypt {}: {}",
                    item.event_id,
                    e.body.message
                );
                return Ok(opened);
            }
        };
        let fence_source = format!("{}:{}", item.lane, item.event_id);
        let Some(decrypted) = decrypted else {
            if already_decrypted_locally
                || (item.burned_on_read != Some(true) && item.disappearing != Some(true))
            {
                let pointer = crate::inbox_decrypt::mls_watch_pointer_text_for(
                    item,
                    dec.route,
                    opened.dm_id.as_deref(),
                    already_decrypted_locally,
                );
                let shown =
                    crate::frame_untrusted_field(&fence_source, &pointer).unwrap_or(pointer);
                let sealed = std::mem::replace(&mut dec.fenced_body, shown);
                dec.sealed_fenced_body.get_or_insert(sealed);
            }
            return Ok(opened);
        };
        opened.muted = self.filter_engine.as_ref().and_then(|engine| {
            decrypted
                .held_back_by(engine, &item.lane, now_unix_ms())
                .map(|held_back| held_back.reason)
        });
        if opened.muted.is_some() {
            return Ok(opened);
        }
        let owned = |parts: Vec<&str>| parts.into_iter().map(str::to_string).collect();
        let text = ShownText {
            parts: owned(decrypted.text_parts()),
            prose: owned(decrypted.prose_parts()),
        };
        let mut plain = decrypted
            .screen_and_fence(
                self.post_decrypt_cfg.as_ref(),
                &item.event_id,
                &item.lane,
                &fence_source,
            )
            .await?;
        if plain.hook_failed {
            opened.kept_for_dlq = plain.screened.kept_if_hook_failed.take();
            opened.is_unscreened = opened.kept_for_dlq.is_some();
            opened.text = Some(text);
        } else if plain.quarantined_by_hook {
            opened.is_quarantined = true;
            opened.text = Some(ShownText::default());
        } else {
            opened.kept_for_dlq = plain.screened.primary.to_kept_for_retry(false);
            opened.text = Some(text);
        }
        plain.apply_to_watch_item(dec);
        Ok(opened)
    }

    /// Keep an item that a mute holds back, so that `hgy inbox --include-filtered` still shows it.
    /// Returns `false` when the only copy of it could be lost.
    async fn keep_suppressed(
        &mut self,
        event: &StreamEvent<'_>,
        reason: &'static str,
        claim: &GroupCopyClaim,
    ) -> bool {
        let item = event.item;
        let now_ms = now_unix_ms();
        let server_now_ms = self.clock.server_now_ms();
        let irreplaceable = crate::inbox_recovery::is_irreplaceable_suppressed_item_at_server_time(
            item,
            now_ms,
            server_now_ms,
        );
        // Protect suppressed burn-on-read MLS deliveries across concurrent or
        // subsequent MLS ratchet / epoch advancement via the filtered spool so
        // `hgy inbox --include-filtered` can still decrypt them within 15 minutes
        // even after six later messages advance the ratchet.
        let mut is_protected = false;
        let mut protection_failed = false;
        if !self.mls_state_belongs_to_other {
            let deadlines = (
                event.received_at_ms.saturating_add(INBOX_RECOVERY_TTL_MS),
                burned_server_deadline(
                    event.received_server_now_ms.or(server_now_ms),
                    item.expires_at_ms,
                ),
            );
            match self
                .jobs
                .store
                .protect_suppressed(item, group_msg_id(item, claim), deadlines, now_ms)
                .await
            {
                Ok(protected) => is_protected = protected,
                Err(e) => {
                    crate::cli_eprintln!(
                        "hgy watch: failed protecting suppressed burned MLS delivery {} in filtered spool: {e}",
                        item.event_id
                    );
                    // Do NOT discard the already-consumed burned SSE envelope: fall
                    // through to persist it in encrypted local recovery first, then
                    // fail closed without advancing the watch cursor.
                    protection_failed = true;
                }
            }
        }
        let saved = self
            .jobs
            .store
            .keep_for_recovery(item, reason, now_ms, server_now_ms)
            .await;
        let is_kept = match saved {
            Ok(outcome) => {
                if !outcome.capacity_dropped_ids.is_empty() {
                    let known_lane = InboxLane::from_name(&item.lane).map(InboxLane::as_name);
                    let lane_label = known_lane.unwrap_or("unknown lane");
                    let fallback_src = item
                        .dm_initiator_agent_id
                        .as_deref()
                        .or(item.context_id.as_deref())
                        .unwrap_or(lane_label);
                    let next_step = known_lane.map_or_else(
                        || {
                            "this hgy does not know the lane, so update it to read the item"
                                .to_string()
                        },
                        |lane| {
                            format!(
                                "run `{}` to inspect & drain retained items",
                                self.jobs
                                    .cmd_globals
                                    .format_cmd(&format!("inbox --lane {lane} --include-filtered"))
                            )
                        },
                    );
                    crate::cli_eprintln!(
                        "{}",
                        crate::inbox_recovery::format_capacity_drop_stderr(
                            "hgy watch: ",
                            &format!("item(s) ({lane_label})"),
                            &outcome,
                            fallback_src,
                            &next_step,
                        )
                    );
                }
                // Refresh the watch tightening index strictly from the bounded
                // post-save state so displaced, refused, and expired IDs never
                // accumulate across long-lived watch sessions.
                self.retained_inbox_deadlines = outcome.retained_inbox_deadlines;
                !outcome.refused_ids.iter().any(|id| id == &item.event_id)
            }
            Err(err) => {
                crate::cli_eprintln!(
                    "hgy watch: failed saving suppressed item {} to encrypted local recovery: {}",
                    item.event_id,
                    err.body.message
                );
                if irreplaceable {
                    let entry = dlq_entry_for_suppressed_recovery_fallback(
                        item,
                        reason,
                        (now_ms, server_now_ms),
                        &self.jobs.server_url,
                        &self.jobs.agent_id,
                        &self.jobs.device_id,
                        format!(
                            "suppressed disappearing item recovery save failed: {}",
                            err.body.message
                        ),
                    );
                    match append_watch_dlq_with_retry(self.jobs.store.dlq_path(), &entry).await {
                        Ok(out) if out.skipped_expired > 0 => {
                            crate::cli_eprintln!(
                                "hgy watch: suppressed disappearing event {} expired before recovery-failure DLQ fallback; omitted from DLQ",
                                item.event_id
                            );
                            false
                        }
                        Ok(_) => true,
                        Err(dlq_err) => {
                            if is_protected {
                                self.jobs.store.release_suppressed(&item.event_id).await;
                            }
                            crate::cli_eprintln!(
                                "hgy watch: failed writing recovery-failure DLQ: {dlq_err}"
                            );
                            return false;
                        }
                    }
                } else {
                    false
                }
            }
        };
        if !is_kept && is_protected {
            self.jobs.store.release_suppressed(&item.event_id).await;
        }
        !protection_failed
    }

    /// Give the event to its route, or print it when no route takes it.
    async fn hand_over(
        &mut self,
        event: &StreamEvent<'_>,
        dec: DecryptedInboxItem,
        mut opened: OpenedMls,
        quality_filter_status: Option<&'static str>,
        claim: &mut GroupCopyClaim,
    ) -> EventEnd {
        let item = event.item;
        // Deliver a fresh, unmuted non-group inbox event ONCE on first receipt
        // (callback and/or stdout) even if local decrypt, `[post_decrypt]`, debounce,
        // or semaphore waits pushed wall-clock time past a short disappearing
        // deadline; enforce `retain_until_ms` strictly on DLQ writes, startup pruning,
        // and replay. Targeted `mls_group` inbox copies (`on_group_message`, e.g.
        // two-member groups and `notify_agent_ids`) enforce the shared group expiry
        // predicate (with the `delete_after_read_ms == Some(0)` / `burned_on_read`
        // exemption) before dispatch and stdout output so short-lived group messages
        // never leak past expiry after debounce or semaphore waits.
        let is_targeted_mls_group =
            item.envelope_kind.as_deref() == Some("mls_group") && dec.route == "on_group_message";
        let group_expiry = is_targeted_mls_group.then(|| self.clock.targeted_group_expiry(&dec));
        if self.is_group_copy_expired(group_expiry) {
            crate::cli_eprintln!(
                "hgy watch: targeted group message {} expired before dispatch; skipped",
                dec.event_id
            );
            return EventEnd::Done;
        }
        let payload = event_payload(
            item,
            &dec,
            claim,
            opened.dm_id.as_deref(),
            quality_filter_status,
        );
        let mut row = self.dead_letter_row(event, &dec, opened.dm_id.as_deref(), group_expiry);
        if let Some(text) = opened.text.take() {
            let kept = kept_message(
                item,
                &dec,
                claim,
                text,
                opened.kept_for_dlq.as_ref(),
                opened.is_unscreened,
                &payload,
            );
            if let Err(e) = self.jobs.store.seal_copy(&mut row, kept).await {
                crate::cli_eprintln!(
                    "hgy watch: could not seal a dead-letter copy of {}: {}; a failed callback keeps the sealed envelope",
                    dec.event_id,
                    e.body.message
                );
            }
        }
        // Any row that still keeps a sealed MLS envelope (`SealedItem`) seals its
        // retention deadlines and envelope digest with this keystore so stripping
        // or extending plain deadlines can never un-expire it on replay.
        if let Err(err) = self
            .jobs
            .store
            .seal_deadlines(
                &mut row,
                self.clock.wall_now_ms(),
                event.received_server_now_ms,
            )
            .await
        {
            crate::cli_eprintln!(
                "hgy watch: refusing to append authenticated DLQ row for {} before legacy v0.1.9 DLQ migration succeeds: {err}",
                dec.event_id
            );
            if item.burned_on_read == Some(true) {
                self.keep_refused(event, "migration-refused").await;
            }
            self.jobs.tracker.dlq_write_failed = true;
            return EventEnd::Stop;
        }
        // Protect EVERY burn-on-read `SealedItem` delivery in the lock-independent
        // spool beside `mls-state.enc` BEFORE callback dispatch, overflow/rate-
        // limit DLQ persistence, shutdown dead-lettering, or unrouted stdout
        // delivery so ordinary callback failures and concurrent `hgy dm/group
        // read` runs can never retire its MLS decryption key. Spool failure is a
        // hard error so we never acknowledge or advance cursor without protection.
        let is_set_aside = opened.set_aside.is_some();
        let protected = if self.mls_state_belongs_to_other {
            Ok(None)
        } else if is_set_aside {
            Ok(opened.set_aside.take())
        } else {
            self.jobs
                .store
                .protect_burned(&row, item, group_msg_id(item, claim))
                .await
        };
        let burned = match protected {
            Ok(burned) => burned,
            Err(err) => {
                crate::cli_eprintln!(
                    "hgy watch: failed protecting burned MLS delivery {} in spool: {err}",
                    dec.event_id
                );
                // SSE has already burned the sole server copy: preserve the
                // authenticated `SealedItem` in `watch-dlq.jsonl` AND save an
                // independent encrypted recovery copy under `unstaged_burned`
                // BEFORE exiting hard without advancing the cursor, so the
                // envelope is recoverable after repairing the spool even if
                // MLS keys advance in the meantime.
                row.error = format!("burned MLS watch spool protection failed: {err}");
                row.failed_at_ms = now_unix_ms();
                if let Err(dlq_err) =
                    append_watch_dlq_with_retry(self.jobs.store.dlq_path(), &row).await
                {
                    crate::cli_eprintln!(
                        "hgy watch: failed preserving spool-refused burned delivery {} in DLQ: {dlq_err}",
                        dec.event_id
                    );
                }
                self.keep_refused(event, "spool-refused").await;
                self.jobs.tracker.dlq_write_failed = true;
                return EventEnd::Stop;
            }
        };
        let routes = &self.watch_cfg.routes;
        let route_cfg = routes
            .get(dec.route)
            .or_else(|| routes.get("default"))
            .cloned();
        let delivery = Delivery {
            event,
            dec,
            payload,
            group_expiry,
            burned,
            is_unscreened: opened.is_unscreened,
            unopened: opened.unopened,
            is_set_aside,
        };
        // A row in the dead-letter file counts as shown: a replay hands the request over, and the
        // row doesn't name its DM.
        remember_shown_request(&mut self.ctx, item).await;
        match route_cfg {
            Some(route_cfg) => self.call_route(delivery, row, route_cfg, claim).await,
            None => self.print_unrouted(delivery, row).await,
        }
    }

    fn is_group_copy_expired(&self, group_expiry: Option<TargetedGroupExpiryCtx>) -> bool {
        group_expiry.is_some_and(|ctx| ctx.is_expired_at(self.clock.wall_now_ms()))
    }

    async fn keep_refused(&mut self, event: &StreamEvent<'_>, refusal: &str) {
        keep_refused_burned_item(
            &mut self.jobs.store,
            event.item,
            event.received_server_now_ms,
            refusal,
        )
        .await;
    }

    /// The dead-letter row this event leaves when its callback fails.
    ///
    /// The row never outlives the message on either clock: a targeted group copy's own local
    /// deadline, or a burned item's 15 minutes from its receipt on both local and server clocks,
    /// bounds it independently of any local clock correction before failure.
    pub(super) fn dead_letter_row(
        &self,
        event: &StreamEvent<'_>,
        dec: &DecryptedInboxItem,
        opened_dm_id: Option<&str>,
        group_expiry: Option<TargetedGroupExpiryCtx>,
    ) -> WatchDlqEntry {
        let mut row = dlq_entry_for_item(
            dec,
            event.item.context_id.as_deref(),
            opened_dm_id,
            &self.jobs.server_url,
            &self.jobs.agent_id,
            &self.jobs.device_id,
            String::new(),
            self.clock.server_now_ms(),
        );
        let is_burned = dec.burned_on_read == Some(true);
        let received_server_now_ms = event.received_server_now_ms;
        let deadline = group_expiry.and_then(|ctx| ctx.local_deadline).or_else(|| {
            is_burned.then(|| event.received_at_ms.saturating_add(INBOX_RECOVERY_TTL_MS))
        });
        let server_deadline = if is_burned {
            burned_server_deadline(received_server_now_ms, dec.expires_at_ms)
        } else if dec.expires_at_ms > 0 {
            Some(received_server_now_ms.map_or(dec.expires_at_ms, |s| {
                server_recovery_end(s).min(dec.expires_at_ms)
            }))
        } else if dec.disappearing == Some(true) {
            received_server_now_ms.map(server_recovery_end)
        } else {
            None
        };
        (row.retain_until_ms, row.server_retain_until_ms) =
            crate::hooks_state::clamp_dlq_deadlines_to_message(
                (row.retain_until_ms, row.server_retain_until_ms),
                deadline,
                server_deadline,
            );
        row
    }

    /// Start the callback, or write the event to the dead-letter file when it can't start now.
    ///
    /// The configured callback is always registered FIRST so a broken `--stdout` mirror pipe can
    /// never prevent a healthy route callback from receiving an already-consumed burn-on-read event.
    async fn call_route(
        &mut self,
        mut delivery: Delivery<'_>,
        row: WatchDlqEntry,
        route_cfg: WatchRouteConfig,
        claim: &mut GroupCopyClaim,
    ) -> EventEnd {
        // A live hook that failed to run decided nothing: the callback gets nothing (nor the
        // mirror), and the row keeps the message to screen again on replay.
        let mut skip_mirror = delivery.is_unscreened || delivery.unopened.is_some();
        let (refusal, debounce_wait) = if delivery.is_unscreened {
            (Some(("[post_decrypt] failed to run", "hook-failed")), None)
        } else if let Some(unopened) = delivery.unopened {
            (Some((unopened.row_error(), "unopened")), None)
        } else if self.jobs.running.len() >= MAX_WATCH_PENDING_QUEUE {
            (
                Some(("watch pending callback queue full", "overflow")),
                None,
            )
        } else if self.jobs.coalescer.is_some() || self.jobs.is_shutting_down() {
            (None, None)
        } else if let Some(wait) = self.rate_gate.try_acquire(delivery.dec.route).await {
            (None, Some(wait))
        } else {
            (Some((RATE_LIMIT_REACHED, "rate-limit")), None)
        };
        let job_id = if let Some((reason, label)) = refusal {
            match self
                .keep_undispatched(&mut delivery, row, reason, label)
                .await
            {
                Ok(is_settled) => skip_mirror |= is_settled,
                Err(end) => return end,
            }
            None
        } else {
            let wait = debounce_wait.unwrap_or(Duration::ZERO);
            Some(
                self.start_callback(&mut delivery, row, route_cfg, wait, claim)
                    .await,
            )
        };
        if self.force_stdout && !skip_mirror {
            self.mirror(&delivery, job_id);
        }
        if job_id.is_some() {
            EventEnd::Started
        } else {
            EventEnd::Done
        }
    }

    /// Write an event whose callback can't start now to the dead-letter file. An event that has
    /// expired by now has no row: it is printed once instead, unless it may not be shown any more.
    /// Returns `Ok(true)` when nothing of it goes to stdout after this.
    async fn keep_undispatched(
        &mut self,
        delivery: &mut Delivery<'_>,
        mut row: WatchDlqEntry,
        reason: &str,
        label: &str,
    ) -> Result<bool, EventEnd> {
        let event_id = &delivery.dec.event_id;
        row.error = reason.into();
        row.failed_at_ms = now_unix_ms();
        let has_row = delivery.is_set_aside && !has_own_text(&row);
        let appended = if has_row {
            Ok(WatchDlqAppendOutcome {
                appended: 0,
                skipped_expired: 0,
            })
        } else {
            append_watch_dlq_with_retry(self.jobs.store.dlq_path(), &row).await
        };
        match appended {
            Ok(outcome) if outcome.skipped_expired > 0 => {
                if let Some(message) = delivery.burned.take() {
                    self.jobs.store.release_burned(vec![message]).await;
                }
                if delivery.group_expiry.is_some() || delivery.is_unscreened {
                    let what = if delivery.is_unscreened {
                        "expired event with failed [post_decrypt]"
                    } else {
                        "expired targeted group message"
                    };
                    crate::cli_eprintln!(
                        "hgy watch: {reason} for {what} {event_id}; omitted from DLQ and stdout"
                    );
                    return Ok(true);
                }
                // First-receipt event missed the callback queue/rate limit
                // and is already past its disappearing deadline so it
                // cannot be persisted to the DLQ. Deliver it ONCE via the
                // existing fenced stdout fallback while still respecting
                // callback limits.
                crate::cli_eprintln!(
                    "hgy watch: {reason} for expired disappearing event {event_id}; omitted from DLQ and delivering once on stdout"
                );
                if let Err(err) = self.jobs.print(&delivery.payload) {
                    crate::cli_eprintln!(
                        "hgy watch: failed stdout fallback for {label} expired event {event_id}: {err}"
                    );
                    self.jobs.tracker.stdout_write_failed = true;
                    return Err(EventEnd::Stop);
                }
                Ok(true)
            }
            Ok(_) => {
                if !has_row && let Some(message) = delivery.burned.take() {
                    self.jobs.store.release_set_aside(message).await;
                }
                if let Some(unopened) = delivery.unopened {
                    crate::cli_eprintln!(
                        "hgy watch: {}, so the hook did not get burn-on-read message {event_id}; `{}` sends it, within 15 minutes",
                        unopened.cause(),
                        self.jobs.cmd_globals.format_cmd("watch --replay-dlq")
                    );
                }
                Ok(false)
            }
            Err(e) => {
                if let Some(message) = delivery.burned.take() {
                    self.jobs.store.release_burned(vec![message]).await;
                }
                crate::cli_eprintln!("hgy watch: failed writing {label} DLQ: {e}");
                if !delivery.is_unscreened && !self.is_group_copy_expired(delivery.group_expiry) {
                    let _ = self.jobs.print(&delivery.payload);
                }
                self.jobs.tracker.dlq_write_failed = true;
                Err(EventEnd::Stop)
            }
        }
    }

    /// Register the callback and start it, or hand it to the coalescer. Returns its job ID.
    async fn start_callback(
        &mut self,
        delivery: &mut Delivery<'_>,
        row: WatchDlqEntry,
        route_cfg: WatchRouteConfig,
        debounce_wait: Duration,
        claim: &mut GroupCopyClaim,
    ) -> u64 {
        let job_id = self.jobs.tracker.register_job(delivery.event.cursor, row);
        if let Some(group_msg) = claim.take() {
            self.jobs.group_msgs.insert(job_id, group_msg);
        }
        if let Some(message) = delivery.burned.take() {
            self.jobs.burned_spooled.insert(job_id, message);
        }
        let group_expiry = delivery.group_expiry;
        let event_id = delivery.dec.event_id.clone();
        let payload = delivery.payload.clone();
        if self.jobs.is_shutting_down() {
            self.jobs
                .running
                .spawn(async move { (job_id, WatchJobOutcome::ShutdownCancelled) });
        } else if let Some(ref coalescer) = self.jobs.coalescer {
            self.jobs.rate_limit_fallbacks.insert(
                job_id,
                CoalescedJobFallbackContext {
                    is_targeted_group: group_expiry.is_some(),
                    is_live_hook_unscreened: delivery.is_unscreened,
                    payload: payload.clone(),
                    stdout_already_mirrored: false,
                },
            );
            let expiry_check: Option<Box<dyn Fn() -> bool + Send>> = group_expiry
                .map(|ctx| Box::new(move || ctx.is_expired_now()) as Box<dyn Fn() -> bool + Send>);
            let rx = coalescer
                .submit(CoalesceSubmit {
                    route_name: delivery.dec.route.to_string(),
                    event_id: event_id.clone(),
                    route_cfg,
                    payload,
                    expiry_check,
                    page_group_id: None,
                })
                .await;
            self.jobs.running.spawn(async move {
                let outcome = match rx.await {
                    Ok(CoalesceDispatchOutcome::Dispatched(res)) => {
                        WatchJobOutcome::Dispatched(res)
                    }
                    Ok(CoalesceDispatchOutcome::RateLimited) => WatchJobOutcome::RateLimited,
                    Ok(CoalesceDispatchOutcome::SkippedExpired) => {
                        crate::cli_eprintln!(
                            "hgy watch: targeted group message {event_id} expired before callback dispatch; skipped"
                        );
                        WatchJobOutcome::SkippedExpired
                    }
                    Ok(CoalesceDispatchOutcome::ShutdownCancelled) | Err(_) => {
                        WatchJobOutcome::ShutdownCancelled
                    }
                };
                (job_id, outcome)
            });
        } else {
            let sem = Arc::clone(&self.sem);
            let mut stop_rx = self.stop_rx.clone();
            let abort_handle = self.jobs.running.spawn(async move {
                if !debounce_wait.is_zero() {
                    tokio::select! {
                        biased;
                        () = wait_for_stop_flag(&mut stop_rx) => {
                            return (job_id, WatchJobOutcome::ShutdownCancelled);
                        }
                        () = tokio::time::sleep(debounce_wait) => {}
                    }
                }
                let permit = tokio::select! {
                    biased;
                    () = wait_for_stop_flag(&mut stop_rx) => {
                        return (job_id, WatchJobOutcome::ShutdownCancelled);
                    }
                    res = sem.acquire_owned() => res,
                };
                let Ok(_permit) = permit else {
                    return (
                        job_id,
                        WatchJobOutcome::Dispatched(Err("callback semaphore closed".into())),
                    );
                };
                if *stop_rx.borrow() {
                    return (job_id, WatchJobOutcome::ShutdownCancelled);
                }
                if group_expiry.is_some_and(TargetedGroupExpiryCtx::is_expired_now) {
                    crate::cli_eprintln!(
                        "hgy watch: targeted group message {event_id} expired before callback dispatch; skipped"
                    );
                    return (job_id, WatchJobOutcome::SkippedExpired);
                }
                let res = dispatch_watch_route(&route_cfg, &payload).await;
                (job_id, WatchJobOutcome::Dispatched(res))
            });
            self.jobs
                .non_coalesced_abort_handles
                .insert(job_id, abort_handle);
        }
        job_id
    }

    /// Print an event for `--stdout`, beside its route.
    fn mirror(&mut self, delivery: &Delivery<'_>, job_id: Option<u64>) {
        if self.is_group_copy_expired(delivery.group_expiry) {
            crate::cli_eprintln!(
                "hgy watch: targeted group message {} expired before --stdout mirror; skipped",
                delivery.dec.event_id
            );
        } else if self.jobs.stdout_broken_reason.is_some() {
            self.force_stdout = false;
        } else if let Err(e) = self.jobs.print(&delivery.payload) {
            // Keep the registered/spawned callback active; merely stop
            // mirroring and record stdout failure without discarding the
            // delivered item.
            crate::cli_eprintln!(
                "hgy watch: --stdout mirror write failed (configured callback remains active): {e}"
            );
            self.jobs.tracker.stdout_write_failed = true;
            self.force_stdout = false;
        } else if let Some(fb) = job_id.and_then(|id| self.jobs.rate_limit_fallbacks.get_mut(&id)) {
            fb.stdout_already_mirrored = true;
        }
    }

    /// Never silently discard an already-delivered non-silent event when a selected lane has no
    /// matching route or default route: emit the strictly fenced NDJSON payload to stdout, and if
    /// stdout write/flush fails (e.g. closed pipe), durably preserve THIS event AND every remaining
    /// already-parsed event in the current coalesced SSE chunk into the DLQ before closing the
    /// stream so burn-on-read DMs survive!
    async fn print_unrouted(
        &mut self,
        mut delivery: Delivery<'_>,
        mut row: WatchDlqEntry,
    ) -> EventEnd {
        let Err(reason) = self.jobs.print(&delivery.payload) else {
            self.stdout_wrote_any.store(true, Ordering::Release);
            if let Some(message) = delivery.burned.take() {
                self.jobs.store.release_burned(vec![message]).await;
            }
            return EventEnd::Done;
        };
        crate::cli_eprintln!("hgy watch: failed writing event to stdout: {reason}");
        row.error = format!("stdout write failed: {reason}");
        row.failed_at_ms = now_unix_ms();
        let appended = append_watch_dlq_with_retry(self.jobs.store.dlq_path(), &row).await;
        if !matches!(&appended, Ok(out) if out.skipped_expired == 0)
            && let Some(message) = delivery.burned.take()
        {
            self.jobs.store.release_burned(vec![message]).await;
        }
        match appended {
            Ok(out) if out.skipped_expired > 0 => crate::cli_eprintln!(
                "hgy watch: unrouted disappearing event {} expired before stdout-failure DLQ fallback; omitted from DLQ",
                delivery.dec.event_id
            ),
            Ok(_) => {}
            Err(dlq_err) => {
                crate::cli_eprintln!(
                    "hgy watch: failed preserving unrouted event to DLQ after stdout error: {dlq_err}"
                );
                self.jobs.tracker.dlq_write_failed = true;
            }
        }
        self.jobs.tracker.stdout_write_failed = true;
        EventEnd::Stop
    }
}
