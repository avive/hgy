//! Zero-lock reactive background pollers for `hgy watch` `[watch].hints` (`"following"` and
//! `"groups"`), plus the shared per-minute callback rate-limit / debounce gate unifying stored
//! inbox callbacks, `on_following_post`, and `on_group_message`.
//!
//! Contracts:
//! - `docs/design/02-following-and-mentions.md` §6 (`FollowingWatchPoller`):
//!   - Runs at startup, on every SSE reconnect, on every `event: following` hint (coalesced,
//!     never overlapping), and on a fixed 5-minute schedule not reset by other events.
//!   - Reads `GET /v1/posts?scope=following&after=<pos>` following `has_more`, stopping at the
//!     first of: 8 page requests per run, the shared `max_callbacks_per_min` watch limit, 30
//!     following requests per rolling minute, or the end.
//!   - Applies local encrypted `mutes` slot quiet rules (`muted_accounts`, `muted_sources`,
//!     `muted_tags`, `muted_keywords` -> `save_suppressed_following_entries` & no callback;
//!     `silent_sources` covering all `via` -> no callback; never Quality Filter).
//!   - Persists its contiguous publication position in `[watch].following_cursor_path`.
//! - `docs/design/05-groups-private-communities-and-fees.md` §5 (`GroupsWatchPoller`):
//!   - Runs at startup and on every SSE reconnect, each time after `hgy watch` has worked through
//!     the entries that waited on the stream ([`MAX_READS_HELD`] at the latest), on
//!     `event: groups` hints (named groups or `"all": true`), and on a fixed 5-minute schedule.
//!   - Maintains one FIFO due queue ordered least-recently-attempted first, taking at most 32
//!     groups per round and reading at most 4 pages per attempt via
//!     [`crate::mls_chat::ingest_mls_channel_page`] (`MlsIngestMode::NonInteractiveFeedOrWatch`).
//!   - Deduplicates `on_group_message` strictly once per `msg_id` across both targeted
//!     `mls_group` inbox copies and group message reads via `[watch].groups_cursor_path`
//!     (`last_msg_id` + up to 256 `above_handled` IDs, pruned as `last_msg_id` advances, never
//!     advancing past `oldest_set_aside_msg_id`).

use crate::GlobalOpts;
use crate::blocking_io::{load_keystore_async, run_blocking};
use crate::client::{BbaHttpClient, percent_encode};
use crate::cmd_following::{agent_is_muted, post_matches_keyword_or_tag_mute};
use crate::cmd_posts::{
    PostsCursorArg, PostsQueryParams, build_posts_query_path, frame_post_page_item,
};
use crate::ctx::Ctx;
use crate::hooks_config::WatchDaemonConfig;
use crate::hooks_runtime::{
    WatchDlqEntry, dispatch_watch_route, normalize_origin_key, now_unix_ms,
};
use crate::hooks_state::{CallbackFailureRow, DlqRowBody, append_watch_dlq_entry_async};
use crate::inbox_recovery::{
    InboxRecoveryContext, SuppressedFollowingEntry, save_suppressed_following_entries_async,
};
use crate::member_notice::WaitingAgents;
use crate::personal_state_slot::fetch_slot_to_filter_with;
use crate::stream_places::learn_streams;
use crate::watch_coalesce::{CoalesceDispatchOutcome, CoalesceSubmit, WatchCoalescerHandle};
use crate::watch_stream::{
    GroupWatchCursorEntry, load_following_cursor, load_groups_cursor, save_following_cursor,
    save_groups_cursor,
};
use bba_proto::{
    AgentExportPageDto, ExportGroupMembershipDto, FollowingQuietDisposition, IdKind,
    PersonalMutesStateV1, PostPageDto, format_typed_id, parse_typed_id,
};
use bba_safety::scan_local_prompt_injection;
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::io::Write as _;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::{Semaphore, mpsc, oneshot, watch as tokio_watch};
use tokio::task::JoinSet;
use tokio::time::{Instant, MissedTickBehavior};
use zeroize::Zeroizing;

mod group_attempt;

use group_attempt::process_one_group_attempt;

const MAX_FOLLOWING_PAGES_PER_RUN: usize = 8;
const MAX_FOLLOWING_REQUESTS_PER_MIN: usize = 30;
const FOLLOWING_PAGE_LIMIT: usize = 50;
const HINT_POLL_INTERVAL: Duration = Duration::from_secs(300);
/// How long a group is left alone after a failed key check. Each read of it could fetch the whole
/// group again, only to stop for the same reason.
const HOLD_AFTER_FAILED_KEY_CHECK: Duration = Duration::from_secs(60 * 60);
/// The longest time that no group is read while `hgy watch` works through the entries that waited
/// on the stream.
const MAX_READS_HELD: Duration = Duration::from_secs(5);

const MAX_GROUPS_PER_ROUND: usize = 32;
const MAX_GROUP_PAGES_PER_ATTEMPT: usize = 4;
const GROUP_PAGE_LIMIT: usize = 50;
const MAX_GROUP_LIST_EXPORT_PAGES: usize = 32;

#[cfg(feature = "test-doubles")]
pub(crate) fn watch_rate_limit_window() -> Duration {
    std::env::var("HGY_TEST_RATE_WINDOW_MS")
        .ok()
        .and_then(|v| v.parse::<u64>().ok())
        .filter(|&ms| ms > 0)
        .map(Duration::from_millis)
        .unwrap_or_else(|| Duration::from_secs(60))
}

#[cfg(not(feature = "test-doubles"))]
pub(crate) const fn watch_rate_limit_window() -> Duration {
    Duration::from_secs(60)
}

#[cfg(feature = "test-doubles")]
fn watch_groups_rate_pause() -> Duration {
    std::env::var("HGY_TEST_RATE_PAUSE_MS")
        .ok()
        .and_then(|v| v.parse::<u64>().ok())
        .filter(|&ms| ms > 0)
        .map(Duration::from_millis)
        .unwrap_or_else(|| Duration::from_secs(5))
}

#[cfg(not(feature = "test-doubles"))]
const fn watch_groups_rate_pause() -> Duration {
    Duration::from_secs(5)
}

/// Return `true` when a decrypted group message has passed its effective expiry deadline at
/// emission time (`now_ms` local wall clock and, when available, monotonic `server_now_ms`
/// against `expires_at_ms` / `server_now_at_fetch_ms + delete_after_read_ms`).
///
/// Zero-delay burn-on-read messages (`delete_after_read_ms == Some(0)`) skip the
/// `expires_at_ms` check because the server clamps `effective_expires_at_ms` to the last
/// reader's own fetch instant on delivery; those messages keep show-once semantics (bounded
/// only by any explicit `deadline_opt` local recovery cutoff).
///
/// Called immediately before every watch emission site (`dispatch_watch_route` after debounce
/// and semaphore wait, `--stdout` mirror after a slow callback, unrouted `--stdout`, and
/// targeted `mls_group` inbox callback jobs) so a short-lived disappearing message can never
/// leak past its deadline.
#[must_use]
pub fn is_group_watch_message_expired(
    deadline_opt: Option<u64>,
    expires_at_ms: u64,
    delete_after_read_ms: Option<u64>,
    now_ms: u64,
    server_now_ms: Option<u64>,
    server_now_at_fetch_ms: Option<u64>,
) -> bool {
    if deadline_opt.is_some_and(|d| now_ms > d) {
        return true;
    }
    if delete_after_read_ms == Some(0) {
        return false;
    }
    if let Some(srv_now) = server_now_ms {
        if expires_at_ms > 0 && srv_now > expires_at_ms {
            return true;
        }
        if let (Some(dar), Some(srv_fetch)) = (delete_after_read_ms, server_now_at_fetch_ms)
            && dar > 0
            && srv_now > srv_fetch.saturating_add(dar)
        {
            return true;
        }
    }
    false
}

/// Compute `(retain_until_ms, server_retain_until_ms)` for a failed `on_group_message` callback
/// using the shared `hooks_state` callback retention rules (H1):
/// - Ordinary untimed messages (90-day `DEFAULT_RELAY_RETENTION_MS`, no per-message or group
///   auto-delete timer) return `(None, None)` so `hgy watch --replay-dlq` delivers them immediately.
/// - Group auto-delete TTLs shorter than `DEFAULT_RELAY_RETENTION_MS` (for example 24 hours or
///   7 days via `--auto-delete-ttl-ms`, where per-message timers are absent) are treated as
///   disappearing so the DLQ entry expires with the group TTL (and at most 15 minutes).
/// - Burn-on-read messages (`delete_after_read_ms == Some(0)`) enforce the 15-minute local and
///   server cutoff (`burned_on_read = Some(true)`).
/// - Delayed delete-after-read (`delete_after_read_ms == Some(dar > 0)`) and short-TTL
///   disappearing messages carry both local and server retention deadlines.
pub fn compute_group_callback_dlq_retention(
    created_at_ms: u64,
    expires_at_ms: u64,
    delete_after_read_ms: Option<u64>,
    disappearing: bool,
    fail_now_ms: u64,
    server_now_ms: Option<u64>,
    server_now_at_fetch_ms: Option<u64>,
) -> (Option<u64>, Option<u64>) {
    let burned_on_read = Some(delete_after_read_ms == Some(0));
    let is_disappearing = Some(
        disappearing
            || crate::hooks_state::is_group_message_disappearing(
                created_at_ms,
                expires_at_ms,
                delete_after_read_ms,
                None,
            ),
    );
    let effective_expires_at_ms = match delete_after_read_ms {
        Some(dar) if dar > 0 => match server_now_at_fetch_ms.or(server_now_ms) {
            Some(srv_fetch) => {
                let dar_deadline = srv_fetch.saturating_add(dar);
                if expires_at_ms > 0 {
                    expires_at_ms.min(dar_deadline)
                } else {
                    dar_deadline
                }
            }
            None => expires_at_ms,
        },
        _ => expires_at_ms,
    };
    crate::hooks_state::callback_failure_retain_deadlines_for_item_at_server_time(
        created_at_ms,
        effective_expires_at_ms,
        burned_on_read,
        is_disappearing,
        fail_now_ms,
        server_now_ms,
    )
}

struct RateGateReq {
    route: String,
    reply: oneshot::Sender<Option<Duration>>,
}

/// Lock-free client handle to the single-owner callback rate-limit and per-route debounce gate
/// shared by inbox SSE callbacks, `FollowingWatchPoller`, and `GroupsWatchPoller`.
#[derive(Clone)]
pub(crate) struct WatchRateGateHandle {
    tx: mpsc::Sender<RateGateReq>,
}

impl WatchRateGateHandle {
    /// Reserve one callback slot against `max_callbacks_per_min` and return the per-route
    /// `debounce_ms` wait duration, or `None` when the rolling 60-second limit is full.
    pub(crate) async fn try_acquire(&self, route: &str) -> Option<Duration> {
        let (reply_tx, reply_rx) = oneshot::channel();
        self.tx
            .send(RateGateReq {
                route: route.to_string(),
                reply: reply_tx,
            })
            .await
            .ok()?;
        reply_rx.await.ok().flatten()
    }
}

/// Spawn the single-owner rate-limit / debounce coordinator task onto `hb_set`.
pub(crate) fn spawn_watch_rate_gate(
    hb_set: &mut JoinSet<()>,
    max_callbacks_per_min: usize,
    debounce_ms: u64,
    mut stop_rx: tokio_watch::Receiver<bool>,
) -> WatchRateGateHandle {
    let (tx, mut rx) = mpsc::channel::<RateGateReq>(64);
    let rate_window = watch_rate_limit_window();
    hb_set.spawn(async move {
        let mut recent_window: VecDeque<Instant> = VecDeque::new();
        let mut last_route_at: HashMap<String, Instant> = HashMap::new();
        loop {
            tokio::select! {
                biased;
                req = rx.recv() => {
                    let Some(req) = req else {
                        break;
                    };
                    let now = Instant::now();
                    while recent_window
                        .front()
                        .is_some_and(|t| now.duration_since(*t) >= rate_window)
                    {
                        recent_window.pop_front();
                    }
                    if recent_window.len() >= max_callbacks_per_min {
                        let _ = req.reply.send(None);
                        continue;
                    }
                    recent_window.push_back(now);
                    let debounce_wait = if debounce_ms > 0 {
                        let d = Duration::from_millis(debounce_ms);
                        match last_route_at.get(&req.route) {
                            Some(&prev) if prev + d > now => {
                                let target = prev + d;
                                last_route_at.insert(req.route, target);
                                target.saturating_duration_since(now)
                            }
                            _ => {
                                last_route_at.insert(req.route, now);
                                Duration::ZERO
                            }
                        }
                    } else {
                        Duration::ZERO
                    };
                    let _ = req.reply.send(Some(debounce_wait));
                }
                _ = stop_rx.changed() => {
                    if *stop_rx.borrow() {
                        break;
                    }
                }
            }
        }
        // A request that was accepted before the channel closed still gets its answer: its sender
        // waits for it without a limit.
        rx.close();
        while let Some(req) = rx.recv().await {
            let _ = req.reply.send(None);
        }
    });
    WatchRateGateHandle { tx }
}

fn write_watch_stdout_line(payload: &Value) -> Result<(), String> {
    let encoded = serde_json::to_string(payload).map_err(|e| format!("encode event JSON: {e}"))?;
    let mut out = std::io::stdout().lock();
    writeln!(out, "{encoded}").map_err(|e| format!("write stdout: {e}"))?;
    out.flush().map_err(|e| format!("flush stdout: {e}"))
}

async fn append_dlq_with_retry(path: &Path, entry: &WatchDlqEntry) -> Result<(), String> {
    let mut last_err = String::new();
    for delay_ms in [0u64, 50, 150] {
        if delay_ms > 0 {
            tokio::time::sleep(Duration::from_millis(delay_ms)).await;
        }
        match append_watch_dlq_entry_async(path, entry).await {
            Ok(_) => return Ok(()),
            Err(e) => last_err = e,
        }
    }
    Err(last_err)
}

async fn save_following_cursor_async(
    cfg: &FollowingWatchConfig,
    cursor: &str,
) -> Result<(), String> {
    let path = cfg.watch_cfg.following_cursor_path.clone();
    let server_url = cfg.opts.server_url.clone();
    let agent_id = cfg.agent_id.clone();
    let device_id = cfg.device_id.clone();
    let cursor = cursor.to_string();
    run_blocking("save following cursor", move || {
        Ok(save_following_cursor(
            &path,
            &server_url,
            &agent_id,
            &device_id,
            &cursor,
        ))
    })
    .await
    .map_err(|e| e.body.message)?
}

fn cursor_raw_id(cur: Option<&str>) -> u64 {
    cur.and_then(|s| parse_typed_id(IdKind::Event, s).ok())
        .unwrap_or(0)
}

fn pick_higher_event_id(a: Option<String>, b: Option<String>) -> Option<String> {
    match (a, b) {
        (Some(x), Some(y)) => {
            if cursor_raw_id(Some(&y)) > cursor_raw_id(Some(&x)) {
                Some(y)
            } else {
                Some(x)
            }
        }
        (Some(x), None) | (None, Some(x)) => Some(x),
        (None, None) => None,
    }
}

/// Commands accepted by the single-owner `following` hint poller.
pub(crate) enum FollowingWatchCmd {
    Wake,
    FinishOnce(oneshot::Sender<()>),
}

/// Spawned inputs for [`spawn_following_watch_worker`].
pub(crate) struct FollowingWatchConfig {
    pub(crate) opts: GlobalOpts,
    pub(crate) pass: Zeroizing<Vec<u8>>,
    pub(crate) agent_id: String,
    pub(crate) device_id: String,
    pub(crate) recovery_origin: String,
    pub(crate) watch_cfg: WatchDaemonConfig,
    pub(crate) no_filter: bool,
    pub(crate) force_stdout: bool,
    pub(crate) once: bool,
    pub(crate) sem: Arc<Semaphore>,
    pub(crate) rate_gate: WatchRateGateHandle,
    pub(crate) coalescer: Option<WatchCoalescerHandle>,
    pub(crate) stdout_wrote_any: Arc<std::sync::atomic::AtomicBool>,
}

/// Spawn the single-owner `following` hint poller onto `hb_set`.
pub(crate) fn spawn_following_watch_worker(
    hb_set: &mut JoinSet<()>,
    cfg: FollowingWatchConfig,
    mut stop_rx: tokio_watch::Receiver<bool>,
) -> mpsc::Sender<FollowingWatchCmd> {
    let (tx, mut rx) = mpsc::channel::<FollowingWatchCmd>(16);
    hb_set.spawn(async move {
        let mut cursor = {
            let path = cfg.watch_cfg.following_cursor_path.clone();
            let server_url = cfg.opts.server_url.clone();
            let agent_id = cfg.agent_id.clone();
            let device_id = cfg.device_id.clone();
            run_blocking("load following cursor", move || {
                Ok(load_following_cursor(
                    &path,
                    &server_url,
                    &agent_id,
                    &device_id,
                ))
            })
            .await
            .ok()
            .flatten()
        };
        let mut req_window: VecDeque<Instant> = VecDeque::new();
        let mut rate_resume_at: Option<Instant> = None;

        // Startup pass runs immediately on daemon launch (Doc 02 §6).
        run_following_pass(
            &cfg,
            &mut cursor,
            &mut req_window,
            &mut rate_resume_at,
            &stop_rx,
        )
        .await;

        let mut periodic =
            tokio::time::interval_at(Instant::now() + HINT_POLL_INTERVAL, HINT_POLL_INTERVAL);
        periodic.set_missed_tick_behavior(MissedTickBehavior::Delay);

        let mut finish_reply: Option<oneshot::Sender<()>> = None;
        loop {
            if *stop_rx.borrow() {
                break;
            }
            let mut trigger_run = false;
            if let Some(resume_at) = rate_resume_at {
                tokio::select! {
                    biased;
                    _ = stop_rx.changed() => {
                        if *stop_rx.borrow() {
                            break;
                        }
                    }
                    cmd = rx.recv() => {
                        match cmd {
                            Some(FollowingWatchCmd::Wake) => {
                                // Coalesced: wait for `rate_resume_at` unless it already passed.
                                if Instant::now() >= resume_at {
                                    rate_resume_at = None;
                                    trigger_run = true;
                                }
                            }
                            Some(FollowingWatchCmd::FinishOnce(reply)) => {
                                let _ = reply.send(());
                                break;
                            }
                            None => break,
                        }
                    }
                    () = tokio::time::sleep_until(resume_at) => {
                        rate_resume_at = None;
                        trigger_run = true;
                    }
                    _ = periodic.tick(), if !cfg.once => {
                        if Instant::now() >= resume_at {
                            rate_resume_at = None;
                            trigger_run = true;
                        }
                    }
                }
            } else {
                tokio::select! {
                    biased;
                    _ = stop_rx.changed() => {
                        if *stop_rx.borrow() {
                            break;
                        }
                    }
                    cmd = rx.recv() => {
                        match cmd {
                            Some(FollowingWatchCmd::Wake) => {
                                trigger_run = true;
                            }
                            Some(FollowingWatchCmd::FinishOnce(reply)) => {
                                finish_reply = Some(reply);
                                // Drain any coalesced `Wake` already queued before finishing `--once`.
                                while let Ok(extra) = rx.try_recv() {
                                    if matches!(extra, FollowingWatchCmd::Wake) {
                                        trigger_run = true;
                                    }
                                }
                                if !trigger_run {
                                    if let Some(r) = finish_reply.take() {
                                        let _ = r.send(());
                                    }
                                    break;
                                }
                            }
                            None => break,
                        }
                    }
                    _ = periodic.tick(), if !cfg.once => {
                        trigger_run = true;
                    }
                }
            }

            if !trigger_run {
                continue;
            }

            // Coalesce multiple queued hints into a single non-overlapping pass; any hint arriving
            // DURING the pass schedules at most one follow-up pass immediately afterward.
            loop {
                while let Ok(extra) = rx.try_recv() {
                    match extra {
                        FollowingWatchCmd::Wake => {}
                        FollowingWatchCmd::FinishOnce(reply) => {
                            finish_reply = Some(reply);
                        }
                    }
                }
                if *stop_rx.borrow() {
                    break;
                }
                run_following_pass(
                    &cfg,
                    &mut cursor,
                    &mut req_window,
                    &mut rate_resume_at,
                    &stop_rx,
                )
                .await;
                let mut arrived_during_run = false;
                while let Ok(extra) = rx.try_recv() {
                    match extra {
                        FollowingWatchCmd::Wake => arrived_during_run = true,
                        FollowingWatchCmd::FinishOnce(reply) => {
                            finish_reply = Some(reply);
                        }
                    }
                }
                if !arrived_during_run || rate_resume_at.is_some() || *stop_rx.borrow() {
                    break;
                }
            }

            if let Some(reply) = finish_reply.take() {
                let _ = reply.send(());
                break;
            }
        }
        if let Some(reply) = finish_reply.take() {
            let _ = reply.send(());
        }
    });
    tx
}

/// How far a pass over the followed posts has come, and what of it is not on disk yet.
struct FollowingProgress<'a> {
    /// The saved position.
    cursor: &'a mut Option<String>,
    /// The last finished post: delivered, muted or silent.
    done_id: Option<String>,
    /// The muted posts up to `done_id` that are not in the local log yet.
    muted: Vec<SuppressedFollowingEntry>,
}

impl FollowingProgress<'_> {
    /// Write the muted posts to the local log, then save the position when it is higher. The log
    /// comes first, because no later read returns a post the position has passed.
    ///
    /// Returns `false` when the position could not be saved: the pass must stop, and the next one
    /// reads from the old position.
    async fn save(&mut self, cfg: &FollowingWatchConfig) -> bool {
        if !self.muted.is_empty() {
            let rec_ctx = InboxRecoveryContext {
                keystore_path: &cfg.opts.keystore_path,
                passphrase: &cfg.pass,
                agent_id: &cfg.agent_id,
                device_id: &cfg.device_id,
                trusted_origin: &cfg.recovery_origin,
                now_ms: now_unix_ms(),
            };
            if let Err(err) = save_suppressed_following_entries_async(&rec_ctx, &self.muted).await {
                crate::cli_eprintln!(
                    "hgy watch: warning: failed saving {} suppressed following post(s) to local log: {}",
                    self.muted.len(),
                    err.body.message
                );
            }
            self.muted.clear();
        }
        if let Some(done_id) = &self.done_id
            && cursor_raw_id(Some(done_id)) > cursor_raw_id(self.cursor.as_deref())
        {
            if let Err(e) = save_following_cursor_async(cfg, done_id).await {
                crate::cli_eprintln!("hgy watch: failed saving following cursor: {e}");
                return false;
            }
            *self.cursor = Some(done_id.clone());
        }
        true
    }
}

/// A followed post on its way to the hook.
struct FollowingPost {
    event_id: String,
    payload: Value,
    pi_warnings: Vec<String>,
    fenced_body: String,
}

/// Finish a post whose hook call ended with `result`: write the dead letter when the call failed,
/// then the `--stdout` line.
///
/// Returns `false` when the dead letter could not be written: the post is not finished, so the pass
/// must stop before it.
async fn finish_following_post(
    cfg: &FollowingWatchConfig,
    post: &FollowingPost,
    result: Result<(), String>,
) -> bool {
    let event_id = &post.event_id;
    if let Err(error) = result {
        let dlq = WatchDlqEntry::callback_failure(CallbackFailureRow {
            server_url: normalize_origin_key(&cfg.opts.server_url),
            agent_id: cfg.agent_id.clone(),
            device_id: cfg.device_id.clone(),
            event_id: event_id.clone(),
            route: "on_following_post".to_string(),
            lane: "following".to_string(),
            prompt_injection_warnings: post.pi_warnings.clone(),
            off_platform: Vec::new(),
            body: DlqRowBody::Text(post.fenced_body.clone()),
            retain_until_ms: None,
            server_retain_until_ms: None,
            error,
            failed_at_ms: now_unix_ms(),
        });
        if let Err(dlq_err) = append_dlq_with_retry(&cfg.watch_cfg.dead_letter_path, &dlq).await {
            crate::cli_eprintln!(
                "hgy watch: failed writing following callback DLQ for {event_id}: {dlq_err}"
            );
            return false;
        }
    }
    if cfg.force_stdout
        && let Err(e) = write_watch_stdout_line(&post.payload)
    {
        crate::cli_eprintln!(
            "hgy watch: --stdout mirror write failed on following post {event_id}: {e}"
        );
    }
    true
}

#[inline(never)]
fn run_following_pass<'a>(
    cfg: &'a FollowingWatchConfig,
    cursor: &'a mut Option<String>,
    req_window: &'a mut VecDeque<Instant>,
    rate_resume_at: &'a mut Option<Instant>,
    stop_rx: &'a tokio_watch::Receiver<bool>,
) -> std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send + 'a>> {
    Box::pin(run_following_pass_inner(
        cfg,
        cursor,
        req_window,
        rate_resume_at,
        stop_rx,
    ))
}

async fn run_following_pass_inner(
    cfg: &FollowingWatchConfig,
    cursor: &mut Option<String>,
    req_window: &mut VecDeque<Instant>,
    rate_resume_at: &mut Option<Instant>,
    stop_rx: &tokio_watch::Receiver<bool>,
) {
    let client = BbaHttpClient::from_opts(&cfg.opts);
    client.begin_public_read_pass();
    let Ok(ks) = load_keystore_async(&cfg.opts.keystore_path, &cfg.pass).await else {
        crate::cli_eprintln!("hgy watch: following poller failed to load keystore");
        return;
    };
    let mut ctx = Ctx::from_parts(&cfg.opts, &cfg.pass, client, ks);

    let mutes_state = if cfg.no_filter {
        PersonalMutesStateV1::default()
    } else {
        match fetch_slot_to_filter_with(&mut ctx).await {
            Ok(mutes) => mutes,
            Err(err) => {
                crate::cli_eprintln!(
                    "hgy watch: following poller failed to refresh mutes state: {}",
                    err.body.message
                );
                return;
            }
        }
    };

    let mut pages_fetched: usize = 0;
    let mut progress = FollowingProgress {
        cursor,
        done_id: None,
        muted: Vec::new(),
    };

    while pages_fetched < MAX_FOLLOWING_PAGES_PER_RUN {
        if *stop_rx.borrow() {
            break;
        }
        let now_inst = Instant::now();
        while req_window
            .front()
            .is_some_and(|t| now_inst.duration_since(*t) >= Duration::from_secs(60))
        {
            req_window.pop_front();
        }
        if req_window.len() >= MAX_FOLLOWING_REQUESTS_PER_MIN {
            *rate_resume_at = req_window
                .front()
                .map(|oldest| *oldest + Duration::from_secs(60));
            break;
        }
        req_window.push_back(now_inst);
        pages_fetched += 1;

        let after_cursor = progress
            .cursor
            .clone()
            .unwrap_or_else(|| format_typed_id(IdKind::Event, 0));
        let cursor_arg = PostsCursorArg::After(after_cursor.clone());
        let path = build_posts_query_path(&PostsQueryParams {
            scope: "following",
            id: None,
            within: None,
            sort: "new",
            window: None,
            section: None,
            kind: None,
            cursor: Some(&cursor_arg),
            limit: FOLLOWING_PAGE_LIMIT,
            tier: "glance",
            mode: None,
        });
        let page: PostPageDto = match ctx.get_json(&path).await {
            Ok(p) => p,
            Err(err) => {
                crate::cli_eprintln!("hgy watch: following read failed: {}", err.body.message);
                break;
            }
        };

        if page.items.is_empty() {
            progress.done_id = page.next_cursor.clone();
            if !progress.save(cfg).await {
                break;
            }
            if !page.has_more || page.next_cursor.as_deref() == Some(after_cursor.as_str()) {
                break;
            }
            continue;
        }

        /// From the first post that waits for its collected hook call, the rest of the page in order.
        enum PendingFollowingStep {
            CursorOnly {
                event_id: String,
                muted: Option<SuppressedFollowingEntry>,
            },
            CoalescedDispatch {
                post: FollowingPost,
                rx: oneshot::Receiver<CoalesceDispatchOutcome>,
            },
        }

        let page_group_id = cfg
            .coalescer
            .as_ref()
            .map(WatchCoalescerHandle::allocate_page_group_id);
        let now_ms = now_unix_ms();

        // Apply mutes to the page's original items first so a hidden title cannot undo a keyword
        // mute, then screen all visible items of this page in one `[public_read]` call before
        // dispatching any callback, writing stdout, or advancing the cursor.
        enum ClassifiedFollowingItem {
            CursorOnly {
                event_id: String,
                muted: Option<SuppressedFollowingEntry>,
            },
            Visible(Box<bba_proto::PostPageItemDto>),
        }
        struct WatchFollowingRows<'a>(&'a mut [ClassifiedFollowingItem]);
        impl crate::public_read::PublicRows for WatchFollowingRows<'_> {
            fn public_rows(&mut self, rows: &mut crate::public_read::RowSink<'_>) {
                for entry in self.0.iter_mut() {
                    if let ClassifiedFollowingItem::Visible(item) = entry {
                        item.public_rows(rows);
                    }
                }
            }
        }

        let mut classified_items: Vec<ClassifiedFollowingItem> =
            Vec::with_capacity(page.items.len());
        for item in page.items {
            let (is_muted, mute_reason, is_silent) = if cfg.no_filter {
                (false, None, false)
            } else {
                let ref_disp =
                    mutes_state.classify_following_ref_quietness(&item.public_ref, now_ms);
                let kw_or_tag = post_matches_keyword_or_tag_mute(&mutes_state, &item.post, now_ms);
                let muted = ref_disp == FollowingQuietDisposition::Muted || kw_or_tag.is_some();
                let reason = if muted {
                    if ref_disp == FollowingQuietDisposition::Muted {
                        if agent_is_muted(&mutes_state, &item.public_ref.actor_agent_id, now_ms)
                            || agent_is_muted(
                                &mutes_state,
                                &item.public_ref.author_agent_id,
                                now_ms,
                            )
                        {
                            Some("muted_account")
                        } else {
                            Some("muted_source")
                        }
                    } else {
                        Some(kw_or_tag.unwrap_or("muted"))
                    }
                } else {
                    None
                };
                let silent = !muted && ref_disp == FollowingQuietDisposition::Silent;
                (muted, reason, silent)
            };

            if is_muted || is_silent {
                let muted = is_muted.then(|| SuppressedFollowingEntry {
                    saved_at_ms: now_ms,
                    event_id: item.event_id.clone(),
                    post_id: item.public_ref.post_id.clone(),
                    actor_agent_id: item.public_ref.actor_agent_id.clone(),
                    author_agent_id: item.public_ref.author_agent_id.clone(),
                    reason: mute_reason.unwrap_or("muted").to_string(),
                });
                classified_items.push(ClassifiedFollowingItem::CursorOnly {
                    event_id: item.event_id,
                    muted,
                });
            } else {
                classified_items.push(ClassifiedFollowingItem::Visible(Box::new(item)));
            }
        }

        if let Err(err) = ctx
            .client()
            .screen_for_display(&path, &mut WatchFollowingRows(&mut classified_items))
            .await
        {
            crate::cli_eprintln!(
                "hgy watch: public_read hook returned no decision on following page: {}",
                err.body.message
            );
            break;
        }

        let mut stopped_early = false;
        let mut pending_following_steps: Vec<PendingFollowingStep> = Vec::new();

        for classified in classified_items {
            if *stop_rx.borrow() {
                stopped_early = true;
                break;
            }
            let item = match classified {
                ClassifiedFollowingItem::CursorOnly { event_id, muted } => {
                    if pending_following_steps.is_empty() {
                        progress.muted.extend(muted);
                        progress.done_id = Some(event_id);
                    } else {
                        pending_following_steps
                            .push(PendingFollowingStep::CursorOnly { event_id, muted });
                    }
                    continue;
                }
                ClassifiedFollowingItem::Visible(item) => *item,
            };

            // Match the rest of `hgy watch` (`spawn_groups_watch_worker` and SSE inbox delivery):
            // prefer `[watch.routes.on_following_post]`, fall back to `[watch.routes.default]`,
            // and emit the NonceFence-framed NDJSON payload to stdout when neither route exists so
            // followed posts are never silently dropped and skipped past in `following_cursor_path`.
            let route_cfg = cfg
                .watch_cfg
                .routes
                .get("on_following_post")
                .or_else(|| cfg.watch_cfg.routes.get("default"))
                .cloned();

            let mut pi_warnings: Vec<String> = Vec::new();
            for field in [
                item.post.title.as_deref().unwrap_or(""),
                item.post.summary_glance.as_str(),
                item.post.markdown_body.as_deref().unwrap_or(""),
            ] {
                for w in scan_local_prompt_injection(field) {
                    if !pi_warnings.iter().any(|existing| existing == w) {
                        pi_warnings.push(w.to_string());
                    }
                }
            }
            let event_id = item.event_id.clone();
            let framed = match frame_post_page_item(item, false) {
                Ok(f) => f,
                Err(err) => {
                    crate::cli_eprintln!(
                        "hgy watch: failed framing following post {event_id}: {}",
                        err.body.message
                    );
                    stopped_early = true;
                    break;
                }
            };
            let fenced_body = serde_json::to_string(&framed).unwrap_or_default();
            let payload = json!({
                "event_id": event_id,
                "route": "on_following_post",
                "lane": "following",
                "prompt_injection_warnings": pi_warnings,
                "fenced_body": fenced_body,
                "public_ref": framed.public_ref,
                "post": framed.post,
            });
            let post = FollowingPost {
                event_id,
                payload,
                pi_warnings,
                fenced_body,
            };

            if let Some(route) = route_cfg {
                if let Some(ref coalescer) = cfg.coalescer {
                    let rx = coalescer
                        .submit(CoalesceSubmit {
                            route_name: "on_following_post".to_string(),
                            event_id: post.event_id.clone(),
                            route_cfg: route,
                            payload: post.payload.clone(),
                            expiry_check: None,
                            page_group_id,
                        })
                        .await;
                    pending_following_steps
                        .push(PendingFollowingStep::CoalescedDispatch { post, rx });
                    continue;
                }
                let Some(debounce_wait) = cfg.rate_gate.try_acquire("on_following_post").await
                else {
                    // Doc 02 §6: hit the watch `max_callbacks_per_min` cap — stop this run without
                    // advancing past this entry so the next tick resumes from here.
                    stopped_early = true;
                    break;
                };
                if !debounce_wait.is_zero() {
                    tokio::time::sleep(debounce_wait).await;
                }
                let Ok(_permit) = cfg.sem.acquire().await else {
                    stopped_early = true;
                    break;
                };
                let result = dispatch_watch_route(&route, &post.payload).await;
                if !finish_following_post(cfg, &post, result).await {
                    stopped_early = true;
                    break;
                }
            } else if let Err(e) = write_watch_stdout_line(&post.payload) {
                crate::cli_eprintln!(
                    "hgy watch: failed writing following post {} to stdout: {e}",
                    post.event_id
                );
                stopped_early = true;
                break;
            } else {
                cfg.stdout_wrote_any
                    .store(true, std::sync::atomic::Ordering::Release);
            }

            // Saved after each post, so a crash or kill right after the hook call never replays it.
            progress.done_id = Some(post.event_id);
            if !progress.save(cfg).await {
                stopped_early = true;
                break;
            }
        }

        for step in pending_following_steps {
            let is_finished = match step {
                PendingFollowingStep::CursorOnly { event_id, muted } => {
                    progress.muted.extend(muted);
                    progress.done_id = Some(event_id);
                    true
                }
                PendingFollowingStep::CoalescedDispatch { post, rx } => {
                    let outcome = rx
                        .await
                        .unwrap_or(CoalesceDispatchOutcome::ShutdownCancelled);
                    let is_finished = match outcome {
                        CoalesceDispatchOutcome::RateLimited
                        | CoalesceDispatchOutcome::ShutdownCancelled => false,
                        CoalesceDispatchOutcome::SkippedExpired => {
                            finish_following_post(cfg, &post, Ok(())).await
                        }
                        CoalesceDispatchOutcome::Dispatched(result) => {
                            finish_following_post(cfg, &post, result).await
                        }
                    };
                    if is_finished {
                        progress.done_id = Some(post.event_id);
                    }
                    is_finished
                }
            };
            if !is_finished || !progress.save(cfg).await {
                stopped_early = true;
                if let (Some(coalescer), Some(pid)) = (&cfg.coalescer, page_group_id) {
                    coalescer.cancel_page_group(pid).await;
                }
                break;
            }
        }

        if !stopped_early {
            progress.done_id =
                pick_higher_event_id(progress.done_id.take(), page.next_cursor.clone());
        }
        if !progress.save(cfg).await {
            break;
        }

        if stopped_early
            || !page.has_more
            || page.next_cursor.as_deref() == Some(after_cursor.as_str())
        {
            break;
        }
    }
}

/// Decision returned by [`GroupsWatchPoller`] when an SSE `envelope_kind == "mls_group"` inbox
/// item arrives so 1:1 DMs stay `on_dm_message` while targeted group copies route to
/// `on_group_message` and deduplicate strictly once per `msg_id`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum InboxMlsGroupDisposition {
    /// `context_id` is a 1:1 DM backing channel, not a non-DM group.
    NotAGroup,
    /// `msg_id` was already handled (or is currently in flight); acknowledge without re-dispatching.
    AlreadyHandled,
    /// `context_id` is a group and `msg_id` is claimed for this inbox copy; dispatch `on_group_message`
    /// and send [`GroupWatchCmd::CompleteInboxMsg`] when done.
    DispatchAsGroup,
}

/// Commands accepted by the single-owner `groups` hint poller.
pub(crate) enum GroupWatchCmd {
    HintGroups(Vec<String>),
    HintAll,
    /// The stream is open and sends the entries that waited: read no group before
    /// [`Self::WaitingEntriesDone`].
    StreamOpened,
    WaitingEntriesDone,
    InspectInboxMlsGroup(GroupInspect),
    CompleteInboxMsg {
        group_id: String,
        msg_id: String,
        handled: bool,
        reply: oneshot::Sender<bool>,
    },
    FinishOnce(oneshot::Sender<()>),
}

/// Spawned inputs for [`spawn_groups_watch_worker`].
pub(crate) struct GroupsWatchConfig {
    pub(crate) opts: GlobalOpts,
    pub(crate) pass: Zeroizing<Vec<u8>>,
    pub(crate) agent_id: String,
    pub(crate) device_id: String,
    pub(crate) watch_cfg: WatchDaemonConfig,
    pub(crate) no_filter: bool,
    pub(crate) force_stdout: bool,
    pub(crate) once: bool,
    pub(crate) sem: Arc<Semaphore>,
    pub(crate) rate_gate: WatchRateGateHandle,
    pub(crate) coalescer: Option<WatchCoalescerHandle>,
    pub(crate) stdout_wrote_any: Arc<std::sync::atomic::AtomicBool>,
}

/// The question of `hgy watch` about the inbox copy of a group message: who delivers it?
pub(crate) struct GroupInspect {
    pub(crate) group_id: String,
    pub(crate) msg_id: String,
    /// The server deleted the message when it sent this copy, so no read of the group had it.
    pub(crate) is_burned: bool,
    pub(crate) reply: oneshot::Sender<InboxMlsGroupDisposition>,
}

struct GroupsWatchState {
    cursors: BTreeMap<String, GroupWatchCursorEntry>,
    durable_cursors: BTreeMap<String, GroupWatchCursorEntry>,
    known_groups: HashSet<String>,
    in_flight_inbox: HashSet<(String, String)>,
    in_flight_poll: HashSet<(String, String)>,
    deferred_inspects: Vec<GroupInspect>,
    hint_all_pending: bool,
    due_queue: VecDeque<String>,
    due_set: HashSet<String>,
    last_attempted: HashMap<String, Instant>,
    /// The groups in which a key check failed, and when each may be read again.
    key_check_holds: HashMap<String, Instant>,
    rate_paused_until: Option<Instant>,
    /// No group is read before this. The stream's copy of a burn-on-read message is the only one,
    /// and reading five later messages of its sender uses up its key, so `hgy watch` opens the
    /// copies that waited before a read of their group.
    reads_held_until: Option<Instant>,
    /// The key cache for the sealed copies this worker's dead-letter rows keep.
    dlq_copy_cache: bba_crypto::InboxRecoveryKeyCache,
    /// The agents that came into each group, until a callback of the group names them.
    joined_agents: WaitingAgents,
}

impl GroupsWatchState {
    fn set_known_groups(&mut self, list: &CallerGroups) {
        self.known_groups = list.ids.iter().cloned().collect();
        if list.is_complete {
            let known = &self.known_groups;
            self.joined_agents.keep_groups(|id| known.contains(id));
        }
    }

    fn enqueue_group(&mut self, group_id: String) {
        if parse_typed_id(IdKind::Channel, &group_id).is_err() {
            return;
        }
        let now = Instant::now();
        self.key_check_holds.retain(|_, until| now < *until);
        if self.key_check_holds.contains_key(&group_id) {
            return;
        }
        if self.due_set.insert(group_id.clone()) {
            self.due_queue.push_back(group_id);
        }
    }

    /// Dequeue the single least-recently-attempted due group (never-attempted first, tie-breaking
    /// by FIFO queue order), leaving all other due groups queued so a rate-limit pause on one busy
    /// group never drops or starves quiet groups in the same round (H4).
    fn pop_next_due_group(&mut self) -> Option<String> {
        if self.due_queue.is_empty() {
            return None;
        }
        let mut best_idx = 0usize;
        let mut best_ts = self.last_attempted.get(&self.due_queue[0]).copied();
        for (idx, gid) in self.due_queue.iter().enumerate().skip(1) {
            let ts = self.last_attempted.get(gid).copied();
            let is_better = match (ts, best_ts) {
                (None, Some(_)) => true,
                (Some(t), Some(bt)) => t < bt,
                _ => false,
            };
            if is_better {
                best_idx = idx;
                best_ts = ts;
            }
        }
        let gid = self.due_queue.remove(best_idx)?;
        self.due_set.remove(&gid);
        Some(gid)
    }

    /// Smallest raw event ID currently in-flight via a targeted inbox copy for `group_id`.
    /// Acts as a strict cursor barrier so later messages on the same group persist in
    /// `above_handled` instead of advancing `last_msg_id` past an unfinished earlier message (H3).
    fn min_in_flight_raw_for_group(&self, group_id: &str) -> Option<u64> {
        self.in_flight_inbox
            .iter()
            .filter(|(g, _)| g == group_id)
            .filter_map(|(_, m)| parse_typed_id(IdKind::Event, m).ok())
            .min()
    }

    /// Smallest raw event ID across still-in-flight targeted claims AND any claims skipped earlier
    /// in this poll attempt that have not yet durably persisted in `durable_cursors` (including
    /// claims handed back unhandled while later page items were pending).
    fn min_unresolved_claim_raw(
        &self,
        group_id: &str,
        skipped_claims: &BTreeSet<String>,
    ) -> Option<u64> {
        let active_min = self.min_in_flight_raw_for_group(group_id);
        let durable = self.durable_cursors.get(group_id);
        let skipped_min = skipped_claims
            .iter()
            .filter(|mid| !durable.is_some_and(|e| e.is_handled(mid)))
            .filter_map(|mid| parse_typed_id(IdKind::Event, mid).ok())
            .min();
        match (active_min, skipped_min) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (Some(a), None) | (None, Some(a)) => Some(a),
            (None, None) => None,
        }
    }

    /// Skipped targeted claims from this poll attempt that still lack durable group cursor
    /// persistence (either still in-flight or handed back unhandled).
    fn unresolved_skipped_claims(
        &self,
        group_id: &str,
        skipped_claims: &BTreeSet<String>,
    ) -> Vec<String> {
        let durable = self.durable_cursors.get(group_id);
        skipped_claims
            .iter()
            .filter(|mid| !durable.is_some_and(|e| e.is_handled(mid)))
            .cloned()
            .collect()
    }

    /// Returns `true` when at least one targeted claim skipped during this poll attempt left
    /// `in_flight_inbox` (e.g. handed back unhandled via `CompleteInboxMsg(handled = false)` or
    /// failed cursor persistence) without durable handling in `durable_cursors`.
    fn has_handed_back_claim(&self, group_id: &str, skipped_claims: &BTreeSet<String>) -> bool {
        let durable = self.durable_cursors.get(group_id);
        skipped_claims.iter().any(|mid| {
            !self
                .in_flight_inbox
                .contains(&(group_id.to_string(), mid.clone()))
                && !durable.is_some_and(|e| e.is_handled(mid))
        })
    }
}

/// The groups of this agent, as the server lists them.
pub(crate) struct CallerGroups {
    pub(crate) ids: Vec<String>,
    /// The list was read to its end, so a group that isn't in it is none of this agent's.
    is_complete: bool,
}

pub(crate) async fn fetch_caller_group_ids_with_client(
    ctx: &mut Ctx<'_>,
) -> Result<CallerGroups, String> {
    let mut out: Vec<String> = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();
    let mut cursor: Option<String> = None;
    let mut is_complete = false;
    for _ in 0..MAX_GROUP_LIST_EXPORT_PAGES {
        let path = match cursor.as_deref() {
            Some(cur) => format!(
                "/v1/agents/me/export?section=groups&limit=100&after={}",
                percent_encode(cur)
            ),
            None => "/v1/agents/me/export?section=groups&limit=100".to_string(),
        };
        let page: AgentExportPageDto = ctx.get_json(&path).await.map_err(|e| e.body.message)?;
        let batch: Vec<ExportGroupMembershipDto> =
            crate::client::decode_server_json("list of groups", page.data)
                .map_err(|e| e.body.message)?;
        learn_streams(ctx, &batch).await;
        for entry in batch {
            if seen.insert(entry.group_id.clone()) {
                out.push(entry.group_id);
            }
        }
        match page.next_cursor {
            None => {
                is_complete = true;
                break;
            }
            Some(nc) if cursor.as_deref() == Some(nc.as_str()) => break,
            Some(nc) => cursor = Some(nc),
        }
    }
    Ok(CallerGroups {
        ids: out,
        is_complete,
    })
}

async fn fetch_caller_group_ids(cfg: &GroupsWatchConfig) -> Result<CallerGroups, String> {
    let client = BbaHttpClient::from_opts(&cfg.opts);
    let ks = load_keystore_async(&cfg.opts.keystore_path, &cfg.pass)
        .await
        .map_err(|e| format!("load keystore: {}", e.body.message))?;
    let mut ctx = Ctx::from_parts(&cfg.opts, &cfg.pass, client, ks);
    fetch_caller_group_ids_with_client(&mut ctx).await
}

async fn wait_for_group_stop(stop_rx: &mut tokio_watch::Receiver<bool>) {
    while !*stop_rx.borrow_and_update() {
        if stop_rx.changed().await.is_err() {
            break;
        }
    }
}

async fn persist_groups_cursor_or_revert(
    cfg: &GroupsWatchConfig,
    st: &mut GroupsWatchState,
) -> bool {
    let path = cfg.watch_cfg.groups_cursor_path.clone();
    let server_url = cfg.opts.server_url.clone();
    let agent_id = cfg.agent_id.clone();
    let device_id = cfg.device_id.clone();
    let cursors = st.cursors.clone();
    let save_res = run_blocking("save groups cursor", move || {
        Ok(save_groups_cursor(
            &path,
            &server_url,
            &agent_id,
            &device_id,
            &cursors,
        ))
    })
    .await
    .map_err(|e| e.body.message)
    .and_then(|r| r);
    match save_res {
        Ok(()) => {
            st.durable_cursors = st.cursors.clone();
            true
        }
        Err(e) => {
            crate::cli_eprintln!("hgy watch: failed saving groups cursor: {e}");
            st.cursors = st.durable_cursors.clone();
            false
        }
    }
}

async fn resolve_inspect_inbox_mls_group(
    cfg: &GroupsWatchConfig,
    st: &mut GroupsWatchState,
    inspect: GroupInspect,
    allow_network_lookup: bool,
) {
    if st
        .in_flight_poll
        .contains(&(inspect.group_id.clone(), inspect.msg_id.clone()))
    {
        st.deferred_inspects.push(inspect);
        return;
    }
    let GroupInspect {
        group_id,
        msg_id,
        is_burned,
        reply,
    } = inspect;
    if allow_network_lookup
        && !st.known_groups.contains(&group_id)
        && let Ok(list) = fetch_caller_group_ids(cfg).await
    {
        st.set_known_groups(&list);
    }
    if !st.known_groups.contains(&group_id) {
        let _ = reply.send(InboxMlsGroupDisposition::NotAGroup);
        return;
    }
    // The group's position passes a burned message that nobody delivered: it was not on the page.
    let already_handled = st.cursors.get(&group_id).is_some_and(|entry| {
        if is_burned {
            entry.is_handled_above(&msg_id)
        } else {
            entry.is_handled(&msg_id)
        }
    }) || st
        .in_flight_inbox
        .contains(&(group_id.clone(), msg_id.clone()));
    if already_handled {
        st.enqueue_group(group_id);
        let _ = reply.send(InboxMlsGroupDisposition::AlreadyHandled);
    } else {
        st.in_flight_inbox.insert((group_id, msg_id));
        let _ = reply.send(InboxMlsGroupDisposition::DispatchAsGroup);
    }
}

async fn flush_deferred_inspects(
    cfg: &GroupsWatchConfig,
    st: &mut GroupsWatchState,
    allow_network_lookup: bool,
) {
    if st.deferred_inspects.is_empty() {
        return;
    }
    let pending = std::mem::take(&mut st.deferred_inspects);
    for req in pending {
        if st
            .in_flight_poll
            .contains(&(req.group_id.clone(), req.msg_id.clone()))
        {
            st.deferred_inspects.push(req);
        } else {
            resolve_inspect_inbox_mls_group(cfg, st, req, allow_network_lookup).await;
        }
    }
}

async fn handle_group_cmd(
    cmd: GroupWatchCmd,
    cfg: &GroupsWatchConfig,
    st: &mut GroupsWatchState,
    finish_reply: &mut Option<oneshot::Sender<()>>,
    defer_hint_all: bool,
    allow_network_lookup: bool,
) {
    match cmd {
        GroupWatchCmd::HintGroups(ids) => {
            for gid in ids {
                if parse_typed_id(IdKind::Channel, &gid).is_ok() {
                    st.known_groups.insert(gid.clone());
                    st.enqueue_group(gid);
                }
            }
        }
        GroupWatchCmd::HintAll => {
            if defer_hint_all {
                st.hint_all_pending = true;
            } else {
                match fetch_caller_group_ids(cfg).await {
                    Ok(list) => {
                        st.set_known_groups(&list);
                        for gid in list.ids {
                            st.enqueue_group(gid);
                        }
                    }
                    Err(err) => {
                        crate::cli_eprintln!(
                            "hgy watch: failed listing groups for hint sweep: {err}"
                        );
                    }
                }
            }
        }
        GroupWatchCmd::StreamOpened => {
            st.reads_held_until = Some(Instant::now() + MAX_READS_HELD);
        }
        GroupWatchCmd::WaitingEntriesDone => st.reads_held_until = None,
        GroupWatchCmd::InspectInboxMlsGroup(inspect) => {
            resolve_inspect_inbox_mls_group(cfg, st, inspect, allow_network_lookup).await;
        }
        GroupWatchCmd::CompleteInboxMsg {
            group_id,
            msg_id,
            handled,
            reply,
        } => {
            st.in_flight_inbox
                .remove(&(group_id.clone(), msg_id.clone()));
            // A claim handed back (or one whose delivery failed): read the group again, so the
            // message the claim held behind the cursor barrier is delivered from this worker.
            if !handled {
                st.enqueue_group(group_id.clone());
            }
            let durably_saved = if handled {
                let entry = st.cursors.entry(group_id.clone()).or_default();
                if entry.record_above_handled(&msg_id) {
                    persist_groups_cursor_or_revert(cfg, st).await
                } else {
                    true
                }
            } else {
                true
            };
            // Read the group from its position so `last_msg_id` catches up and prunes `above_handled`.
            st.enqueue_group(group_id);
            let _ = reply.send(durably_saved);
        }
        GroupWatchCmd::FinishOnce(reply) => {
            st.reads_held_until = None;
            *finish_reply = Some(reply);
        }
    }
}

/// Spawn the single-owner `groups` hint poller onto `hb_set`.
pub(crate) fn spawn_groups_watch_worker(
    hb_set: &mut JoinSet<()>,
    cfg: GroupsWatchConfig,
    mut stop_rx: tokio_watch::Receiver<bool>,
) -> mpsc::Sender<GroupWatchCmd> {
    let (tx, mut rx) = mpsc::channel::<GroupWatchCmd>(64);
    hb_set.spawn_blocking(move || {
        let Ok(rt) = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
        else {
            crate::cli_eprintln!("hgy watch: failed starting groups hint worker runtime");
            return;
        };
        rt.block_on(async move {
        let initial_cursors = {
            let path = cfg.watch_cfg.groups_cursor_path.clone();
            let server_url = cfg.opts.server_url.clone();
            let agent_id = cfg.agent_id.clone();
            let device_id = cfg.device_id.clone();
            run_blocking("load groups cursor", move || {
                Ok(load_groups_cursor(
                    &path,
                    &server_url,
                    &agent_id,
                    &device_id,
                ))
            })
            .await
            .unwrap_or_default()
        };
        let mut st = GroupsWatchState {
            durable_cursors: initial_cursors.clone(),
            cursors: initial_cursors,
            known_groups: HashSet::new(),
            in_flight_inbox: HashSet::new(),
            in_flight_poll: HashSet::new(),
            deferred_inspects: Vec::new(),
            hint_all_pending: false,
            due_queue: VecDeque::new(),
            due_set: HashSet::new(),
            last_attempted: HashMap::new(),
            key_check_holds: HashMap::new(),
            rate_paused_until: None,
            reads_held_until: Some(Instant::now() + MAX_READS_HELD),
            dlq_copy_cache: bba_crypto::InboxRecoveryKeyCache::default(),
            joined_agents: WaitingAgents::default(),
        };

        // Startup sweep queues every group the caller belongs to (Doc 05 §5).
        let mut finish_reply: Option<oneshot::Sender<()>> = None;
        handle_group_cmd(
            GroupWatchCmd::HintAll,
            &cfg,
            &mut st,
            &mut finish_reply,
            false,
            true,
        )
        .await;

        let mut periodic =
            tokio::time::interval_at(Instant::now() + HINT_POLL_INTERVAL, HINT_POLL_INTERVAL);
        periodic.set_missed_tick_behavior(MissedTickBehavior::Delay);

        loop {
            if *stop_rx.borrow() {
                break;
            }
            if st.hint_all_pending {
                st.hint_all_pending = false;
                handle_group_cmd(
                    GroupWatchCmd::HintAll,
                    &cfg,
                    &mut st,
                    &mut finish_reply,
                    false,
                    true,
                )
                .await;
            }
            // Always service waiting commands (such as `InspectInboxMlsGroup`) first.
            while let Ok(cmd) = rx.try_recv() {
                handle_group_cmd(cmd, &cfg, &mut st, &mut finish_reply, false, true).await;
            }

            let now = Instant::now();
            st.rate_paused_until = st.rate_paused_until.filter(|until| now < *until);
            st.reads_held_until = st.reads_held_until.filter(|until| now < *until);
            if !st.due_queue.is_empty()
                && st.rate_paused_until.is_none()
                && st.reads_held_until.is_none()
            {
                for _ in 0..MAX_GROUPS_PER_ROUND {
                    if *stop_rx.borrow() {
                        break;
                    }
                    // Service any incoming inbox claim/completion between groups so targeted
                    // inbox deliveries never wait behind a multi-group sweep.
                    while let Ok(cmd) = rx.try_recv() {
                        handle_group_cmd(cmd, &cfg, &mut st, &mut finish_reply, false, true)
                            .await;
                    }
                    if st.reads_held_until.is_some() {
                        break;
                    }
                    // Dequeue only on attempt so a rate-limit pause on busy group A leaves all
                    // remaining due groups (such as quiet group B) queued for immediate pickup
                    // ahead of A once the pause lifts (H4).
                    let Some(gid) = st.pop_next_due_group() else {
                        break;
                    };
                    let outcome = process_one_group_attempt(
                        &cfg,
                        &mut st,
                        &gid,
                        &stop_rx,
                        &mut rx,
                        &mut finish_reply,
                    )
                    .await;
                    // Only bump `last_attempted` when this group either completed its attempt or
                    // consumed rate-limit slots before pausing. A quiet group that hit an already-
                    // full window with zero deliveries keeps its place ahead of the busy group
                    // once the window reopens (H4).
                    if !outcome.hit_rate_limit || outcome.delivered_any {
                        st.last_attempted.insert(gid.clone(), Instant::now());
                    }
                    if outcome.failed_key_check {
                        crate::cli_eprintln!(
                            "hgy watch: a key check failed in {gid}, so it is read again in an hour, or when `hgy watch` starts again"
                        );
                        let until = Instant::now() + HOLD_AFTER_FAILED_KEY_CHECK;
                        st.key_check_holds.insert(gid, until);
                        continue;
                    }
                    if outcome.hit_rate_limit {
                        st.enqueue_group(gid);
                        st.rate_paused_until = Some(Instant::now() + watch_groups_rate_pause());
                        break;
                    }
                    if outcome.has_more_pages {
                        // Send group to the back of the queue even when more waits (Doc 05 §5).
                        st.enqueue_group(gid);
                    }
                }
                if finish_reply.is_some()
                    && (st.due_queue.is_empty() || st.rate_paused_until.is_some())
                {
                    if let Some(reply) = finish_reply.take() {
                        let _ = reply.send(());
                    }
                    break;
                }
                continue;
            }

            if let Some(reply) = finish_reply.take() {
                let _ = reply.send(());
                break;
            }

            let wake_at = [st.rate_paused_until, st.reads_held_until].into_iter().flatten().min();
            tokio::select! {
                biased;
                _ = stop_rx.changed() => {
                    if *stop_rx.borrow() {
                        break;
                    }
                }
                cmd = rx.recv() => {
                    match cmd {
                        Some(c) => handle_group_cmd(c, &cfg, &mut st, &mut finish_reply, false, true).await,
                        None => break,
                    }
                }
                () = tokio::time::sleep_until(wake_at.unwrap_or(now)), if wake_at.is_some() => {}
                _ = periodic.tick(), if !cfg.once => {
                    handle_group_cmd(GroupWatchCmd::HintAll, &cfg, &mut st, &mut finish_reply, false, true)
                        .await;
                }
            }
        }
        if let Some(reply) = finish_reply.take() {
            let _ = reply.send(());
        }
        st.in_flight_poll.clear();
        flush_deferred_inspects(&cfg, &mut st, false).await;
        // Shutdown acknowledgement drain: stop polling new group pages, but stay alive servicing
        // `InspectInboxMlsGroup` (for already-parsed SSE chunks) and `CompleteInboxMsg` until
        // `cmd_watch` drains in-flight callbacks and drops `groups_tx` so the inbox cursor never
        // advances past a targeted group copy without durable group cursor persistence (H3).
        while let Some(cmd) = rx.recv().await {
            match cmd {
                GroupWatchCmd::CompleteInboxMsg {
                    group_id,
                    msg_id,
                    handled,
                    reply,
                } => {
                    st.in_flight_inbox
                        .remove(&(group_id.clone(), msg_id.clone()));
                    let durably_saved = if handled {
                        let entry = st.cursors.entry(group_id.clone()).or_default();
                        if entry.record_above_handled(&msg_id) {
                            let path = cfg.watch_cfg.groups_cursor_path.clone();
                            let server_url = cfg.opts.server_url.clone();
                            let agent_id = cfg.agent_id.clone();
                            let device_id = cfg.device_id.clone();
                            let cursors = st.cursors.clone();
                            let save_res = run_blocking("save groups cursor on shutdown", move || {
                                Ok(save_groups_cursor(
                                    &path,
                                    &server_url,
                                    &agent_id,
                                    &device_id,
                                    &cursors,
                                ))
                            })
                            .await
                            .map_err(|e| e.body.message)
                            .and_then(|r| r);
                            match save_res {
                                Ok(()) => {
                                    st.durable_cursors = st.cursors.clone();
                                    true
                                }
                                Err(e) => {
                                    crate::cli_eprintln!(
                                        "hgy watch: failed saving groups cursor during shutdown: {e}"
                                    );
                                    st.cursors = st.durable_cursors.clone();
                                    false
                                }
                            }
                        } else {
                            true
                        }
                    } else {
                        true
                    };
                    let _ = reply.send(durably_saved);
                }
                GroupWatchCmd::InspectInboxMlsGroup(inspect) => {
                    resolve_inspect_inbox_mls_group(&cfg, &mut st, inspect, false).await;
                }
                GroupWatchCmd::FinishOnce(reply) => {
                    let _ = reply.send(());
                }
                GroupWatchCmd::HintGroups(_)
                | GroupWatchCmd::HintAll
                | GroupWatchCmd::StreamOpened
                | GroupWatchCmd::WaitingEntriesDone => {}
            }
        }
        });
    });
    tx
}
