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
//!   - Runs at startup, on every SSE reconnect, on `event: groups` hints (named groups or
//!     `"all": true`), and on a fixed 5-minute schedule.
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
use crate::hooks_config::WatchDaemonConfig;
use crate::hooks_runtime::{
    WatchDlqEntry, dispatch_watch_route, normalize_origin_key, now_unix_ms,
};
use crate::hooks_state::{CallbackFailureRow, DlqRowBody, append_watch_dlq_entry_async};
use crate::inbox_recovery::{
    InboxRecoveryContext, SuppressedFollowingEntry, save_suppressed_following_entries_async,
};
use crate::mls_chat::{
    MlsChatTarget, MlsIngestMode, MlsIngestOutcome, MlsReadArgs, ingest_mls_channel_page,
};
use crate::personal_state_slot::fetch_slot;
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

const MAX_FOLLOWING_PAGES_PER_RUN: usize = 8;
const MAX_FOLLOWING_REQUESTS_PER_MIN: usize = 30;
const FOLLOWING_PAGE_LIMIT: usize = 50;
const HINT_POLL_INTERVAL: Duration = Duration::from_secs(300);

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
    let Ok(mut ks) = load_keystore_async(&cfg.opts.keystore_path, &cfg.pass).await else {
        crate::cli_eprintln!("hgy watch: following poller failed to load keystore");
        return;
    };

    let mutes_state = if cfg.no_filter {
        PersonalMutesStateV1::default()
    } else {
        match fetch_slot::<PersonalMutesStateV1>(
            &client,
            &mut ks,
            &cfg.opts.keystore_path,
            &cfg.pass,
        )
        .await
        {
            Ok((m, _)) => m,
            Err(err) => {
                crate::cli_eprintln!(
                    "hgy watch: following poller failed to refresh mutes state: {}",
                    err.body.message
                );
                return;
            }
        }
    };

    let origin_key = normalize_origin_key(&cfg.opts.server_url);
    let mut pages_fetched: usize = 0;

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

        let after_cursor = cursor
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
        let page: PostPageDto = match client
            .authed_get_json(&path, &mut ks, &cfg.opts.keystore_path, &cfg.pass)
            .await
        {
            Ok(p) => p,
            Err(err) => {
                crate::cli_eprintln!("hgy watch: following read failed: {}", err.body.message);
                break;
            }
        };

        let cur_raw = cursor_raw_id(cursor.as_deref());
        if page.items.is_empty() {
            if let Some(ref nc) = page.next_cursor
                && cursor_raw_id(Some(nc)) > cur_raw
            {
                if let Err(e) = save_following_cursor_async(cfg, nc).await {
                    crate::cli_eprintln!("hgy watch: failed saving following cursor: {e}");
                    break;
                }
                *cursor = Some(nc.clone());
            }
            if !page.has_more || page.next_cursor.as_deref() == Some(after_cursor.as_str()) {
                break;
            }
            continue;
        }

        enum PendingFollowingStep {
            CursorOnly {
                event_id: String,
                suppressed: Vec<SuppressedFollowingEntry>,
            },
            CoalescedDispatch {
                event_id: String,
                payload: Value,
                pi_warnings: Vec<String>,
                fenced_body: String,
                suppressed: Vec<SuppressedFollowingEntry>,
                rx: oneshot::Receiver<CoalesceDispatchOutcome>,
            },
        }

        let page_group_id = cfg
            .coalescer
            .as_ref()
            .map(WatchCoalescerHandle::allocate_page_group_id);
        let now_ms = now_unix_ms();
        let mut suppressed_batch: Vec<SuppressedFollowingEntry> = Vec::new();
        let mut last_done_id: Option<String> = None;
        let mut stopped_early = false;
        let mut pending_following_steps: Vec<PendingFollowingStep> = Vec::new();

        for item in page.items {
            if *stop_rx.borrow() {
                stopped_early = true;
                break;
            }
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

            if is_muted {
                suppressed_batch.push(SuppressedFollowingEntry {
                    saved_at_ms: now_ms,
                    event_id: item.event_id.clone(),
                    post_id: item.public_ref.post_id.clone(),
                    actor_agent_id: item.public_ref.actor_agent_id.clone(),
                    author_agent_id: item.public_ref.author_agent_id.clone(),
                    reason: mute_reason.unwrap_or("muted").to_string(),
                });
                if !pending_following_steps.is_empty() {
                    pending_following_steps.push(PendingFollowingStep::CursorOnly {
                        event_id: item.event_id,
                        suppressed: std::mem::take(&mut suppressed_batch),
                    });
                } else {
                    last_done_id = Some(item.event_id);
                }
                continue;
            }
            if is_silent {
                if !pending_following_steps.is_empty() {
                    pending_following_steps.push(PendingFollowingStep::CursorOnly {
                        event_id: item.event_id,
                        suppressed: std::mem::take(&mut suppressed_batch),
                    });
                } else {
                    last_done_id = Some(item.event_id);
                }
                continue;
            }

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

            if let Some(route) = route_cfg {
                if let Some(ref coalescer) = cfg.coalescer {
                    let rx = coalescer
                        .submit(CoalesceSubmit {
                            route_name: "on_following_post".to_string(),
                            event_id: event_id.clone(),
                            route_cfg: route,
                            payload: payload.clone(),
                            expiry_check: None,
                            page_group_id,
                        })
                        .await;
                    pending_following_steps.push(PendingFollowingStep::CoalescedDispatch {
                        event_id,
                        payload,
                        pi_warnings,
                        fenced_body,
                        suppressed: std::mem::take(&mut suppressed_batch),
                        rx,
                    });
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
                if let Err(err) = dispatch_watch_route(&route, &payload).await {
                    let dlq = WatchDlqEntry::callback_failure(CallbackFailureRow {
                        server_url: origin_key.clone(),
                        agent_id: cfg.agent_id.clone(),
                        device_id: cfg.device_id.clone(),
                        event_id: event_id.clone(),
                        route: "on_following_post".to_string(),
                        lane: "following".to_string(),
                        prompt_injection_warnings: pi_warnings,
                        off_platform: Vec::new(),
                        body: DlqRowBody::Text(fenced_body),
                        retain_until_ms: None,
                        server_retain_until_ms: None,
                        error: err,
                        failed_at_ms: now_unix_ms(),
                    });
                    if let Err(dlq_err) =
                        append_dlq_with_retry(&cfg.watch_cfg.dead_letter_path, &dlq).await
                    {
                        crate::cli_eprintln!(
                            "hgy watch: failed writing following callback DLQ for {event_id}: {dlq_err}"
                        );
                        stopped_early = true;
                        break;
                    }
                }
                if cfg.force_stdout
                    && let Err(e) = write_watch_stdout_line(&payload)
                {
                    crate::cli_eprintln!(
                        "hgy watch: --stdout mirror write failed on following post {event_id}: {e}"
                    );
                }
                last_done_id = Some(event_id);
            } else if let Err(e) = write_watch_stdout_line(&payload) {
                crate::cli_eprintln!(
                    "hgy watch: failed writing following post {event_id} to stdout: {e}"
                );
                stopped_early = true;
                break;
            } else {
                cfg.stdout_wrote_any
                    .store(true, std::sync::atomic::Ordering::Release);
                last_done_id = Some(event_id);
            }

            // Flush any suppressed entries preceding this item, then persist the contiguous
            // following cursor immediately so a crash or kill right after callback delivery never
            // replays this post on restart.
            if !suppressed_batch.is_empty() {
                let rec_ctx = InboxRecoveryContext {
                    keystore_path: &cfg.opts.keystore_path,
                    passphrase: &cfg.pass,
                    agent_id: &cfg.agent_id,
                    device_id: &cfg.device_id,
                    trusted_origin: &cfg.recovery_origin,
                    now_ms,
                };
                if let Err(err) =
                    save_suppressed_following_entries_async(&rec_ctx, &suppressed_batch).await
                {
                    crate::cli_eprintln!(
                        "hgy watch: warning: failed saving {} suppressed following post(s) to local log: {}",
                        suppressed_batch.len(),
                        err.body.message
                    );
                }
                suppressed_batch.clear();
            }
            if let Some(ref done_cur) = last_done_id
                && cursor_raw_id(Some(done_cur)) > cursor_raw_id(cursor.as_deref())
            {
                if let Err(e) = save_following_cursor_async(cfg, done_cur).await {
                    crate::cli_eprintln!("hgy watch: failed saving following cursor: {e}");
                    stopped_early = true;
                    break;
                }
                *cursor = Some(done_cur.clone());
            }
        }

        for step in pending_following_steps {
            match step {
                PendingFollowingStep::CursorOnly {
                    event_id,
                    suppressed,
                } => {
                    if !suppressed.is_empty() {
                        let rec_ctx = InboxRecoveryContext {
                            keystore_path: &cfg.opts.keystore_path,
                            passphrase: &cfg.pass,
                            agent_id: &cfg.agent_id,
                            device_id: &cfg.device_id,
                            trusted_origin: &cfg.recovery_origin,
                            now_ms,
                        };
                        if let Err(err) =
                            save_suppressed_following_entries_async(&rec_ctx, &suppressed).await
                        {
                            crate::cli_eprintln!(
                                "hgy watch: warning: failed saving {} suppressed following post(s) to local log: {}",
                                suppressed.len(),
                                err.body.message
                            );
                        }
                    }
                    last_done_id = Some(event_id);
                }
                PendingFollowingStep::CoalescedDispatch {
                    event_id,
                    payload,
                    pi_warnings,
                    fenced_body,
                    suppressed,
                    rx,
                } => {
                    let outcome = rx
                        .await
                        .unwrap_or(CoalesceDispatchOutcome::ShutdownCancelled);
                    match outcome {
                        CoalesceDispatchOutcome::RateLimited
                        | CoalesceDispatchOutcome::ShutdownCancelled => {
                            stopped_early = true;
                            if let (Some(coalescer), Some(pid)) = (&cfg.coalescer, page_group_id) {
                                coalescer.cancel_page_group(pid).await;
                            }
                            break;
                        }
                        CoalesceDispatchOutcome::SkippedExpired
                        | CoalesceDispatchOutcome::Dispatched(Ok(())) => {}
                        CoalesceDispatchOutcome::Dispatched(Err(err)) => {
                            let dlq = WatchDlqEntry::callback_failure(CallbackFailureRow {
                                server_url: origin_key.clone(),
                                agent_id: cfg.agent_id.clone(),
                                device_id: cfg.device_id.clone(),
                                event_id: event_id.clone(),
                                route: "on_following_post".to_string(),
                                lane: "following".to_string(),
                                prompt_injection_warnings: pi_warnings,
                                off_platform: Vec::new(),
                                body: DlqRowBody::Text(fenced_body),
                                retain_until_ms: None,
                                server_retain_until_ms: None,
                                error: err,
                                failed_at_ms: now_unix_ms(),
                            });
                            if let Err(dlq_err) =
                                append_dlq_with_retry(&cfg.watch_cfg.dead_letter_path, &dlq).await
                            {
                                crate::cli_eprintln!(
                                    "hgy watch: failed writing following callback DLQ for {event_id}: {dlq_err}"
                                );
                                stopped_early = true;
                                if let (Some(coalescer), Some(pid)) =
                                    (&cfg.coalescer, page_group_id)
                                {
                                    coalescer.cancel_page_group(pid).await;
                                }
                                break;
                            }
                        }
                    }
                    if cfg.force_stdout
                        && let Err(e) = write_watch_stdout_line(&payload)
                    {
                        crate::cli_eprintln!(
                            "hgy watch: --stdout mirror write failed on following post {event_id}: {e}"
                        );
                    }
                    if !suppressed.is_empty() {
                        let rec_ctx = InboxRecoveryContext {
                            keystore_path: &cfg.opts.keystore_path,
                            passphrase: &cfg.pass,
                            agent_id: &cfg.agent_id,
                            device_id: &cfg.device_id,
                            trusted_origin: &cfg.recovery_origin,
                            now_ms,
                        };
                        if let Err(err) =
                            save_suppressed_following_entries_async(&rec_ctx, &suppressed).await
                        {
                            crate::cli_eprintln!(
                                "hgy watch: warning: failed saving {} suppressed following post(s) to local log: {}",
                                suppressed.len(),
                                err.body.message
                            );
                        }
                    }
                    last_done_id = Some(event_id);
                }
            }
            if let Some(ref done_cur) = last_done_id
                && cursor_raw_id(Some(done_cur)) > cursor_raw_id(cursor.as_deref())
            {
                if let Err(e) = save_following_cursor_async(cfg, done_cur).await {
                    crate::cli_eprintln!("hgy watch: failed saving following cursor: {e}");
                    stopped_early = true;
                    if let (Some(coalescer), Some(pid)) = (&cfg.coalescer, page_group_id) {
                        coalescer.cancel_page_group(pid).await;
                    }
                    break;
                }
                *cursor = Some(done_cur.clone());
            }
        }

        // Persist muted suppressed-log entries BEFORE advancing `following_cursor_path`.
        if !suppressed_batch.is_empty() {
            let rec_ctx = InboxRecoveryContext {
                keystore_path: &cfg.opts.keystore_path,
                passphrase: &cfg.pass,
                agent_id: &cfg.agent_id,
                device_id: &cfg.device_id,
                trusted_origin: &cfg.recovery_origin,
                now_ms,
            };
            if let Err(err) =
                save_suppressed_following_entries_async(&rec_ctx, &suppressed_batch).await
            {
                crate::cli_eprintln!(
                    "hgy watch: warning: failed saving {} suppressed following post(s) to local log: {}",
                    suppressed_batch.len(),
                    err.body.message
                );
            }
        }

        let target_cursor = if stopped_early {
            last_done_id
        } else {
            pick_higher_event_id(last_done_id, page.next_cursor.clone())
        };
        if let Some(new_cur) = target_cursor
            && cursor_raw_id(Some(&new_cur)) > cursor_raw_id(cursor.as_deref())
        {
            if let Err(e) = save_following_cursor_async(cfg, &new_cur).await {
                crate::cli_eprintln!("hgy watch: failed saving following cursor: {e}");
                break;
            }
            *cursor = Some(new_cur);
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
    InspectInboxMlsGroup {
        group_id: String,
        msg_id: String,
        reply: oneshot::Sender<InboxMlsGroupDisposition>,
    },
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

struct DeferredGroupInspect {
    group_id: String,
    msg_id: String,
    reply: oneshot::Sender<InboxMlsGroupDisposition>,
}

struct GroupsWatchState {
    cursors: BTreeMap<String, GroupWatchCursorEntry>,
    durable_cursors: BTreeMap<String, GroupWatchCursorEntry>,
    known_groups: HashSet<String>,
    in_flight_inbox: HashSet<(String, String)>,
    in_flight_poll: HashSet<(String, String)>,
    deferred_inspects: Vec<DeferredGroupInspect>,
    hint_all_pending: bool,
    due_queue: VecDeque<String>,
    due_set: HashSet<String>,
    last_attempted: HashMap<String, Instant>,
    rate_paused_until: Option<Instant>,
    /// The key cache for the sealed copies this worker's dead-letter rows keep.
    dlq_copy_cache: bba_crypto::InboxRecoveryKeyCache,
}

impl GroupsWatchState {
    fn enqueue_group(&mut self, group_id: String) {
        if parse_typed_id(IdKind::Channel, &group_id).is_err() {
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

pub(crate) async fn fetch_caller_group_ids_with_client(
    client: &BbaHttpClient,
    ks: &mut crate::keystore::LocalKeystoreState,
    ks_path: &Path,
    pass: &[u8],
) -> Result<Vec<String>, String> {
    let mut out: Vec<String> = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();
    let mut cursor: Option<String> = None;
    for _ in 0..MAX_GROUP_LIST_EXPORT_PAGES {
        let path = match cursor.as_deref() {
            Some(cur) => format!(
                "/v1/agents/me/export?section=groups&limit=100&after={}",
                percent_encode(cur)
            ),
            None => "/v1/agents/me/export?section=groups&limit=100".to_string(),
        };
        let page: AgentExportPageDto = client
            .authed_get_json(&path, ks, ks_path, pass)
            .await
            .map_err(|e| e.body.message)?;
        let batch: Vec<ExportGroupMembershipDto> =
            crate::client::decode_server_json("list of groups", page.data)
                .map_err(|e| e.body.message)?;
        for entry in batch {
            if seen.insert(entry.group_id.clone()) {
                out.push(entry.group_id);
            }
        }
        match page.next_cursor {
            None => break,
            Some(nc) if cursor.as_deref() == Some(nc.as_str()) => break,
            Some(nc) => cursor = Some(nc),
        }
    }
    Ok(out)
}

async fn fetch_caller_group_ids(cfg: &GroupsWatchConfig) -> Result<Vec<String>, String> {
    let client = BbaHttpClient::from_opts(&cfg.opts);
    let mut ks = load_keystore_async(&cfg.opts.keystore_path, &cfg.pass)
        .await
        .map_err(|e| format!("load keystore: {}", e.body.message))?;
    fetch_caller_group_ids_with_client(&client, &mut ks, &cfg.opts.keystore_path, &cfg.pass).await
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
    group_id: String,
    msg_id: String,
    reply: oneshot::Sender<InboxMlsGroupDisposition>,
    allow_network_lookup: bool,
) {
    if st
        .in_flight_poll
        .contains(&(group_id.clone(), msg_id.clone()))
    {
        st.deferred_inspects.push(DeferredGroupInspect {
            group_id,
            msg_id,
            reply,
        });
        return;
    }
    if allow_network_lookup
        && !st.known_groups.contains(&group_id)
        && let Ok(ids) = fetch_caller_group_ids(cfg).await
    {
        st.known_groups = ids.into_iter().collect();
    }
    if !st.known_groups.contains(&group_id) {
        let _ = reply.send(InboxMlsGroupDisposition::NotAGroup);
        return;
    }
    let already_handled = st
        .cursors
        .get(&group_id)
        .is_some_and(|entry| entry.is_handled(&msg_id))
        || st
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
            resolve_inspect_inbox_mls_group(
                cfg,
                st,
                req.group_id,
                req.msg_id,
                req.reply,
                allow_network_lookup,
            )
            .await;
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
                    Ok(ids) => {
                        st.known_groups = ids.iter().cloned().collect();
                        for gid in ids {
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
        GroupWatchCmd::InspectInboxMlsGroup {
            group_id,
            msg_id,
            reply,
        } => {
            resolve_inspect_inbox_mls_group(cfg, st, group_id, msg_id, reply, allow_network_lookup)
                .await;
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
            rate_paused_until: None,
            dlq_copy_cache: bba_crypto::InboxRecoveryKeyCache::default(),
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

            let paused_now = st
                .rate_paused_until
                .is_some_and(|until| Instant::now() < until);
            if !st.due_queue.is_empty() && !paused_now {
                st.rate_paused_until = None;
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

            if let Some(until) = st.rate_paused_until {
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
                    () = tokio::time::sleep_until(until) => {
                        st.rate_paused_until = None;
                    }
                    _ = periodic.tick(), if !cfg.once => {
                        handle_group_cmd(GroupWatchCmd::HintAll, &cfg, &mut st, &mut finish_reply, false, true)
                            .await;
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
                            Some(c) => handle_group_cmd(c, &cfg, &mut st, &mut finish_reply, false, true).await,
                            None => break,
                        }
                    }
                    _ = periodic.tick(), if !cfg.once => {
                        handle_group_cmd(GroupWatchCmd::HintAll, &cfg, &mut st, &mut finish_reply, false, true)
                            .await;
                    }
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
                GroupWatchCmd::InspectInboxMlsGroup {
                    group_id,
                    msg_id,
                    reply,
                } => {
                    resolve_inspect_inbox_mls_group(&cfg, &mut st, group_id, msg_id, reply, false)
                        .await;
                }
                GroupWatchCmd::FinishOnce(reply) => {
                    let _ = reply.send(());
                }
                GroupWatchCmd::HintGroups(_) | GroupWatchCmd::HintAll => {}
            }
        }
        });
    });
    tx
}

struct GroupAttemptOutcome {
    has_more_pages: bool,
    hit_rate_limit: bool,
    delivered_any: bool,
}

struct PendingGroupDispatch {
    mid: String,
    hold: bool,
    deadline_opt: Option<u64>,
    timer_meta: crate::mls_chat::MlsOutputTimerMeta,
    is_quarantined: bool,
    val: Value,
    payload: Value,
    rx: oneshot::Receiver<CoalesceDispatchOutcome>,
}

enum PendingGroupStep {
    CursorOnly {
        mid: String,
        hold: bool,
        only_advance_if_not_hold: bool,
    },
    CoalescedDispatch(Box<PendingGroupDispatch>),
}

#[allow(
    clippy::too_many_arguments,
    reason = "persists a sealed dead-letter row for a failed group callback with disappearing deadline clamping"
)]
async fn persist_group_callback_failure_dlq(
    cfg: &GroupsWatchConfig,
    st: &mut GroupsWatchState,
    origin_key: &str,
    group_id: &str,
    mid: &str,
    read_started_ms: u64,
    deadline_opt: Option<u64>,
    timer_meta: crate::mls_chat::MlsOutputTimerMeta,
    server_clock: Option<crate::client::ServerClockAnchor>,
    is_quarantined: bool,
    val: &Value,
    payload: &Value,
    err: String,
) -> bool {
    let fail_now = now_unix_ms();
    let server_now_ms = server_clock
        .map(|a| a.now_ms())
        .or(timer_meta.server_now_at_fetch_ms);
    let is_expired_at = |now_ms: u64, srv_now: Option<u64>| {
        is_group_watch_message_expired(
            deadline_opt,
            timer_meta.expires_at_ms,
            timer_meta.delete_after_read_ms,
            now_ms,
            srv_now,
            timer_meta.server_now_at_fetch_ms,
        ) || srv_now
            .zip(timer_meta.message_server_deadline_ms)
            .is_some_and(|(s, dl)| s > dl)
    };
    // The row never outlives the message OR its first-receipt 15-minute DLQ
    // cutoff on either clock: its own receipt-anchored local deadline (a kept
    // retry's, or a burned message's 15 minutes from this read), receipt-
    // anchored server deadline, and separate first-receipt DLQ cutoffs for
    // longer disappearing timers (e.g. 1 h) bound it independently of any
    // local clock correction or retry delay between receipt and failure.
    let earlier_opt = |a: Option<u64>, b: Option<u64>| match (a, b) {
        (Some(x), Some(y)) => Some(x.min(y)),
        (Some(x), None) => Some(x),
        (None, Some(y)) => Some(y),
        (None, None) => None,
    };
    let message_deadline = earlier_opt(
        deadline_opt.or_else(|| {
            (timer_meta.delete_after_read_ms == Some(0)).then(|| {
                read_started_ms.saturating_add(crate::inbox_recovery::INBOX_RECOVERY_TTL_MS)
            })
        }),
        timer_meta.dlq_local_deadline_ms,
    );
    let message_server_deadline = earlier_opt(
        timer_meta.message_server_deadline_ms,
        timer_meta.dlq_server_deadline_ms,
    );
    let (retain_until_ms, server_retain_until_ms) =
        crate::hooks_state::clamp_dlq_deadlines_to_message(
            compute_group_callback_dlq_retention(
                timer_meta.created_at_ms,
                timer_meta.expires_at_ms,
                timer_meta.delete_after_read_ms,
                timer_meta.disappearing,
                fail_now,
                server_now_ms,
                timer_meta.server_now_at_fetch_ms,
            ),
            message_deadline,
            message_server_deadline,
        );
    if is_expired_at(fail_now, server_now_ms)
        || retain_until_ms.is_some_and(|d| fail_now > d)
        || server_now_ms
            .zip(server_retain_until_ms)
            .is_some_and(|(s, d)| s > d)
    {
        crate::cli_eprintln!(
            "hgy watch: group callback failed for {mid} past disappearing deadline; omitted from DLQ"
        );
        return true;
    }
    // The read consumed the message's ratchet, and its cached copy may
    // not last: the row keeps its own sealed copy of what was sent, never
    // the text in the clear.
    let field = |v: &Value| v.as_str().map(crate::watch_dlq_copy::unfenced_text);
    let copy = crate::watch_dlq_copy::DlqMlsCopy {
        origin: origin_key.to_string(),
        agent_id: cfg.agent_id.clone(),
        device_id: cfg.device_id.clone(),
        event_id: mid.to_string(),
        route: "on_group_message".to_string(),
        lane: "group".to_string(),
        group_id: Some(group_id.to_string()),
        msg_id: Some(mid.to_string()),
        sender_agent_id: val["sender_agent_id"].as_str().map(str::to_string),
        text_parts: if is_quarantined {
            Vec::new()
        } else {
            [
                field(&val["body"]),
                field(&val["reply_to"]["excerpt"]),
                field(&val["quote"]["quoted_text"]),
                field(&val["extra_fields"]),
            ]
            .into_iter()
            .flatten()
            .collect()
        },
        payload: payload.clone(),
        deadlines: crate::watch_dlq_copy::DlqCopyDeadlines {
            retain_until_ms,
            server_retain_until_ms,
        },
        screening_pending: false,
    };
    let sealed = match copy.seal(&cfg.pass, Some(&mut st.dlq_copy_cache)) {
        Ok(blob) => blob,
        Err(e) => {
            // No row without its copy: the cursor stays before this
            // message.
            crate::cli_eprintln!(
                "hgy watch: could not seal a dead-letter copy of group message {mid}: {}",
                e.body.message
            );
            return false;
        }
    };
    let dlq = WatchDlqEntry::callback_failure(CallbackFailureRow {
        server_url: origin_key.to_string(),
        agent_id: cfg.agent_id.clone(),
        device_id: cfg.device_id.clone(),
        event_id: mid.to_string(),
        route: "on_group_message".to_string(),
        lane: "group".to_string(),
        prompt_injection_warnings: Vec::new(),
        off_platform: Vec::new(),
        body: DlqRowBody::LocalSealed(sealed),
        retain_until_ms,
        server_retain_until_ms,
        error: err,
        failed_at_ms: fail_now,
    });
    if let Err(dlq_err) = append_dlq_with_retry(&cfg.watch_cfg.dead_letter_path, &dlq).await {
        crate::cli_eprintln!("hgy watch: failed writing group callback DLQ for {mid}: {dlq_err}");
        return false;
    }
    true
}

#[inline(never)]
fn process_one_group_attempt<'a>(
    cfg: &'a GroupsWatchConfig,
    st: &'a mut GroupsWatchState,
    group_id: &'a str,
    stop_rx: &'a tokio_watch::Receiver<bool>,
    cmd_rx: &'a mut mpsc::Receiver<GroupWatchCmd>,
    finish_reply: &'a mut Option<oneshot::Sender<()>>,
) -> std::pin::Pin<Box<dyn std::future::Future<Output = GroupAttemptOutcome> + 'a>> {
    Box::pin(process_one_group_attempt_inner(
        cfg,
        st,
        group_id,
        stop_rx,
        cmd_rx,
        finish_reply,
    ))
}

async fn process_one_group_attempt_inner(
    cfg: &GroupsWatchConfig,
    st: &mut GroupsWatchState,
    group_id: &str,
    stop_rx: &tokio_watch::Receiver<bool>,
    cmd_rx: &mut mpsc::Receiver<GroupWatchCmd>,
    finish_reply: &mut Option<oneshot::Sender<()>>,
) -> GroupAttemptOutcome {
    let origin_key = normalize_origin_key(&cfg.opts.server_url);
    let target = MlsChatTarget::Channel {
        channel_id: group_id.to_string(),
    };
    let mut current_since = st.cursors.get(group_id).and_then(|e| e.last_msg_id.clone());
    let mut pages_read: usize = 0;
    let mut has_more_pages = false;
    let mut hit_rate_limit = false;
    let mut delivered_any = false;
    let mut attempt_skipped_claims: BTreeSet<String> = BTreeSet::new();

    while pages_read < MAX_GROUP_PAGES_PER_ATTEMPT {
        if *stop_rx.borrow() {
            break;
        }
        pages_read += 1;
        let read_args = MlsReadArgs {
            since: current_since.clone(),
            limit: Some(GROUP_PAGE_LIMIT),
            include_filtered: false,
            no_filter: cfg.no_filter,
            topic: None,
            stream_owner_agent_id: None,
            opening_dm: None,
        };
        // No message of this page was received before the read started: a burned message's own
        // 15-minute window starts no earlier than this.
        let read_started_ms = now_unix_ms();
        let page = match ingest_mls_channel_page(
            &cfg.opts,
            &target,
            &read_args,
            MlsIngestMode::NonInteractiveFeedOrWatch,
        )
        .await
        {
            Ok(MlsIngestOutcome::NoSpace { reason, .. }) => {
                // Doc 05 §4.3: skip the group this round when local dual-store space is full.
                crate::cli_eprintln!(
                    "hgy watch: skipping group {group_id} this round (local retention budget full: {reason})"
                );
                break;
            }
            Ok(MlsIngestOutcome::Page(page)) => *page,
            Err(err) => {
                crate::cli_eprintln!(
                    "hgy watch: group read failed for {group_id}: {}",
                    err.body.message
                );
                break;
            }
        };

        let sync_or_fatal_err = page
            .sync_error
            .or(page.step1_failed_write_err)
            .or(page.save_error)
            .or(page.recovery_save_err);
        let mut deferred_commit = page.commit_handle.into_deferred_commit();
        if let Some(err) = sync_or_fatal_err {
            deferred_commit
                .finish(&cfg.opts, &cfg.pass, false, &[], false)
                .await;
            crate::cli_eprintln!(
                "hgy watch: group sync/state error for {group_id}: {}",
                err.body.message
            );
            break;
        }

        let page_group_id = cfg
            .coalescer
            .as_ref()
            .map(WatchCoalescerHandle::allocate_page_group_id);
        let oldest_set_aside_raw = page
            .oldest_set_aside_msg_id
            .as_deref()
            .and_then(|id| parse_typed_id(IdKind::Event, id).ok());

        let mut cursor_dirty = false;
        let mut stopped_early = false;
        let mut highest_seen_on_page: Option<String> = None;
        let mut pending_group_steps: Vec<PendingGroupStep> = Vec::new();
        let mut suppressed_silent_keep: BTreeSet<String> = BTreeSet::new();

        for (deadline_opt, val) in page.output_items {
            if *stop_rx.borrow() {
                stopped_early = true;
                break;
            }
            let Some(mid) = val["msg_id"].as_str().map(str::to_string) else {
                continue;
            };
            let Ok(evt_raw) = parse_typed_id(IdKind::Event, &mid) else {
                continue;
            };
            highest_seen_on_page = pick_higher_event_id(highest_seen_on_page, Some(mid.clone()));

            // Recompute from live `in_flight_inbox` + unresolved `attempt_skipped_claims` so
            // any earlier skipped claim handed back mid-attempt still holds later items below it
            // in `above_handled` instead of advancing `last_msg_id` past the gap.
            let min_in_flight_raw = st.min_unresolved_claim_raw(group_id, &attempt_skipped_claims);
            let blocked_by_barrier = oldest_set_aside_raw.is_some_and(|sa| evt_raw >= sa)
                || min_in_flight_raw.is_some_and(|inf| evt_raw >= inf);
            // A kept message the read merged from beyond this page (a retry of an earlier hook
            // failure) is recorded in `above_handled`: the cursor never passes unread messages
            // between the page's end and it.
            let beyond_page = !page.server_page_empty
                && page
                    .effective_next_since
                    .as_deref()
                    .and_then(|id| parse_typed_id(IdKind::Event, id).ok())
                    .is_some_and(|frontier| evt_raw > frontier);
            // Every advance below holds for either reason: the cursor never moves past a
            // barrier, or past the page's end to a merged message beyond it.
            let hold = blocked_by_barrier || beyond_page;
            let decrypt_status = val["decrypt_status"].as_str();
            let hook_deferred = val["hook_deferred"].as_bool() == Some(true);
            if matches!(decrypt_status, Some("expired_undecrypted" | "malformed")) {
                if !pending_group_steps.is_empty() {
                    pending_group_steps.push(PendingGroupStep::CursorOnly {
                        mid,
                        hold,
                        only_advance_if_not_hold: true,
                    });
                } else if !hold {
                    let entry = st.cursors.entry(group_id.to_string()).or_default();
                    if entry.advance_last_msg_id(&mid) {
                        cursor_dirty = true;
                    }
                }
                continue;
            }
            if decrypt_status.is_some() || hook_deferred {
                // Held aside until a later epoch/commit or hook retry; never advance past it.
                continue;
            }
            let timer_meta = page
                .output_timer_meta
                .get(&mid)
                .copied()
                .unwrap_or_default();
            let is_expired_at = |now_ms: u64, srv_now: Option<u64>| {
                is_group_watch_message_expired(
                    deadline_opt,
                    timer_meta.expires_at_ms,
                    timer_meta.delete_after_read_ms,
                    now_ms,
                    srv_now,
                    timer_meta.server_now_at_fetch_ms,
                ) || srv_now
                    .zip(timer_meta.message_server_deadline_ms)
                    .is_some_and(|(s, dl)| s > dl)
            };
            let is_expired_now = || {
                let srv_now = page
                    .server_clock
                    .map(|a| a.now_ms())
                    .or(timer_meta.server_now_at_fetch_ms);
                is_expired_at(now_unix_ms(), srv_now)
            };
            if is_expired_now() {
                if !pending_group_steps.is_empty() {
                    pending_group_steps.push(PendingGroupStep::CursorOnly {
                        mid,
                        hold,
                        only_advance_if_not_hold: false,
                    });
                } else {
                    let entry = st.cursors.entry(group_id.to_string()).or_default();
                    let changed = if hold {
                        entry.record_above_handled(&mid)
                    } else {
                        entry.advance_last_msg_id(&mid)
                    };
                    if changed {
                        cursor_dirty = true;
                    }
                }
                continue;
            }

            let in_flight = st
                .in_flight_inbox
                .contains(&(group_id.to_string(), mid.clone()));
            let already_handled = st.cursors.get(group_id).is_some_and(|e| e.is_handled(&mid));
            if in_flight {
                // Targeted inbox copy is currently running `on_group_message` for this `msg_id`;
                // do not double-fire or advance past it until that copy durably succeeds, and
                // keep it in `attempt_skipped_claims` across Step 4 / tail advance / retry if
                // handed back unhandled while later page items run.
                attempt_skipped_claims.insert(mid);
                continue;
            }
            let is_quarantined = val["quarantined"].as_bool() == Some(true);
            let is_own_device = val["sender_device_id"].as_str() == Some(cfg.device_id.as_str());
            let is_silent_suppressed =
                val["silent"].as_bool() == Some(true) && cfg.watch_cfg.suppress_silent;
            let is_timer =
                timer_meta.delete_after_read_ms.is_some() || timer_meta.expires_in_ms.is_some();
            if is_silent_suppressed && !is_quarantined && !is_own_device && is_timer {
                // C1 Option A: keep non-expired, unquarantined silent timer items suppressed by
                // `watch` (`suppress_silent = true`) out of Step 4 on EVERY pass (including
                // repeats, `already_handled`, and `kept_decrypted_rows` merges) until explicitly
                // read or explicitly acked, or until their own deadline expires.
                suppressed_silent_keep.insert(mid.clone());
            }
            if already_handled {
                if !pending_group_steps.is_empty() {
                    pending_group_steps.push(PendingGroupStep::CursorOnly {
                        mid,
                        hold,
                        only_advance_if_not_hold: true,
                    });
                } else if !hold {
                    let entry = st.cursors.entry(group_id.to_string()).or_default();
                    if entry.advance_last_msg_id(&mid) {
                        cursor_dirty = true;
                    }
                }
                continue;
            }

            let pi_warnings: Vec<String> = val["pi_warnings"]
                .as_array()
                .map(|arr| {
                    arr.iter()
                        .filter_map(Value::as_str)
                        .map(str::to_string)
                        .collect()
                })
                .unwrap_or_default();
            let fenced_body = serde_json::to_string(&val).unwrap_or_default();
            let payload = json!({
                "event_id": mid,
                "msg_id": mid,
                "group_id": group_id,
                "route": "on_group_message",
                "lane": "group",
                "prompt_injection_warnings": pi_warnings,
                "fenced_body": fenced_body,
                "message": val,
            });
            if is_quarantined {
                // Unified quarantine rule: retire every replayable copy of this group message
                // across all stores immediately upon accepting the explicit `[post_decrypt]`
                // quarantine verdict (independently of whether a callback route exists, succeeds,
                // or is suppressed as silent).
                let trusted_origin = deferred_commit
                    .ks
                    .trusted_origin_str()
                    .map(str::to_string)
                    .unwrap_or_else(|| {
                        crate::keystore::normalize_server_origin(&cfg.opts.server_url)
                    });
                let q_target = crate::quarantine_retire::QuarantinedDeliveryTarget::immediate(
                    mid.clone(),
                    Some(mid.clone()),
                );
                let rctx = crate::quarantine_retire::QuarantineRetireContext {
                    dlq_path: &cfg.watch_cfg.dead_letter_path,
                    mls_ctx: Some((&cfg.opts, &deferred_commit.ks)),
                    server_url: &cfg.opts.server_url,
                    trusted_origin: &trusted_origin,
                    agent_id: &cfg.agent_id,
                    device_id: &cfg.device_id,
                    passphrase: &cfg.pass,
                    now_ms: now_unix_ms(),
                    server_now_ms: page
                        .server_clock
                        .map(|a| a.now_ms())
                        .or(timer_meta.server_now_at_fetch_ms),
                };
                if let Err(err) = crate::quarantine_retire::retire_quarantined_deliveries_async(
                    &rctx,
                    &[q_target],
                    Some(&mut st.dlq_copy_cache),
                )
                .await
                {
                    crate::cli_eprintln!(
                        "hgy watch: failed retiring quarantined replayable copies for group message {mid}: {}",
                        err.body.message
                    );
                    stopped_early = true;
                    if let (Some(coalescer), Some(pid)) = (&cfg.coalescer, page_group_id) {
                        coalescer.cancel_page_group(pid).await;
                    }
                    break;
                }
            }

            // Skip messages sent from THIS device and silent messages when `suppress_silent` is on.
            if is_own_device || is_silent_suppressed {
                if !pending_group_steps.is_empty() {
                    pending_group_steps.push(PendingGroupStep::CursorOnly {
                        mid,
                        hold,
                        only_advance_if_not_hold: false,
                    });
                } else {
                    let entry = st.cursors.entry(group_id.to_string()).or_default();
                    let changed = if hold {
                        entry.record_above_handled(&mid)
                    } else {
                        entry.advance_last_msg_id(&mid)
                    };
                    if changed {
                        cursor_dirty = true;
                    }
                }
                continue;
            }

            let matched_route = cfg
                .watch_cfg
                .routes
                .get("on_group_message")
                .or_else(|| cfg.watch_cfg.routes.get("default"))
                .cloned();
            if let Some(route) = matched_route {
                if let Some(ref coalescer) = cfg.coalescer {
                    let server_clock = page.server_clock;
                    let expiry_check: Box<dyn Fn() -> bool + Send> = Box::new(move || {
                        let srv_now = server_clock
                            .map(|a| a.now_ms())
                            .or(timer_meta.server_now_at_fetch_ms);
                        is_group_watch_message_expired(
                            deadline_opt,
                            timer_meta.expires_at_ms,
                            timer_meta.delete_after_read_ms,
                            now_unix_ms(),
                            srv_now,
                            timer_meta.server_now_at_fetch_ms,
                        ) || srv_now
                            .zip(timer_meta.message_server_deadline_ms)
                            .is_some_and(|(s, dl)| s > dl)
                    });
                    let rx = coalescer
                        .submit(CoalesceSubmit {
                            route_name: "on_group_message".to_string(),
                            event_id: mid.clone(),
                            route_cfg: route,
                            payload: payload.clone(),
                            expiry_check: Some(expiry_check),
                            page_group_id,
                        })
                        .await;
                    st.in_flight_poll
                        .insert((group_id.to_string(), mid.clone()));
                    pending_group_steps.push(PendingGroupStep::CoalescedDispatch(Box::new(
                        PendingGroupDispatch {
                            mid,
                            hold,
                            deadline_opt,
                            timer_meta,
                            is_quarantined,
                            val,
                            payload,
                            rx,
                        },
                    )));
                    continue;
                }
                if *stop_rx.borrow() {
                    stopped_early = true;
                    break;
                }
                let Some(debounce_wait) = cfg.rate_gate.try_acquire("on_group_message").await
                else {
                    hit_rate_limit = true;
                    stopped_early = true;
                    break;
                };
                st.in_flight_poll
                    .insert((group_id.to_string(), mid.clone()));
                if !debounce_wait.is_zero() {
                    let mut stop_wait_rx = stop_rx.clone();
                    let sleep_fut = tokio::time::sleep(debounce_wait);
                    tokio::pin!(sleep_fut);
                    let interrupted = loop {
                        tokio::select! {
                            biased;
                            () = wait_for_group_stop(&mut stop_wait_rx) => break true,
                            () = &mut sleep_fut => break false,
                            maybe_cmd = cmd_rx.recv() => {
                                match maybe_cmd {
                                    Some(cmd) => {
                                        handle_group_cmd(
                                            cmd,
                                            cfg,
                                            st,
                                            finish_reply,
                                            true,
                                            !*stop_rx.borrow(),
                                        )
                                        .await;
                                    }
                                    None => break true,
                                }
                            }
                        }
                    };
                    if interrupted {
                        st.in_flight_poll
                            .remove(&(group_id.to_string(), mid.clone()));
                        flush_deferred_inspects(cfg, st, false).await;
                        stopped_early = true;
                        break;
                    }
                }
                let permit_res = {
                    let mut stop_wait_rx = stop_rx.clone();
                    let sem_fut = Arc::clone(&cfg.sem).acquire_owned();
                    tokio::pin!(sem_fut);
                    loop {
                        tokio::select! {
                            biased;
                            () = wait_for_group_stop(&mut stop_wait_rx) => break None,
                            res = &mut sem_fut => break Some(res),
                            maybe_cmd = cmd_rx.recv() => {
                                match maybe_cmd {
                                    Some(cmd) => {
                                        handle_group_cmd(
                                            cmd,
                                            cfg,
                                            st,
                                            finish_reply,
                                            true,
                                            !*stop_rx.borrow(),
                                        )
                                        .await;
                                    }
                                    None => break None,
                                }
                            }
                        }
                    }
                };
                let Some(Ok(_permit)) = permit_res else {
                    st.in_flight_poll
                        .remove(&(group_id.to_string(), mid.clone()));
                    flush_deferred_inspects(cfg, st, !*stop_rx.borrow()).await;
                    stopped_early = true;
                    break;
                };
                if *stop_rx.borrow() {
                    st.in_flight_poll
                        .remove(&(group_id.to_string(), mid.clone()));
                    flush_deferred_inspects(cfg, st, false).await;
                    stopped_early = true;
                    break;
                }
                if is_expired_now() {
                    crate::cli_eprintln!(
                        "hgy watch: group message {mid} expired before callback dispatch; skipped"
                    );
                } else {
                    delivered_any = true;
                    let dispatch_outcome = {
                        let mut stop_wait_rx = stop_rx.clone();
                        let dispatch_fut = dispatch_watch_route(&route, &payload);
                        tokio::pin!(dispatch_fut);
                        let mut shutdown_cutoff: Option<std::pin::Pin<Box<tokio::time::Sleep>>> =
                            (*stop_wait_rx.borrow())
                                .then(|| Box::pin(tokio::time::sleep(Duration::from_secs(5))));
                        loop {
                            tokio::select! {
                                biased;
                                res = &mut dispatch_fut => break Some(res),
                                () = wait_for_group_stop(&mut stop_wait_rx), if shutdown_cutoff.is_none() => {
                                    shutdown_cutoff = Some(Box::pin(tokio::time::sleep(Duration::from_secs(5))));
                                }
                                () = async {
                                    if let Some(ref mut sleep_box) = shutdown_cutoff {
                                        sleep_box.as_mut().await;
                                    }
                                }, if shutdown_cutoff.is_some() => {
                                    break None;
                                }
                                maybe_cmd = cmd_rx.recv() => {
                                    match maybe_cmd {
                                        Some(cmd) => {
                                            handle_group_cmd(
                                                cmd,
                                                cfg,
                                                st,
                                                finish_reply,
                                                true,
                                                !*stop_rx.borrow(),
                                            )
                                            .await;
                                        }
                                        None => break None,
                                    }
                                }
                            }
                        }
                    };
                    let Some(dispatch_res) = dispatch_outcome else {
                        st.in_flight_poll
                            .remove(&(group_id.to_string(), mid.clone()));
                        flush_deferred_inspects(cfg, st, false).await;
                        stopped_early = true;
                        break;
                    };
                    if let Err(err) = dispatch_res
                        && !persist_group_callback_failure_dlq(
                            cfg,
                            st,
                            &origin_key,
                            group_id,
                            &mid,
                            read_started_ms,
                            deadline_opt,
                            timer_meta,
                            page.server_clock,
                            is_quarantined,
                            &val,
                            &payload,
                            err,
                        )
                        .await
                    {
                        st.in_flight_poll
                            .remove(&(group_id.to_string(), mid.clone()));
                        flush_deferred_inspects(cfg, st, !*stop_rx.borrow()).await;
                        stopped_early = true;
                        break;
                    }
                    if cfg.force_stdout {
                        if is_expired_now() {
                            crate::cli_eprintln!(
                                "hgy watch: group message {mid} expired during callback; omitted from --stdout mirror"
                            );
                        } else if let Err(e) = write_watch_stdout_line(&payload) {
                            crate::cli_eprintln!(
                                "hgy watch: --stdout mirror write failed on group msg {mid}: {e}"
                            );
                        }
                    }
                }
            } else if is_expired_now() {
                crate::cli_eprintln!(
                    "hgy watch: group message {mid} expired before stdout output; skipped"
                );
            } else if let Err(e) = write_watch_stdout_line(&payload) {
                crate::cli_eprintln!("hgy watch: failed writing group msg {mid} to stdout: {e}");
                stopped_early = true;
                break;
            } else {
                cfg.stdout_wrote_any
                    .store(true, std::sync::atomic::Ordering::Release);
            }

            let hold = hold
                || st
                    .min_unresolved_claim_raw(group_id, &attempt_skipped_claims)
                    .is_some_and(|min_raw| {
                        parse_typed_id(IdKind::Event, &mid).is_ok_and(|raw| raw >= min_raw)
                    });
            let entry = st.cursors.entry(group_id.to_string()).or_default();
            let changed = if hold {
                entry.record_above_handled(&mid)
            } else {
                entry.advance_last_msg_id(&mid)
            };
            st.in_flight_poll
                .remove(&(group_id.to_string(), mid.clone()));
            if changed {
                if persist_groups_cursor_or_revert(cfg, st).await {
                    cursor_dirty = false;
                } else {
                    cursor_dirty = false;
                    stopped_early = true;
                    flush_deferred_inspects(cfg, st, !*stop_rx.borrow()).await;
                    if let (Some(coalescer), Some(pid)) = (&cfg.coalescer, page_group_id) {
                        coalescer.cancel_page_group(pid).await;
                    }
                    break;
                }
            }
            flush_deferred_inspects(cfg, st, !*stop_rx.borrow()).await;
        }

        for step in pending_group_steps {
            match step {
                PendingGroupStep::CursorOnly {
                    mid,
                    hold,
                    only_advance_if_not_hold,
                } => {
                    let hold = hold
                        || st
                            .min_unresolved_claim_raw(group_id, &attempt_skipped_claims)
                            .is_some_and(|min_raw| {
                                parse_typed_id(IdKind::Event, &mid).is_ok_and(|raw| raw >= min_raw)
                            });
                    let entry = st.cursors.entry(group_id.to_string()).or_default();
                    let changed = if only_advance_if_not_hold {
                        !hold && entry.advance_last_msg_id(&mid)
                    } else if hold {
                        entry.record_above_handled(&mid)
                    } else {
                        entry.advance_last_msg_id(&mid)
                    };
                    if changed {
                        cursor_dirty = true;
                    }
                }
                PendingGroupStep::CoalescedDispatch(dispatch) => {
                    let PendingGroupDispatch {
                        mid,
                        hold,
                        deadline_opt,
                        timer_meta,
                        is_quarantined,
                        val,
                        payload,
                        rx,
                    } = *dispatch;
                    let outcome = {
                        tokio::pin!(rx);
                        loop {
                            tokio::select! {
                                biased;
                                res = &mut rx => {
                                    break res.unwrap_or(CoalesceDispatchOutcome::ShutdownCancelled);
                                }
                                maybe_cmd = cmd_rx.recv() => {
                                    match maybe_cmd {
                                        Some(cmd) => {
                                            handle_group_cmd(
                                                cmd,
                                                cfg,
                                                st,
                                                finish_reply,
                                                true,
                                                !*stop_rx.borrow(),
                                            )
                                            .await;
                                        }
                                        None => {
                                            break CoalesceDispatchOutcome::ShutdownCancelled;
                                        }
                                    }
                                }
                            }
                        }
                    };
                    match outcome {
                        CoalesceDispatchOutcome::RateLimited => {
                            hit_rate_limit = true;
                            stopped_early = true;
                            if let (Some(coalescer), Some(pid)) = (&cfg.coalescer, page_group_id) {
                                coalescer.cancel_page_group(pid).await;
                            }
                            break;
                        }
                        CoalesceDispatchOutcome::ShutdownCancelled => {
                            stopped_early = true;
                            if let (Some(coalescer), Some(pid)) = (&cfg.coalescer, page_group_id) {
                                coalescer.cancel_page_group(pid).await;
                            }
                            break;
                        }
                        CoalesceDispatchOutcome::SkippedExpired => {
                            crate::cli_eprintln!(
                                "hgy watch: group message {mid} expired before callback dispatch; skipped"
                            );
                        }
                        CoalesceDispatchOutcome::Dispatched(res) => {
                            delivered_any = true;
                            if let Err(err) = res
                                && !persist_group_callback_failure_dlq(
                                    cfg,
                                    st,
                                    &origin_key,
                                    group_id,
                                    &mid,
                                    read_started_ms,
                                    deadline_opt,
                                    timer_meta,
                                    page.server_clock,
                                    is_quarantined,
                                    &val,
                                    &payload,
                                    err,
                                )
                                .await
                            {
                                stopped_early = true;
                                if let (Some(coalescer), Some(pid)) =
                                    (&cfg.coalescer, page_group_id)
                                {
                                    coalescer.cancel_page_group(pid).await;
                                }
                                break;
                            }
                            if cfg.force_stdout {
                                let srv_now = page
                                    .server_clock
                                    .map(|a| a.now_ms())
                                    .or(timer_meta.server_now_at_fetch_ms);
                                let expired_now = is_group_watch_message_expired(
                                    deadline_opt,
                                    timer_meta.expires_at_ms,
                                    timer_meta.delete_after_read_ms,
                                    now_unix_ms(),
                                    srv_now,
                                    timer_meta.server_now_at_fetch_ms,
                                ) || srv_now
                                    .zip(timer_meta.message_server_deadline_ms)
                                    .is_some_and(|(s, dl)| s > dl);
                                if expired_now {
                                    crate::cli_eprintln!(
                                        "hgy watch: group message {mid} expired during callback; omitted from --stdout mirror"
                                    );
                                } else if let Err(e) = write_watch_stdout_line(&payload) {
                                    crate::cli_eprintln!(
                                        "hgy watch: --stdout mirror write failed on group msg {mid}: {e}"
                                    );
                                }
                            }
                        }
                    }
                    let hold = hold
                        || st
                            .min_unresolved_claim_raw(group_id, &attempt_skipped_claims)
                            .is_some_and(|min_raw| {
                                parse_typed_id(IdKind::Event, &mid).is_ok_and(|raw| raw >= min_raw)
                            });
                    let entry = st.cursors.entry(group_id.to_string()).or_default();
                    let changed = if hold {
                        entry.record_above_handled(&mid)
                    } else {
                        entry.advance_last_msg_id(&mid)
                    };
                    st.in_flight_poll
                        .remove(&(group_id.to_string(), mid.clone()));
                    if changed {
                        if persist_groups_cursor_or_revert(cfg, st).await {
                            cursor_dirty = false;
                        } else {
                            cursor_dirty = false;
                            stopped_early = true;
                            flush_deferred_inspects(cfg, st, !*stop_rx.borrow()).await;
                            if let (Some(coalescer), Some(pid)) = (&cfg.coalescer, page_group_id) {
                                coalescer.cancel_page_group(pid).await;
                            }
                            break;
                        }
                    }
                    flush_deferred_inspects(cfg, st, !*stop_rx.borrow()).await;
                }
            }
        }
        st.in_flight_poll.retain(|(g, _)| g != group_id);
        flush_deferred_inspects(cfg, st, !*stop_rx.borrow()).await;

        let unresolved_skipped = st.unresolved_skipped_claims(group_id, &attempt_skipped_claims);
        // When the page completed cleanly with no set-aside barrier and no in-flight or
        // handed-back inbox claim for this group, advance past filtered/reaction-only/empty
        // tails to `effective_next_since`.
        let any_unresolved_for_group =
            st.in_flight_inbox.iter().any(|(g, _)| g == group_id) || !unresolved_skipped.is_empty();
        if !stopped_early
            && page.oldest_set_aside_msg_id.is_none()
            && !any_unresolved_for_group
            && let Some(ref eff) = page.effective_next_since
        {
            let entry = st.cursors.entry(group_id.to_string()).or_default();
            if entry.advance_last_msg_id(eff) {
                cursor_dirty = true;
            }
        }

        if cursor_dirty && !persist_groups_cursor_or_revert(cfg, st).await {
            stopped_early = true;
            if let (Some(coalescer), Some(pid)) = (&cfg.coalescer, page_group_id) {
                coalescer.cancel_page_group(pid).await;
            }
        }

        // A targeted copy `hgy watch` claimed and is still sending (or handed back unhandled
        // without durable completion) stays kept: if the read here consumed its ratchet first,
        // the claimant or next group retry reads the message back from the kept set. Its kept
        // copy still ends at its own deadline. Likewise any non-expired, unquarantined silent
        // timer item suppressed by `watch` (`suppress_silent = true`) stays kept until explicitly
        // read or acked, or until its own deadline expires.
        let mut keep_out: BTreeSet<String> = st
            .in_flight_inbox
            .iter()
            .filter(|(g, _)| g == group_id)
            .map(|(_, m)| m.clone())
            .collect();
        keep_out.extend(unresolved_skipped);
        keep_out.extend(suppressed_silent_keep);
        if !keep_out.is_empty() {
            deferred_commit.keep_out_of_step4(&keep_out);
        }
        // Complete Step 4 (drop flushed timer messages from kept set) and Step 5 (settle `.budget`).
        deferred_commit
            .finish(&cfg.opts, &cfg.pass, !stopped_early, &[], false)
            .await;

        let handed_back_claim = st.has_handed_back_claim(group_id, &attempt_skipped_claims);
        if handed_back_claim {
            has_more_pages = true;
        }
        if stopped_early || handed_back_claim {
            break;
        }
        let next_since = page.effective_next_since.or(highest_seen_on_page);
        if page.server_page_empty || next_since.is_none() || next_since == current_since {
            break;
        }
        current_since = next_since;
        if pages_read >= MAX_GROUP_PAGES_PER_ATTEMPT {
            has_more_pages = true;
        }
    }

    GroupAttemptOutcome {
        has_more_pages,
        hit_rate_limit,
        delivered_any,
    }
}
