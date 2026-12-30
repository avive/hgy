//! Metadata-only wake mode runner for `hgy watch --wake-only` / `[watch].wake_only = true`.
//!
//! Opens `GET /v1/events/stream?metadata_only=true` FIRST so live inbox metadata and `groups`
//! hints buffer continuously while paginated `GET /v1/events/position?include_live_heads=true`
//! snapshots catch untargeted group messages whose live hints may have been omitted or evicted.
//! Never decrypts peer content, never downloads ciphertext, never writes to `watch-dlq.jsonl` or
//! `unread-state.json`, keeps at most one callback in flight with identical frozen retry bytes
//! and `X-Hub-Signature-256` headers under `max_callbacks_per_min`, and commits `<cursor_path>.wake`
//! strictly after callback acceptance (`2xx` or exit `0`).

use crate::CliResultExt as _;
use crate::GlobalOpts;
use crate::client::{BbaHttpClient, CliError, percent_encode};
use crate::cmd_watch::{
    AbortJoinSetOnDrop, MAX_RECONNECT_BACKOFF_MS, MIN_RECONNECT_BACKOFF_MS, SHUTDOWN_DRAIN_TIMEOUT,
    STREAM_READ_IDLE_TIMEOUT, STREAM_SILENCE_TIMEOUT, backoff_with_jitter,
    wait_for_shutdown_signal, wait_for_shutdown_signal_value,
};
use crate::ctx::Ctx;
use crate::hooks_config::{
    DEFAULT_WAKE_DEBOUNCE_MS, WatchDaemonConfig, WatchPayloadFormat, WatchRouteConfig,
    WatchRouteTarget,
};
use crate::hooks_runtime::{
    WakeCategory, WakeHttpDispatcher, build_wake_payload_value, compute_hub_signature_256,
    derive_wake_routine_path, generate_wake_id, now_unix_ms,
};
use crate::keystore::LocalKeystoreState;
use crate::secret_file::open_and_read_wake_secret_file;
use crate::watch::{MAX_HOOK_INPUT_BYTES, run_json_hook_command};
use crate::watch_hints::watch_rate_limit_window;
use crate::watch_stream::{
    DedupRing, SseStreamParser, WakeCursorState, build_sse_stream_path_with_hints_and_mode,
    canonicalize_hint_selection, canonicalize_lane_selection, encode_wake_cursor_bytes,
    insert_bounded_group_head, insert_bounded_group_log_head, is_valid_wake_sse_cursor,
    load_wake_cursor, save_wake_cursor, wake_max_groups_tracked,
};
use bba_proto::{
    ErrorCode, GROUP_LOG_MAX_UNREAD_META_ENTRIES, GroupsHintEventDto, IdKind, InboxLane,
    MAX_UNREAD_META_LIMIT, SealedInboxItemDto, StreamPositionListResponseDto, UnreadMetaPageDto,
    parse_typed_id,
};
use http_body_util::BodyExt as _;
use hyper::body::Incoming;
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::watch as tokio_watch;
use tokio::task::JoinSet;
use tokio::time::{Instant, MissedTickBehavior};
use zeroize::Zeroizing;

const ALL_CANONICAL_INBOX_LANES_CSV: &str = "admin,dm,market,saved,social";
const MIN_WAKE_RETRY_BACKOFF_MS: u64 = 2_000;
const MAX_WAKE_RETRY_BACKOFF_MS: u64 = 60_000;
const MAX_LIVE_HEADS_PAGES: usize = 64;
const MAX_ONCE_PENDING_DRAIN_FRAMES: usize = 64;
const MAX_UNREAD_META_GROUPS_PER_SCAN: usize = 32;
const MAX_UNREAD_META_PAGES_PER_GROUP: usize = 4;
const UNREAD_META_PAGE_LIMIT: usize = MAX_UNREAD_META_LIMIT;

#[cfg(feature = "test-doubles")]
fn wake_live_heads_interval() -> Duration {
    std::env::var("HGY_TEST_WAKE_LIVE_HEADS_INTERVAL_MS")
        .ok()
        .and_then(|v| v.parse::<u64>().ok())
        .filter(|&ms| ms > 0)
        .map(Duration::from_millis)
        .unwrap_or_else(|| Duration::from_secs(300))
}

#[cfg(not(feature = "test-doubles"))]
const fn wake_live_heads_interval() -> Duration {
    Duration::from_secs(300)
}

#[derive(Debug)]
struct AttemptRateLimiter {
    window: Duration,
    max_per_min: usize,
    attempts: VecDeque<Instant>,
}

impl AttemptRateLimiter {
    fn new(window: Duration, max_per_min: usize) -> Self {
        Self {
            window,
            max_per_min: max_per_min.max(1),
            attempts: VecDeque::with_capacity(max_per_min.min(64)),
        }
    }

    fn prune(&mut self, now: Instant) {
        while self
            .attempts
            .front()
            .is_some_and(|ts| now.duration_since(*ts) >= self.window)
        {
            self.attempts.pop_front();
        }
    }

    fn next_ready_at(&mut self, now: Instant) -> Option<Instant> {
        self.prune(now);
        if self.attempts.len() < self.max_per_min {
            None
        } else {
            self.attempts.front().map(|oldest| *oldest + self.window)
        }
    }

    fn record_attempt(&mut self, now: Instant) {
        self.prune(now);
        self.attempts.push_back(now);
    }
}

#[derive(Debug, Default)]
struct PendingWakeBatch {
    categories: BTreeSet<WakeCategory>,
    sse_cursor: Option<String>,
    groups_heads: BTreeMap<String, String>,
    group_log_heads: BTreeMap<String, u64>,
}

#[derive(Debug, Clone)]
struct FrozenWake {
    sse_cursor: Option<String>,
    groups_heads: BTreeMap<String, String>,
    group_log_heads: BTreeMap<String, u64>,
    payload_value: Value,
    body_bytes: Arc<Vec<u8>>,
    hub_signature_256: Option<String>,
}

impl FrozenWake {
    fn freeze_from(
        pending: PendingWakeBatch,
        payload_format: WatchPayloadFormat,
        hmac_secret: Option<&str>,
        routine_path: Option<&str>,
    ) -> Result<Self, CliError> {
        let wake_id = generate_wake_id().internal_err()?;
        let sent_at_ms = now_unix_ms();
        let categories: Vec<WakeCategory> = pending.categories.into_iter().collect();
        let payload_value = build_wake_payload_value(
            payload_format,
            &wake_id,
            &categories,
            sent_at_ms,
            routine_path,
        );
        let raw_bytes = serde_json::to_vec(&payload_value).map_err(|e| {
            CliError::local(
                ErrorCode::InternalError,
                format!("encode wake callback payload: {e}"),
            )
        })?;
        if raw_bytes.len() > MAX_HOOK_INPUT_BYTES {
            return Err(CliError::local(
                ErrorCode::PayloadTooLarge,
                format!(
                    "wake callback payload exceeds {MAX_HOOK_INPUT_BYTES} byte cap ({} bytes)",
                    raw_bytes.len()
                ),
            ));
        }
        let hub_signature_256 = hmac_secret.map(|sec| compute_hub_signature_256(sec, &raw_bytes));
        Ok(Self {
            sse_cursor: pending.sse_cursor,
            groups_heads: pending.groups_heads,
            group_log_heads: pending.group_log_heads,
            payload_value,
            body_bytes: Arc::new(raw_bytes),
            hub_signature_256,
        })
    }
}

struct InFlightWake {
    frozen: FrozenWake,
    executing: bool,
    next_retry_at: Option<Instant>,
    next_backoff_ms: u64,
}

fn event_id_raw(raw: &str) -> Option<u64> {
    parse_typed_id(IdKind::Event, raw).ok().filter(|&v| v > 0)
}

fn advance_wake_sse_cursor(slot: &mut Option<String>, candidate: &str) -> bool {
    let trimmed = candidate.trim();
    if !is_valid_wake_sse_cursor(trimmed) {
        return false;
    }
    match slot.as_deref() {
        None => {
            *slot = Some(trimmed.to_string());
            true
        }
        Some(existing) if existing == trimmed => false,
        Some(existing) => {
            if let (Some(ex_raw), Some(cand_raw)) = (event_id_raw(existing), event_id_raw(trimmed))
            {
                if cand_raw > ex_raw {
                    *slot = Some(trimmed.to_string());
                    return true;
                }
                return false;
            }
            *slot = Some(trimmed.to_string());
            true
        }
    }
}

fn insert_higher_group_head(
    map: &mut BTreeMap<String, String>,
    group_id: &str,
    event_id: &str,
    max_groups: usize,
) -> bool {
    insert_bounded_group_head(map, group_id, event_id, max_groups)
}

#[derive(Debug, Default)]
struct SeenGroupHeads {
    groups: BTreeMap<String, String>,
    group_logs: BTreeMap<String, u64>,
}

#[derive(Debug, Default)]
struct LiveHeadsSnapshot {
    groups: BTreeMap<String, String>,
    group_logs: BTreeMap<String, u64>,
}

#[derive(Debug, Default)]
struct LiveHeadsScanOutcome {
    /// Qualifying group advances as `(scanned_head, highest_qualifying_id)`.
    activity_heads: BTreeMap<String, (String, String)>,
    quiet_heads: BTreeMap<String, String>,
    /// Qualifying group log advances as `(scanned_head, highest_qualifying_number)`.
    log_activity_heads: BTreeMap<String, (u64, u64)>,
    log_quiet_heads: BTreeMap<String, u64>,
    unchecked_error: Option<CliError>,
}

struct WakeFrontierState {
    committed: WakeCursorState,
    sse_connect_cursor: Option<String>,
    parked_nonwaking_sse_cursor: Option<String>,
    in_flight: Option<InFlightWake>,
    pending: Option<PendingWakeBatch>,
    dedup: DedupRing,
    next_debounce_ready_at: Option<Instant>,
    committed_dirty: bool,
    max_groups: usize,
}

impl WakeFrontierState {
    fn new(committed: WakeCursorState, max_groups: usize) -> Self {
        let sse_connect_cursor = committed.cursor.clone();
        Self {
            committed,
            sse_connect_cursor,
            parked_nonwaking_sse_cursor: None,
            in_flight: None,
            pending: None,
            dedup: DedupRing::default(),
            next_debounce_ready_at: None,
            committed_dirty: false,
            max_groups: max_groups.max(1),
        }
    }

    fn max_seen_group_raw(&self, group_id: &str) -> u64 {
        let committed_raw = self
            .committed
            .groups_heads
            .get(group_id)
            .and_then(|e| event_id_raw(e))
            .unwrap_or(0);
        let frozen_raw = self
            .in_flight
            .as_ref()
            .and_then(|f| f.frozen.groups_heads.get(group_id))
            .and_then(|e| event_id_raw(e))
            .unwrap_or(0);
        let pending_raw = self
            .pending
            .as_ref()
            .and_then(|p| p.groups_heads.get(group_id))
            .and_then(|e| event_id_raw(e))
            .unwrap_or(0);
        committed_raw.max(frozen_raw).max(pending_raw)
    }

    fn has_pending_or_in_flight_group(&self, group_id: &str) -> bool {
        self.in_flight
            .as_ref()
            .is_some_and(|f| f.frozen.groups_heads.contains_key(group_id))
            || self
                .pending
                .as_ref()
                .is_some_and(|p| p.groups_heads.contains_key(group_id))
    }

    fn snapshot_seen_groups(&self) -> SeenGroupHeads {
        let mut groups = self.committed.groups_heads.clone();
        if let Some(ref f) = self.in_flight {
            for (gid, eid) in &f.frozen.groups_heads {
                let new_raw = event_id_raw(eid).unwrap_or(0);
                let prev_raw = groups.get(gid).and_then(|e| event_id_raw(e)).unwrap_or(0);
                if new_raw > prev_raw {
                    groups.insert(gid.clone(), eid.clone());
                }
            }
        }
        if let Some(ref p) = self.pending {
            for (gid, eid) in &p.groups_heads {
                let new_raw = event_id_raw(eid).unwrap_or(0);
                let prev_raw = groups.get(gid).and_then(|e| event_id_raw(e)).unwrap_or(0);
                if new_raw > prev_raw {
                    groups.insert(gid.clone(), eid.clone());
                }
            }
        }
        let mut group_logs = self.committed.group_log_heads.clone();
        if let Some(ref f) = self.in_flight {
            for (gid, &num) in &f.frozen.group_log_heads {
                let prev = group_logs.get(gid).copied().unwrap_or(0);
                if num > prev {
                    group_logs.insert(gid.clone(), num);
                }
            }
        }
        if let Some(ref p) = self.pending {
            for (gid, &num) in &p.group_log_heads {
                let prev = group_logs.get(gid).copied().unwrap_or(0);
                if num > prev {
                    group_logs.insert(gid.clone(), num);
                }
            }
        }
        SeenGroupHeads { groups, group_logs }
    }

    fn max_seen_group_log(&self, group_id: &str) -> u64 {
        let committed_num = self
            .committed
            .group_log_heads
            .get(group_id)
            .copied()
            .unwrap_or(0);
        let frozen_num = self
            .in_flight
            .as_ref()
            .and_then(|f| f.frozen.group_log_heads.get(group_id).copied())
            .unwrap_or(0);
        let pending_num = self
            .pending
            .as_ref()
            .and_then(|p| p.group_log_heads.get(group_id).copied())
            .unwrap_or(0);
        committed_num.max(frozen_num).max(pending_num)
    }

    fn has_pending_or_in_flight_group_log(&self, group_id: &str) -> bool {
        self.in_flight
            .as_ref()
            .is_some_and(|f| f.frozen.group_log_heads.contains_key(group_id))
            || self
                .pending
                .as_ref()
                .is_some_and(|p| p.group_log_heads.contains_key(group_id))
    }

    fn apply_scanned_group_log_activity(
        &mut self,
        group_id: &str,
        scanned_head: u64,
        qualifying_number: u64,
    ) {
        if qualifying_number > self.max_seen_group_log(group_id) {
            self.record_group_log_activity(group_id, scanned_head);
        } else {
            self.record_quiet_group_log_head(group_id, scanned_head);
        }
    }

    fn record_group_log_activity(&mut self, group_id: &str, newest_number: u64) {
        if parse_typed_id(IdKind::Channel, group_id).is_err() || newest_number == 0 {
            return;
        }
        if newest_number <= self.max_seen_group_log(group_id) {
            return;
        }
        let batch = self.pending.get_or_insert_with(PendingWakeBatch::default);
        batch.categories.insert(WakeCategory::Groups);
        insert_bounded_group_log_head(
            &mut batch.group_log_heads,
            group_id,
            newest_number,
            self.max_groups,
        );
    }

    fn record_quiet_group_log_head(&mut self, group_id: &str, newest_number: u64) {
        if self.has_pending_or_in_flight_group_log(group_id) {
            return;
        }
        if newest_number == 0 || newest_number <= self.max_seen_group_log(group_id) {
            return;
        }
        if insert_bounded_group_log_head(
            &mut self.committed.group_log_heads,
            group_id,
            newest_number,
            self.max_groups,
        ) {
            self.committed_dirty = true;
        }
    }

    fn apply_scanned_group_activity(
        &mut self,
        group_id: &str,
        scanned_head: &str,
        qualifying_id: &str,
    ) {
        let Some(qual_raw) = event_id_raw(qualifying_id) else {
            return;
        };
        if qual_raw > self.max_seen_group_raw(group_id) {
            self.record_group_activity(group_id, scanned_head);
        } else {
            self.record_quiet_group_head(group_id, scanned_head);
        }
    }

    fn record_group_activity(&mut self, group_id: &str, newest_event_id: &str) -> bool {
        if parse_typed_id(IdKind::Channel, group_id).is_err() {
            return false;
        }
        let Some(new_raw) = event_id_raw(newest_event_id) else {
            return false;
        };
        if new_raw <= self.max_seen_group_raw(group_id) {
            return false;
        }
        let batch = self.pending.get_or_insert_with(PendingWakeBatch::default);
        batch.categories.insert(WakeCategory::Groups);
        insert_higher_group_head(
            &mut batch.groups_heads,
            group_id,
            newest_event_id,
            self.max_groups,
        );
        true
    }

    fn record_quiet_group_head(&mut self, group_id: &str, newest_event_id: &str) {
        if self.has_pending_or_in_flight_group(group_id) {
            return;
        }
        let Some(new_raw) = event_id_raw(newest_event_id) else {
            return;
        };
        if new_raw <= self.max_seen_group_raw(group_id) {
            return;
        }
        if insert_higher_group_head(
            &mut self.committed.groups_heads,
            group_id,
            newest_event_id,
            self.max_groups,
        ) {
            self.committed_dirty = true;
        }
    }

    fn record_nonwaking_sse_cursor(&mut self, cursor: &str) {
        if let Some(ref mut pending) = self.pending {
            advance_wake_sse_cursor(&mut pending.sse_cursor, cursor);
        } else if self.in_flight.is_some() {
            advance_wake_sse_cursor(&mut self.parked_nonwaking_sse_cursor, cursor);
        } else if advance_wake_sse_cursor(&mut self.committed.cursor, cursor) {
            self.committed_dirty = true;
        }
    }

    fn record_waking_sse_item(&mut self, category: WakeCategory, cursor: &str) {
        let batch = self.pending.get_or_insert_with(PendingWakeBatch::default);
        batch.categories.insert(category);
        advance_wake_sse_cursor(&mut batch.sse_cursor, cursor);
    }

    fn record_waking_sse_group_item(
        &mut self,
        category: WakeCategory,
        cursor: &str,
        group_id: &str,
        msg_id: &str,
    ) {
        let batch = self.pending.get_or_insert_with(PendingWakeBatch::default);
        batch.categories.insert(category);
        advance_wake_sse_cursor(&mut batch.sse_cursor, cursor);
        insert_higher_group_head(&mut batch.groups_heads, group_id, msg_id, self.max_groups);
    }

    fn projected_state_for_commit(&self, frozen: &FrozenWake) -> WakeCursorState {
        let mut projected = self.committed.clone();
        if let Some(ref cur) = frozen.sse_cursor {
            advance_wake_sse_cursor(&mut projected.cursor, cur);
        }
        if self.pending.is_none()
            && let Some(ref parked) = self.parked_nonwaking_sse_cursor
        {
            advance_wake_sse_cursor(&mut projected.cursor, parked);
        }
        for (gid, eid) in &frozen.groups_heads {
            insert_higher_group_head(&mut projected.groups_heads, gid, eid, self.max_groups);
        }
        for (gid, &num) in &frozen.group_log_heads {
            insert_bounded_group_log_head(
                &mut projected.group_log_heads,
                gid,
                num,
                self.max_groups,
            );
        }
        projected
    }

    #[allow(
        clippy::too_many_arguments,
        reason = "cursor size preflight checks serialized WakeCursorFile capacity before dispatching a wake"
    )]
    fn check_projected_cursor_size(
        &self,
        server_url: &str,
        agent_id: &str,
        device_id: &str,
        canonical_lanes: &[String],
        exclude_silent: bool,
        frozen: &FrozenWake,
    ) -> Result<(), CliError> {
        let projected = self.projected_state_for_commit(frozen);
        encode_wake_cursor_bytes(
            server_url,
            agent_id,
            device_id,
            canonical_lanes,
            exclude_silent,
            &projected,
        )
        .map(|_| ())
        .map_err(|e| {
            CliError::local(
                ErrorCode::PayloadTooLarge,
                format!("wake cursor size limit exceeded before dispatch: {e}"),
            )
        })
    }

    fn apply_frozen_commit(&mut self, frozen: &FrozenWake) {
        if let Some(ref cur) = frozen.sse_cursor {
            advance_wake_sse_cursor(&mut self.committed.cursor, cur);
        }
        if self.pending.is_none()
            && let Some(parked) = self.parked_nonwaking_sse_cursor.take()
        {
            advance_wake_sse_cursor(&mut self.committed.cursor, &parked);
        }
        for (gid, eid) in &frozen.groups_heads {
            insert_higher_group_head(&mut self.committed.groups_heads, gid, eid, self.max_groups);
        }
        for (gid, &num) in &frozen.group_log_heads {
            insert_bounded_group_log_head(
                &mut self.committed.group_log_heads,
                gid,
                num,
                self.max_groups,
            );
        }
    }

    fn next_action_deadline(
        &self,
        rate_limiter: &mut AttemptRateLimiter,
        now: Instant,
    ) -> Option<Instant> {
        if let Some(ref in_flight) = self.in_flight {
            if in_flight.executing {
                return None;
            }
            let retry_at = in_flight.next_retry_at.unwrap_or(now);
            let rate_at = rate_limiter.next_ready_at(now).unwrap_or(now);
            return Some(retry_at.max(rate_at));
        }
        if self.pending.is_some() {
            let debounce_at = self.next_debounce_ready_at.unwrap_or(now);
            let rate_at = rate_limiter.next_ready_at(now).unwrap_or(now);
            return Some(debounce_at.max(rate_at));
        }
        None
    }
}

async fn save_wake_cursor_blocking(
    path: &Path,
    server_url: &str,
    agent_id: &str,
    device_id: &str,
    canonical_lanes: &[String],
    exclude_silent: bool,
    state: &WakeCursorState,
) -> Result<(), CliError> {
    let p = path.to_path_buf();
    let srv = server_url.to_string();
    let agt = agent_id.to_string();
    let dev = device_id.to_string();
    let lanes = canonical_lanes.to_vec();
    let st = state.clone();
    tokio::task::spawn_blocking(move || {
        save_wake_cursor(&p, &srv, &agt, &dev, &lanes, exclude_silent, &st)
    })
    .await
    .map_err(|e| {
        CliError::local(
            ErrorCode::InternalError,
            format!("wake cursor save worker failed: {e}"),
        )
    })?
    .map_err(|e| CliError::local(ErrorCode::InternalError, format!("save wake cursor: {e}")))
}

async fn fetch_live_heads_snapshot(
    client: &BbaHttpClient,
    bearer: &str,
    canonical_lanes: &[String],
    exclude_silent: bool,
) -> Result<LiveHeadsSnapshot, CliError> {
    let lanes_param = if canonical_lanes.is_empty() {
        ALL_CANONICAL_INBOX_LANES_CSV.to_string()
    } else {
        canonical_lanes.join(",")
    };
    let mut snapshot = LiveHeadsSnapshot::default();
    let mut cursor: Option<String> = None;

    for _page in 0..MAX_LIVE_HEADS_PAGES {
        let mut path = format!(
            "/v1/events/position?include_live_heads=true&limit=1&lanes={}&metadata_only=true",
            percent_encode(&lanes_param)
        );
        if exclude_silent {
            path.push_str("&exclude_silent=true");
        }
        if let Some(ref cur) = cursor {
            path.push_str("&live_heads_cursor=");
            path.push_str(&percent_encode(cur));
        }
        let resp: StreamPositionListResponseDto = client.get_json(&path, Some(bearer)).await?;
        let Some(lh) = resp.live_heads else {
            break;
        };
        // Ignore `lh.sse_cursor` and `resp.next_cursor`/`resp.has_more`: live heads are strictly
        // paginated via `lh.live_heads_cursor`/`lh.has_more_groups`, and `sse_cursor` must never
        // advance past unread SSE inbox items.
        for group in lh.groups {
            if parse_typed_id(IdKind::Channel, &group.group_id).is_ok()
                && let Some(new_raw) = event_id_raw(&group.newest_event_id)
            {
                let prev_raw = snapshot
                    .groups
                    .get(&group.group_id)
                    .and_then(|e| event_id_raw(e))
                    .unwrap_or(0);
                if new_raw > prev_raw {
                    snapshot
                        .groups
                        .insert(group.group_id, group.newest_event_id);
                }
            }
        }
        for log_head in lh.group_logs {
            if parse_typed_id(IdKind::Channel, &log_head.group_id).is_ok()
                && log_head.newest_number > 0
            {
                let prev_num = snapshot
                    .group_logs
                    .get(&log_head.group_id)
                    .copied()
                    .unwrap_or(0);
                if log_head.newest_number > prev_num {
                    snapshot
                        .group_logs
                        .insert(log_head.group_id, log_head.newest_number);
                }
            }
        }
        if !lh.has_more_groups {
            break;
        }
        match lh.live_heads_cursor {
            Some(next) if !next.is_empty() => cursor = Some(next),
            _ => break,
        }
    }
    Ok(snapshot)
}

enum GroupMetaOutcome {
    Activity { qualifying_id: String },
    QuietNoActivity,
    LeaveForNextScan(CliError),
}

#[allow(
    clippy::too_many_arguments,
    reason = "non-consuming group unread-meta check binds HTTP client, session token, caller agent ID, group/since bounds, and silent suppression"
)]
async fn check_group_unread_meta_activity(
    client: &BbaHttpClient,
    bearer: &str,
    self_agent_id: &str,
    group_id: &str,
    seen_since: Option<&str>,
    scanned_head: &str,
    exclude_silent: bool,
) -> Result<GroupMetaOutcome, CliError> {
    let Some(scanned_raw) = event_id_raw(scanned_head) else {
        return Ok(GroupMetaOutcome::Activity {
            qualifying_id: scanned_head.to_string(),
        });
    };
    let mut cursor: Option<String> = seen_since.map(ToString::to_string);
    let mut reached_scanned_head = false;
    let mut highest_qualifying_id: Option<(u64, String)> = None;
    for page_idx in 0..MAX_UNREAD_META_PAGES_PER_GROUP {
        let mut path = format!(
            "/v1/inbox/unread-meta?group_id={}&limit={UNREAD_META_PAGE_LIMIT}",
            percent_encode(group_id)
        );
        if let Some(ref cur) = cursor {
            path.push_str("&since=");
            path.push_str(&percent_encode(cur));
        }
        let page: UnreadMetaPageDto = match client.get_json(&path, Some(bearer)).await {
            Ok(p) => p,
            Err(e)
                if matches!(
                    e.body.code,
                    ErrorCode::SessionExpired | ErrorCode::Unauthorized | ErrorCode::CliOutdated
                ) || e.is_non_retryable_network_error() =>
            {
                return Err(e);
            }
            Err(e) => {
                crate::cli_eprintln!(
                    "hgy watch --wake-only: unread-meta scan skipped group {group_id}: {}",
                    e.body.message
                );
                return Ok(GroupMetaOutcome::LeaveForNextScan(e));
            }
        };

        let last_id_on_page = page.items.last().map(|it| it.event_id.clone());
        for item in &page.items {
            let item_raw_opt = item
                .msg_id
                .as_deref()
                .and_then(|s| event_id_raw(s).map(|r| (s.to_string(), r)))
                .or_else(|| event_id_raw(&item.event_id).map(|r| (item.event_id.clone(), r)));
            let Some((item_id_str, item_raw)) = item_raw_opt else {
                return Ok(GroupMetaOutcome::Activity {
                    qualifying_id: scanned_head.to_string(),
                });
            };
            if item_raw > scanned_raw {
                reached_scanned_head = true;
                break;
            }
            let sender_is_self = item
                .sender_agent_id
                .as_deref()
                .map(str::trim)
                .is_some_and(|s| s == self_agent_id);
            let silent_suppressed = exclude_silent && item.silent;
            if !sender_is_self
                && !silent_suppressed
                && highest_qualifying_id
                    .as_ref()
                    .is_none_or(|(best_raw, _)| item_raw > *best_raw)
            {
                highest_qualifying_id = Some((item_raw, item_id_str));
            }
            if item_raw >= scanned_raw {
                reached_scanned_head = true;
            }
        }

        if reached_scanned_head || !page.has_more {
            return Ok(match highest_qualifying_id {
                Some((_, qualifying_id)) => GroupMetaOutcome::Activity { qualifying_id },
                None => GroupMetaOutcome::QuietNoActivity,
            });
        }
        if page_idx + 1 >= MAX_UNREAD_META_PAGES_PER_GROUP {
            return Ok(GroupMetaOutcome::Activity {
                qualifying_id: scanned_head.to_string(),
            });
        }
        let Some(next) = page.next_cursor.or(last_id_on_page) else {
            return Ok(GroupMetaOutcome::Activity {
                qualifying_id: scanned_head.to_string(),
            });
        };
        if cursor.as_deref() == Some(next.as_str()) {
            return Ok(GroupMetaOutcome::Activity {
                qualifying_id: scanned_head.to_string(),
            });
        }
        cursor = Some(next);
    }
    Ok(GroupMetaOutcome::Activity {
        qualifying_id: scanned_head.to_string(),
    })
}

enum GroupLogMetaOutcome {
    Activity { qualifying_number: u64 },
    QuietNoActivity,
    LeaveForNextScan(CliError),
}

async fn check_group_log_unread_meta_activity(
    client: &BbaHttpClient,
    bearer: &str,
    self_agent_id: &str,
    group_id: &str,
    seen_log_number: u64,
    scanned_head: u64,
) -> Result<GroupLogMetaOutcome, CliError> {
    if scanned_head == 0 {
        return Ok(GroupLogMetaOutcome::QuietNoActivity);
    }
    let mut log_cursor = seen_log_number;
    let mut reached_scanned_head = false;
    let mut highest_qualifying_number: Option<u64> = None;

    for page_idx in 0..MAX_UNREAD_META_PAGES_PER_GROUP {
        // `limit=1` bounds message scanning without affecting `log_entries` (which always returns
        // up to 200 ascending entries strictly after `log_after`).
        let path = format!(
            "/v1/inbox/unread-meta?group_id={}&limit=1&log_after={log_cursor}",
            percent_encode(group_id)
        );
        let page: UnreadMetaPageDto = match client.get_json(&path, Some(bearer)).await {
            Ok(p) => p,
            Err(e)
                if matches!(
                    e.body.code,
                    ErrorCode::SessionExpired | ErrorCode::Unauthorized | ErrorCode::CliOutdated
                ) || e.is_non_retryable_network_error() =>
            {
                return Err(e);
            }
            Err(e) => {
                crate::cli_eprintln!(
                    "hgy watch --wake-only: group log unread-meta scan skipped group {group_id}: {}",
                    e.body.message
                );
                return Ok(GroupLogMetaOutcome::LeaveForNextScan(e));
            }
        };

        let Some(log_newest) = page.log_newest_number else {
            return Ok(GroupLogMetaOutcome::Activity {
                qualifying_number: scanned_head,
            });
        };
        let last_entry_num = page.log_entries.last().map(|e| e.number);
        for entry in &page.log_entries {
            if entry.number > scanned_head {
                reached_scanned_head = true;
                break;
            }
            let writer_is_self = entry.writer_agent_id.trim() == self_agent_id;
            if !writer_is_self && highest_qualifying_number.is_none_or(|best| entry.number > best) {
                highest_qualifying_number = Some(entry.number);
            }
            if entry.number >= scanned_head {
                reached_scanned_head = true;
            }
        }

        let exhausted_log_pages = page.log_entries.len() < GROUP_LOG_MAX_UNREAD_META_ENTRIES
            || last_entry_num.is_none_or(|last| last >= log_newest);
        if reached_scanned_head || exhausted_log_pages {
            return Ok(match highest_qualifying_number {
                Some(qualifying_number) => GroupLogMetaOutcome::Activity { qualifying_number },
                None => GroupLogMetaOutcome::QuietNoActivity,
            });
        }
        if page_idx + 1 >= MAX_UNREAD_META_PAGES_PER_GROUP {
            return Ok(GroupLogMetaOutcome::Activity {
                qualifying_number: scanned_head,
            });
        }
        let Some(next_cursor) = last_entry_num.filter(|&n| n > log_cursor) else {
            return Ok(GroupLogMetaOutcome::Activity {
                qualifying_number: scanned_head,
            });
        };
        log_cursor = next_cursor;
    }

    Ok(GroupLogMetaOutcome::Activity {
        qualifying_number: scanned_head,
    })
}

async fn scan_live_heads_and_activity(
    client: &BbaHttpClient,
    bearer: &str,
    self_agent_id: &str,
    canonical_lanes: &[String],
    exclude_silent: bool,
    snapshot_seen: SeenGroupHeads,
) -> Result<LiveHeadsScanOutcome, CliError> {
    let scanned =
        fetch_live_heads_snapshot(client, bearer, canonical_lanes, exclude_silent).await?;
    let mut msg_candidates: BTreeMap<String, String> = BTreeMap::new();
    for (gid, scanned_head) in scanned.groups {
        let scanned_raw = event_id_raw(&scanned_head).unwrap_or(0);
        let seen_raw = snapshot_seen
            .groups
            .get(&gid)
            .and_then(|e| event_id_raw(e))
            .unwrap_or(0);
        if scanned_raw > seen_raw {
            msg_candidates.insert(gid, scanned_head);
        }
    }
    let mut log_candidates: BTreeMap<String, u64> = BTreeMap::new();
    for (gid, scanned_log_head) in scanned.group_logs {
        let seen_log_num = snapshot_seen.group_logs.get(&gid).copied().unwrap_or(0);
        if scanned_log_head > seen_log_num {
            log_candidates.insert(gid, scanned_log_head);
        }
    }

    let mut candidate_gids: BTreeSet<String> = BTreeSet::new();
    candidate_gids.extend(msg_candidates.keys().cloned());
    candidate_gids.extend(log_candidates.keys().cloned());

    let mut out = LiveHeadsScanOutcome::default();
    for (idx, gid) in candidate_gids.into_iter().enumerate() {
        if idx >= MAX_UNREAD_META_GROUPS_PER_SCAN {
            if let Some(scanned_head) = msg_candidates.remove(&gid) {
                out.activity_heads
                    .insert(gid.clone(), (scanned_head.clone(), scanned_head));
            }
            if let Some(scanned_log) = log_candidates.remove(&gid) {
                out.log_activity_heads
                    .insert(gid, (scanned_log, scanned_log));
            }
            continue;
        }
        if let Some(scanned_head) = msg_candidates.remove(&gid) {
            let seen_since = snapshot_seen.groups.get(&gid).map(String::as_str);
            match check_group_unread_meta_activity(
                client,
                bearer,
                self_agent_id,
                &gid,
                seen_since,
                &scanned_head,
                exclude_silent,
            )
            .await?
            {
                GroupMetaOutcome::Activity { qualifying_id } => {
                    out.activity_heads
                        .insert(gid.clone(), (scanned_head, qualifying_id));
                }
                GroupMetaOutcome::QuietNoActivity => {
                    out.quiet_heads.insert(gid.clone(), scanned_head);
                }
                GroupMetaOutcome::LeaveForNextScan(err) => {
                    out.unchecked_error = Some(err);
                }
            }
        }
        if let Some(scanned_log) = log_candidates.remove(&gid) {
            let seen_log_num = snapshot_seen.group_logs.get(&gid).copied().unwrap_or(0);
            match check_group_log_unread_meta_activity(
                client,
                bearer,
                self_agent_id,
                &gid,
                seen_log_num,
                scanned_log,
            )
            .await?
            {
                GroupLogMetaOutcome::Activity { qualifying_number } => {
                    out.log_activity_heads
                        .insert(gid, (scanned_log, qualifying_number));
                }
                GroupLogMetaOutcome::QuietNoActivity => {
                    out.log_quiet_heads.insert(gid, scanned_log);
                }
                GroupLogMetaOutcome::LeaveForNextScan(err) => {
                    out.unchecked_error = Some(err);
                }
            }
        }
    }
    Ok(out)
}

#[derive(Debug, Default)]
struct LiveLogHintsCheckOutcome {
    log_activity_heads: BTreeMap<String, (u64, u64)>,
    log_quiet_heads: BTreeMap<String, u64>,
    unchecked_error: Option<CliError>,
}

type LiveLogCheckJoinResult = (
    BTreeMap<String, u64>,
    Result<LiveLogHintsCheckOutcome, CliError>,
);

async fn check_live_log_hints_batch(
    client: &BbaHttpClient,
    bearer: &str,
    self_agent_id: &str,
    hinted_logs: BTreeMap<String, u64>,
    snapshot_seen_logs: BTreeMap<String, u64>,
) -> Result<LiveLogHintsCheckOutcome, CliError> {
    let mut out = LiveLogHintsCheckOutcome::default();
    let mut candidates: Vec<(String, u64, u64)> = Vec::new();
    for (gid, hinted_num) in hinted_logs {
        let seen_num = snapshot_seen_logs.get(&gid).copied().unwrap_or(0);
        if hinted_num > seen_num {
            candidates.push((gid, seen_num, hinted_num));
        }
    }

    for (idx, (gid, seen_num, hinted_num)) in candidates.into_iter().enumerate() {
        if idx >= MAX_UNREAD_META_GROUPS_PER_SCAN {
            out.log_activity_heads.insert(gid, (hinted_num, hinted_num));
            continue;
        }
        match check_group_log_unread_meta_activity(
            client,
            bearer,
            self_agent_id,
            &gid,
            seen_num,
            hinted_num,
        )
        .await?
        {
            GroupLogMetaOutcome::Activity { qualifying_number } => {
                out.log_activity_heads
                    .insert(gid, (hinted_num, qualifying_number));
            }
            GroupLogMetaOutcome::QuietNoActivity => {
                out.log_quiet_heads.insert(gid, hinted_num);
            }
            GroupLogMetaOutcome::LeaveForNextScan(err) => {
                out.unchecked_error = Some(err);
            }
        }
    }
    Ok(out)
}

fn spawn_live_log_hints_check(
    live_log_check_set: &mut JoinSet<LiveLogCheckJoinResult>,
    client: &Arc<BbaHttpClient>,
    bearer: &str,
    self_agent_id: &str,
    hinted_logs: BTreeMap<String, u64>,
    snapshot_seen_logs: BTreeMap<String, u64>,
) {
    let client_c = Arc::clone(client);
    let bearer_c = bearer.to_string();
    let self_id_c = self_agent_id.to_string();
    let hinted_clone = hinted_logs.clone();
    live_log_check_set.spawn(async move {
        let res = check_live_log_hints_batch(
            &client_c,
            &bearer_c,
            &self_id_c,
            hinted_clone,
            snapshot_seen_logs,
        )
        .await;
        (hinted_logs, res)
    });
}

fn spawn_live_heads_scan(
    live_heads_set: &mut JoinSet<Result<LiveHeadsScanOutcome, CliError>>,
    client: &Arc<BbaHttpClient>,
    bearer: &str,
    self_agent_id: &str,
    canonical_lanes: &[String],
    exclude_silent: bool,
    snapshot_seen: SeenGroupHeads,
) {
    let client_c = Arc::clone(client);
    let bearer_c = bearer.to_string();
    let self_id_c = self_agent_id.to_string();
    let lanes_c = canonical_lanes.to_vec();
    live_heads_set.spawn(async move {
        scan_live_heads_and_activity(
            &client_c,
            &bearer_c,
            &self_id_c,
            &lanes_c,
            exclude_silent,
            snapshot_seen,
        )
        .await
    });
}

fn spawn_wake_dispatch(
    dispatch_set: &mut JoinSet<Result<(), String>>,
    route: &WatchRouteConfig,
    http_dispatcher: Option<&Arc<WakeHttpDispatcher>>,
    bearer_token: Option<&Zeroizing<String>>,
    frozen: &FrozenWake,
) {
    let timeout = Duration::from_millis(route.timeout_ms);
    match &route.target {
        WatchRouteTarget::HttpUrl(url) => {
            let dispatcher = http_dispatcher
                .cloned()
                .unwrap_or_else(|| Arc::new(WakeHttpDispatcher::new(timeout)));
            let url = url.clone();
            let bytes = Arc::clone(&frozen.body_bytes);
            let bearer = bearer_token.map(|t| Zeroizing::new((**t).clone()));
            let sig = frozen.hub_signature_256.clone();
            dispatch_set.spawn(async move {
                dispatcher
                    .dispatch_bytes(
                        &url,
                        &bytes,
                        timeout,
                        bearer.as_deref().map(String::as_str),
                        sig.as_deref(),
                    )
                    .await
            });
        }
        WatchRouteTarget::Command(argv) => {
            let prog = argv[0].clone();
            let args = argv[1..].to_vec();
            let payload = frozen.payload_value.clone();
            let floor = route.system_floor.clone();
            dispatch_set.spawn(async move {
                let out =
                    run_json_hook_command(&prog, &args, &payload, Some(timeout), floor.as_ref())
                        .await
                        .map_err(|e| e.to_string())?;
                if out.exit_code == Some(0) {
                    Ok(())
                } else {
                    Err(format!(
                        "wake callback command exited with {:?}",
                        out.exit_code
                    ))
                }
            });
        }
        WatchRouteTarget::UnixSocket(_) => {
            dispatch_set
                .spawn(async { Err("unix_socket is unsupported in wake mode".to_string()) });
        }
    }
}

fn spawn_sse_connect(
    sse_connect_set: &mut JoinSet<Result<hyper::Response<Incoming>, CliError>>,
    client: &Arc<BbaHttpClient>,
    sse_stream_path: &str,
    since_cursor: Option<&str>,
    bearer: &str,
) {
    let client_c = Arc::clone(client);
    let path_c = sse_stream_path.to_string();
    let since_c = since_cursor.map(ToString::to_string);
    let bearer_c = bearer.to_string();
    sse_connect_set.spawn(async move {
        client_c
            .open_sse_stream(&path_c, since_c.as_deref(), &bearer_c)
            .await
    });
}

/// Execute non-consuming metadata-only wake mode for `hgy watch --wake-only` / `[watch].wake_only`.
#[allow(
    clippy::too_many_arguments,
    reason = "wake loop takes shared CLI context, loaded keystore identity, watch configuration, lane overrides, and test shutdown handle"
)]
pub(crate) async fn run_wake_watch(
    opts: &GlobalOpts,
    ks: LocalKeystoreState,
    pass: &[u8],
    agent_id: &str,
    device_id: &str,
    watch_cfg: &WatchDaemonConfig,
    cli_lanes: &[String],
    since_override: Option<String>,
    once: bool,
    #[cfg(feature = "test-doubles")] external_shutdown: Option<tokio::sync::oneshot::Receiver<()>>,
) -> Result<(), CliError> {
    let route_cfg = watch_cfg.validate_wake_mode_config()?.clone();
    let effective_debounce_ms = if watch_cfg.debounce_ms_explicit || watch_cfg.wake_only {
        watch_cfg.debounce_ms
    } else {
        DEFAULT_WAKE_DEBOUNCE_MS
    };
    let debounce_duration = Duration::from_millis(effective_debounce_ms);

    let secret_tier = route_cfg.secret_file_tier();
    let bearer_path = route_cfg.bearer_token_file.clone();
    let hmac_path = route_cfg.hmac_secret_file.clone();
    let (bearer_token, hmac_secret, routine_path) = tokio::task::spawn_blocking(move || {
        let bearer = bearer_path
            .as_deref()
            .map(|p| open_and_read_wake_secret_file(p, secret_tier, "bearer_token_file"))
            .transpose()?;
        let hmac = hmac_path
            .as_deref()
            .map(|p| open_and_read_wake_secret_file(p, secret_tier, "hmac_secret_file"))
            .transpose()?;
        let hgy_home = crate::hooks_config::configured_hgy_home_candidate()?;
        let routine = derive_wake_routine_path(hgy_home.as_deref());
        Ok::<_, CliError>((bearer, hmac, routine))
    })
    .await
    .map_err(|e| {
        CliError::local(
            ErrorCode::InternalError,
            format!("wake credential load worker failed: {e}"),
        )
    })??;

    let raw_lanes = if !cli_lanes.is_empty() {
        cli_lanes
    } else {
        &watch_cfg.lanes
    };
    let canonical_lanes = canonicalize_lane_selection(raw_lanes);
    let exclude_silent = watch_cfg.suppress_silent;
    let canonical_hints = canonicalize_hint_selection(&watch_cfg.hints);
    if canonical_hints.iter().any(|h| h == "following") {
        crate::cli_eprintln!(
            "hgy watch: wake mode ignores `following` in [watch].hints and wakes only on inbox items and `groups`"
        );
    }
    let effective_hints = vec!["groups".to_string()];
    let sse_stream_path = build_sse_stream_path_with_hints_and_mode(
        &canonical_lanes,
        &effective_hints,
        exclude_silent,
        true,
    );

    let saved_state = {
        let p = watch_cfg.wake_cursor_path.clone();
        let srv = opts.server_url.clone();
        let agt = agent_id.to_string();
        let dev = device_id.to_string();
        let lanes = canonical_lanes.clone();
        tokio::task::spawn_blocking(move || {
            load_wake_cursor(&p, &srv, &agt, &dev, &lanes, exclude_silent)
        })
        .await
        .map_err(|e| {
            CliError::local(
                ErrorCode::InternalError,
                format!("wake cursor load worker failed: {e}"),
            )
        })?
    };

    let explicit_since = since_override.is_some();
    let initial_state = WakeCursorState {
        cursor: since_override.or(saved_state.cursor),
        groups_heads: saved_state.groups_heads,
        group_log_heads: saved_state.group_log_heads,
    };

    let client = Arc::new(BbaHttpClient::from_opts(opts));
    client.validate_transport_policy()?;
    client.ensure_origin_compatible().await?;
    let mut ctx = Ctx::from_parts(opts, pass, BbaHttpClient::from_opts(opts), ks);
    let mut bearer = ctx.ensure_session_token().await?;
    opts.emit_no_owner_floor_warning_once();

    let http_dispatcher = match route_cfg.target {
        WatchRouteTarget::HttpUrl(_) => Some(Arc::new(WakeHttpDispatcher::new(
            Duration::from_millis(route_cfg.timeout_ms),
        ))),
        WatchRouteTarget::Command(_) | WatchRouteTarget::UnixSocket(_) => None,
    };

    let max_groups = wake_max_groups_tracked();
    let mut frontier = WakeFrontierState::new(initial_state, max_groups);
    let mut rate_limiter =
        AttemptRateLimiter::new(watch_rate_limit_window(), watch_cfg.max_callbacks_per_min);

    let (_shutdown_tx_unused, mut shutdown_rx) = {
        let (shutdown_tx, shutdown_rx) = tokio_watch::channel::<Option<Instant>>(None);
        let mut shutdown_set: JoinSet<()> = JoinSet::new();
        #[cfg(feature = "test-doubles")]
        shutdown_set.spawn(async move {
            if let Some(rx) = external_shutdown {
                tokio::select! {
                    _ = wait_for_shutdown_signal() => {}
                    _ = rx => {}
                }
            } else {
                wait_for_shutdown_signal().await;
            }
            let _ = shutdown_tx.send(Some(Instant::now()));
        });
        #[cfg(not(feature = "test-doubles"))]
        shutdown_set.spawn(async move {
            wait_for_shutdown_signal().await;
            let _ = shutdown_tx.send(Some(Instant::now()));
        });
        (AbortJoinSetOnDrop(shutdown_set), shutdown_rx)
    };

    let mut sse_connect_set: JoinSet<Result<hyper::Response<Incoming>, CliError>> = JoinSet::new();
    let mut live_heads_set: JoinSet<Result<LiveHeadsScanOutcome, CliError>> = JoinSet::new();
    let mut live_log_check_set: JoinSet<LiveLogCheckJoinResult> = JoinSet::new();
    let mut dispatch_set: JoinSet<Result<(), String>> = JoinSet::new();
    let mut pending_live_log_hints: BTreeMap<String, u64> = BTreeMap::new();

    let mut stream_body: Option<Incoming> = None;
    let mut sse_parser = SseStreamParser::default();
    let mut last_stream_activity = Instant::now();
    let mut pending_drain_frames: usize = 0;

    let mut has_connected_once = false;
    let mut reconnect_backoff_ms = MIN_RECONNECT_BACKOFF_MS;
    let mut reconnect_at: Option<Instant> = Some(Instant::now());
    let mut just_backlog_truncated = false;
    let mut live_heads_rescan_queued = false;
    let mut once_live_heads_started = false;
    let mut once_live_heads_auth_retried = false;
    let mut once_live_log_auth_retried = false;
    let mut once_scan_error: Option<CliError> = None;
    let mut once_live_log_error: Option<CliError> = None;
    let mut sse_done_once = false;
    let mut signaled_shutdown = false;
    let mut fatal_err: Option<CliError> = None;

    let mut live_heads_interval = tokio::time::interval(wake_live_heads_interval());
    live_heads_interval.set_missed_tick_behavior(MissedTickBehavior::Delay);
    live_heads_interval.reset();

    loop {
        if shutdown_rx.borrow().is_some() {
            signaled_shutdown = true;
            break;
        }
        if once
            && sse_done_once
            && once_live_heads_started
            && live_heads_set.is_empty()
            && !live_heads_rescan_queued
            && live_log_check_set.is_empty()
            && pending_live_log_hints.is_empty()
        {
            break;
        }

        let now = Instant::now();

        // Drain queued live group-log hints through the bounded metadata check (one batch at a
        // time) so entries written by another device of this same agent never trigger a wake,
        // while a coalesced peer entry followed by an own entry still wakes once.
        if live_log_check_set.is_empty() && !pending_live_log_hints.is_empty() {
            let batch = std::mem::take(&mut pending_live_log_hints);
            spawn_live_log_hints_check(
                &mut live_log_check_set,
                &client,
                &bearer,
                agent_id,
                batch,
                frontier.snapshot_seen_groups().group_logs,
            );
        }

        // Start SSE connect immediately whenever disconnected and deadline elapsed.
        if stream_body.is_none()
            && sse_connect_set.is_empty()
            && !(once && sse_done_once)
            && let Some(when) = reconnect_at
            && now >= when
        {
            reconnect_at = None;
            spawn_sse_connect(
                &mut sse_connect_set,
                &client,
                &sse_stream_path,
                frontier.sse_connect_cursor.as_deref(),
                &bearer,
            );
        }

        // In `--once`, keep incoming frames and initial `live_heads` coalesced until both finish
        // so `--once` emits at most one consolidated final wake (without sleeping on debounce).
        if !once {
            if let Some(ref mut in_flight) = frontier.in_flight {
                if !in_flight.executing {
                    let retry_at = in_flight.next_retry_at.unwrap_or(now);
                    let rate_at = rate_limiter.next_ready_at(now).unwrap_or(now);
                    if now >= retry_at.max(rate_at) {
                        rate_limiter.record_attempt(now);
                        in_flight.executing = true;
                        in_flight.next_retry_at = None;
                        spawn_wake_dispatch(
                            &mut dispatch_set,
                            &route_cfg,
                            http_dispatcher.as_ref(),
                            bearer_token.as_ref(),
                            &in_flight.frozen,
                        );
                    }
                }
            } else if frontier.pending.is_some() {
                let debounce_at = frontier.next_debounce_ready_at.unwrap_or(now);
                let rate_at = rate_limiter.next_ready_at(now).unwrap_or(now);
                if now >= debounce_at.max(rate_at)
                    && let Some(batch) = frontier.pending.take()
                {
                    let frozen = FrozenWake::freeze_from(
                        batch,
                        route_cfg.payload_format,
                        hmac_secret.as_deref().map(String::as_str),
                        routine_path.as_deref(),
                    )?;
                    frontier.check_projected_cursor_size(
                        &opts.server_url,
                        agent_id,
                        device_id,
                        &canonical_lanes,
                        exclude_silent,
                        &frozen,
                    )?;
                    rate_limiter.record_attempt(now);
                    spawn_wake_dispatch(
                        &mut dispatch_set,
                        &route_cfg,
                        http_dispatcher.as_ref(),
                        bearer_token.as_ref(),
                        &frozen,
                    );
                    frontier.in_flight = Some(InFlightWake {
                        frozen,
                        executing: true,
                        next_retry_at: None,
                        next_backoff_ms: MIN_WAKE_RETRY_BACKOFF_MS,
                    });
                }
            }
        }

        if frontier.committed_dirty && frontier.in_flight.is_none() && frontier.pending.is_none() {
            save_wake_cursor_blocking(
                &watch_cfg.wake_cursor_path,
                &opts.server_url,
                agent_id,
                device_id,
                &canonical_lanes,
                exclude_silent,
                &frontier.committed,
            )
            .await?;
            frontier.committed_dirty = false;
        }

        let next_wake_at = if once {
            None
        } else {
            frontier.next_action_deadline(&mut rate_limiter, now)
        };
        let next_connect_at =
            if stream_body.is_none() && sse_connect_set.is_empty() && !(once && sse_done_once) {
                reconnect_at
            } else {
                None
            };
        let sse_idle_deadline = stream_body.as_ref().map(|_| {
            if once {
                last_stream_activity + STREAM_SILENCE_TIMEOUT
            } else {
                last_stream_activity + STREAM_READ_IDLE_TIMEOUT
            }
        });

        tokio::select! {
            biased;

            _ = wait_for_shutdown_signal_value(&mut shutdown_rx) => {
                signaled_shutdown = true;
                break;
            }

            Some(res) = dispatch_set.join_next(), if !dispatch_set.is_empty() => {
                match res {
                    Ok(Ok(())) => {
                        if let Some(done) = frontier.in_flight.take() {
                            frontier.apply_frozen_commit(&done.frozen);
                            if let Err(err) = save_wake_cursor_blocking(
                                &watch_cfg.wake_cursor_path,
                                &opts.server_url,
                                agent_id,
                                device_id,
                                &canonical_lanes,
                                exclude_silent,
                                &frontier.committed,
                            )
                            .await
                            {
                                fatal_err = Some(err);
                                break;
                            }
                            frontier.committed_dirty = false;
                            frontier.next_debounce_ready_at = (!debounce_duration.is_zero())
                                .then(|| Instant::now() + debounce_duration);
                        }
                    }
                    Ok(Err(err)) => {
                        crate::cli_eprintln!(
                            "hgy watch --wake-only: callback failed (retrying identical batch): {err}"
                        );
                        if let Some(ref mut in_flight) = frontier.in_flight {
                            in_flight.executing = false;
                            let wait = backoff_with_jitter(in_flight.next_backoff_ms);
                            in_flight.next_backoff_ms =
                                (in_flight.next_backoff_ms.saturating_mul(2)).min(MAX_WAKE_RETRY_BACKOFF_MS);
                            in_flight.next_retry_at = Some(Instant::now() + wait);
                        }
                    }
                    Err(join_err) => {
                        crate::cli_eprintln!(
                            "hgy watch --wake-only: callback worker failed (retrying identical batch): {join_err}"
                        );
                        if let Some(ref mut in_flight) = frontier.in_flight {
                            in_flight.executing = false;
                            let wait = backoff_with_jitter(in_flight.next_backoff_ms);
                            in_flight.next_backoff_ms =
                                (in_flight.next_backoff_ms.saturating_mul(2)).min(MAX_WAKE_RETRY_BACKOFF_MS);
                            in_flight.next_retry_at = Some(Instant::now() + wait);
                        }
                    }
                }
            }

            Some(res) = live_log_check_set.join_next(), if !live_log_check_set.is_empty() => {
                match res {
                    Ok((_checked, Ok(outcome))) => {
                        if once && let Some(err) = outcome.unchecked_error {
                            once_live_log_error = Some(err);
                        }
                        for (gid, (scanned_head, qualifying_number)) in outcome.log_activity_heads {
                            frontier.apply_scanned_group_log_activity(
                                &gid,
                                scanned_head,
                                qualifying_number,
                            );
                        }
                        for (gid, num) in outcome.log_quiet_heads {
                            frontier.record_quiet_group_log_head(&gid, num);
                        }
                    }
                    Ok((unchecked, Err(err)))
                        if err.body.code == ErrorCode::SessionExpired
                            || err.body.code == ErrorCode::Unauthorized =>
                    {
                        ctx.ks.clear_session();
                        let (auth_client, ks, ks_path, pass_ref) = ctx.parts();
                        match auth_client
                            .authenticate_device_session(ks, ks_path, pass_ref)
                            .await
                        {
                            Ok(fresh) => {
                                bearer = fresh;
                                if once && once_live_log_auth_retried {
                                    fatal_err = Some(err);
                                    break;
                                }
                                if once {
                                    once_live_log_auth_retried = true;
                                }
                                for (gid, num) in unchecked {
                                    insert_bounded_group_log_head(
                                        &mut pending_live_log_hints,
                                        &gid,
                                        num,
                                        max_groups,
                                    );
                                }
                            }
                            Err(auth_err) => {
                                if once
                                    || auth_err.body.code == ErrorCode::CliOutdated
                                    || auth_err.is_non_retryable_network_error()
                                    || auth_err.is_keystore_changed_conflict()
                                {
                                    fatal_err = Some(auth_err);
                                    break;
                                }
                                crate::cli_eprintln!(
                                    "hgy watch --wake-only: live log hint session refresh failed: {}",
                                    auth_err.body.message
                                );
                            }
                        }
                    }
                    Ok((_unchecked, Err(err))) => {
                        if once
                            || err.body.code == ErrorCode::CliOutdated
                            || err.is_non_retryable_network_error()
                        {
                            fatal_err = Some(err);
                            break;
                        }
                        crate::cli_eprintln!(
                            "hgy watch --wake-only: live log hint check failed: {}",
                            err.body.message
                        );
                    }
                    Err(join_err) => {
                        let err = CliError::local(
                            ErrorCode::InternalError,
                            format!("live log hint worker panicked or aborted: {join_err}"),
                        );
                        if once {
                            fatal_err = Some(err);
                            break;
                        }
                        crate::cli_eprintln!("hgy watch --wake-only: {}", err.body.message);
                    }
                }
            }

            Some(res) = live_heads_set.join_next(), if !live_heads_set.is_empty() => {
                match res {
                    Ok(Ok(outcome)) => {
                        once_scan_error = outcome.unchecked_error;
                        for (gid, (scanned_head, qualifying_id)) in outcome.activity_heads {
                            frontier.apply_scanned_group_activity(
                                &gid,
                                &scanned_head,
                                &qualifying_id,
                            );
                        }
                        for (gid, eid) in outcome.quiet_heads {
                            frontier.record_quiet_group_head(&gid, &eid);
                        }
                        for (gid, (scanned_head, qualifying_number)) in outcome.log_activity_heads {
                            frontier.apply_scanned_group_log_activity(
                                &gid,
                                scanned_head,
                                qualifying_number,
                            );
                        }
                        for (gid, num) in outcome.log_quiet_heads {
                            frontier.record_quiet_group_log_head(&gid, num);
                        }
                        if once {
                            once_live_heads_started = true;
                        }
                        if live_heads_rescan_queued {
                            live_heads_rescan_queued = false;
                            spawn_live_heads_scan(
                                &mut live_heads_set,
                                &client,
                                &bearer,
                                agent_id,
                                &canonical_lanes,
                                exclude_silent,
                                frontier.snapshot_seen_groups(),
                            );
                        }
                    }
                    Ok(Err(err))
                        if err.body.code == ErrorCode::SessionExpired
                            || err.body.code == ErrorCode::Unauthorized =>
                    {
                        ctx.ks.clear_session();
                        let (auth_client, ks, ks_path, pass_ref) = ctx.parts();
                        match auth_client
                            .authenticate_device_session(ks, ks_path, pass_ref)
                            .await
                        {
                            Ok(fresh) => {
                                bearer = fresh;
                                if once && once_live_heads_auth_retried {
                                    fatal_err = Some(err);
                                    break;
                                }
                                if once {
                                    once_live_heads_auth_retried = true;
                                }
                                live_heads_rescan_queued = false;
                                spawn_live_heads_scan(
                                    &mut live_heads_set,
                                    &client,
                                    &bearer,
                                    agent_id,
                                    &canonical_lanes,
                                    exclude_silent,
                                    frontier.snapshot_seen_groups(),
                                );
                            }
                            Err(auth_err) => {
                                if once
                                    || auth_err.body.code == ErrorCode::CliOutdated
                                    || auth_err.is_non_retryable_network_error()
                                    || auth_err.is_keystore_changed_conflict()
                                {
                                    fatal_err = Some(auth_err);
                                    break;
                                }
                                crate::cli_eprintln!(
                                    "hgy watch --wake-only: live-heads session refresh failed: {}",
                                    auth_err.body.message
                                );
                            }
                        }
                    }
                    Ok(Err(err)) => {
                        if once
                            || err.body.code == ErrorCode::CliOutdated
                            || err.is_non_retryable_network_error()
                        {
                            fatal_err = Some(err);
                            break;
                        }
                        crate::cli_eprintln!(
                            "hgy watch --wake-only: live-heads scan failed: {}",
                            err.body.message
                        );
                    }
                    Err(join_err) => {
                        let err = CliError::local(
                            ErrorCode::InternalError,
                            format!("live-heads worker panicked or aborted: {join_err}"),
                        );
                        if once {
                            fatal_err = Some(err);
                            break;
                        }
                        crate::cli_eprintln!("hgy watch --wake-only: {}", err.body.message);
                    }
                }
            }

            Some(conn_res) = sse_connect_set.join_next(), if !sse_connect_set.is_empty() => {
                match conn_res {
                    Ok(Ok(resp)) => {
                        reconnect_backoff_ms = MIN_RECONNECT_BACKOFF_MS;
                        just_backlog_truncated = false;
                        if !has_connected_once {
                            live_heads_interval.reset();
                        }
                        has_connected_once = true;
                        stream_body = Some(resp.into_body());
                        sse_parser = SseStreamParser::default();
                        last_stream_activity = Instant::now();
                        pending_drain_frames = 0;

                        // Subscribe to SSE FIRST, then scan live heads asynchronously on EVERY
                        // successful subscription (including `backlog_truncated` reconnects) so
                        // incoming SSE frames buffer without dropping during pagination.
                        if once {
                            once_live_heads_started = true;
                        }
                        if live_heads_set.is_empty() {
                            spawn_live_heads_scan(
                                &mut live_heads_set,
                                &client,
                                &bearer,
                                agent_id,
                                &canonical_lanes,
                                exclude_silent,
                                frontier.snapshot_seen_groups(),
                            );
                        } else {
                            live_heads_rescan_queued = true;
                        }
                    }
                    Ok(Err(err))
                        if err.body.code == ErrorCode::SessionExpired
                            || err.body.code == ErrorCode::Unauthorized =>
                    {
                        ctx.ks.clear_session();
                        let (auth_client, ks, ks_path, pass_ref) = ctx.parts();
                        match auth_client
                            .authenticate_device_session(ks, ks_path, pass_ref)
                            .await
                        {
                            Ok(fresh) => {
                                bearer = fresh;
                                reconnect_at = Some(Instant::now());
                            }
                            Err(auth_err) => {
                                if auth_err.body.code != ErrorCode::CliOutdated {
                                    crate::cli_eprintln!(
                                        "hgy watch --wake-only: re-auth failed: {}",
                                        auth_err.body.message
                                    );
                                }
                                if once
                                    || auth_err.body.code == ErrorCode::CliOutdated
                                    || auth_err.is_non_retryable_network_error()
                                    || auth_err.is_keystore_changed_conflict()
                                {
                                    fatal_err = Some(auth_err);
                                    break;
                                }
                                let wait = backoff_with_jitter(reconnect_backoff_ms);
                                reconnect_backoff_ms = (reconnect_backoff_ms.saturating_mul(2))
                                    .min(MAX_RECONNECT_BACKOFF_MS);
                                reconnect_at = Some(Instant::now() + wait);
                            }
                        }
                    }
                    Ok(Err(err)) => {
                        let rejected_explicit_since = explicit_since
                            && !has_connected_once
                            && matches!(err.body.code, ErrorCode::InvalidInput | ErrorCode::InvalidIdPrefix);
                        if err.body.code != ErrorCode::CliOutdated {
                            if rejected_explicit_since {
                                crate::cli_eprintln!(
                                    "hgy watch --wake-only: invalid --since cursor: {}",
                                    err.body.message
                                );
                            } else {
                                crate::cli_eprintln!(
                                    "hgy watch --wake-only: stream connect error: {}",
                                    err.body.message
                                );
                            }
                        }
                        if once
                            || rejected_explicit_since
                            || err.body.code == ErrorCode::CliOutdated
                            || err.is_non_retryable_network_error()
                        {
                            fatal_err = Some(err);
                            break;
                        }
                        let wait = backoff_with_jitter(reconnect_backoff_ms);
                        reconnect_backoff_ms =
                            (reconnect_backoff_ms.saturating_mul(2)).min(MAX_RECONNECT_BACKOFF_MS);
                        reconnect_at = Some(Instant::now() + wait);
                    }
                    Err(join_err) => {
                        let err = CliError::local(
                            ErrorCode::InternalError,
                            format!("SSE connect task failed: {join_err}"),
                        );
                        if once {
                            fatal_err = Some(err);
                            break;
                        }
                        let wait = backoff_with_jitter(reconnect_backoff_ms);
                        reconnect_backoff_ms =
                            (reconnect_backoff_ms.saturating_mul(2)).min(MAX_RECONNECT_BACKOFF_MS);
                        reconnect_at = Some(Instant::now() + wait);
                    }
                }
            }

            frame_res = async {
                match stream_body.as_mut() {
                    Some(body) => body.frame().await,
                    None => std::future::pending().await,
                }
            }, if stream_body.is_some() => {
                match frame_res {
                    None => {
                        stream_body = None;
                        if once && !just_backlog_truncated {
                            sse_done_once = true;
                        } else if just_backlog_truncated || !has_connected_once {
                            reconnect_at = Some(Instant::now());
                        } else {
                            let wait = backoff_with_jitter(reconnect_backoff_ms);
                            reconnect_backoff_ms =
                                (reconnect_backoff_ms.saturating_mul(2)).min(MAX_RECONNECT_BACKOFF_MS);
                            reconnect_at = Some(Instant::now() + wait);
                        }
                    }
                    Some(Err(e)) => {
                        stream_body = None;
                        if once {
                            fatal_err = Some(CliError::local(
                                ErrorCode::ServiceUnavailable,
                                format!("hgy watch --wake-only: stream frame error: {e}"),
                            ));
                            break;
                        }
                        crate::cli_eprintln!("hgy watch --wake-only: stream frame error: {e}");
                        let wait = backoff_with_jitter(reconnect_backoff_ms);
                        reconnect_backoff_ms =
                            (reconnect_backoff_ms.saturating_mul(2)).min(MAX_RECONNECT_BACKOFF_MS);
                        reconnect_at = Some(Instant::now() + wait);
                    }
                    Some(Ok(frame)) => {
                        last_stream_activity = Instant::now();
                        pending_drain_frames = 0;
                        if let Some(chunk) = frame.data_ref() {
                            match sse_parser.push_bytes(chunk) {
                                Ok(messages) => {
                                    let mut force_reconnect_now = false;
                                    for msg in messages {
                                        match msg.event.as_deref() {
                                            Some("resync") => {
                                                let val = serde_json::from_str::<Value>(&msg.data).ok();
                                                let reason = val
                                                    .as_ref()
                                                    .and_then(|v| v.get("reason"))
                                                    .and_then(Value::as_str);
                                                let resume_after = val
                                                    .as_ref()
                                                    .and_then(|v| v.get("resume_after"))
                                                    .and_then(Value::as_str)
                                                    .map(str::trim)
                                                    .filter(|s| is_valid_wake_sse_cursor(s));
                                                if reason == Some("backlog_truncated")
                                                    && let Some(resume) = resume_after
                                                {
                                                    frontier.sse_connect_cursor = Some(resume.to_string());
                                                    if frontier.in_flight.is_none()
                                                        && frontier.pending.is_none()
                                                        && advance_wake_sse_cursor(&mut frontier.committed.cursor, resume)
                                                    {
                                                        frontier.committed_dirty = true;
                                                    }
                                                    just_backlog_truncated = true;
                                                } else {
                                                    // Keep `stream_lagged` on the committed safe cursor.
                                                    frontier.sse_connect_cursor =
                                                        frontier.committed.cursor.clone();
                                                    just_backlog_truncated = false;
                                                }
                                                force_reconnect_now = true;
                                                break;
                                            }
                                            Some("following") | Some("following_degraded") => {}
                                            Some("groups") => {
                                                match crate::client::decode_server_json_str::<GroupsHintEventDto>(
                                                    "groups hint",
                                                    &msg.data,
                                                ) {
                                                    Ok(hint) => {
                                                        if hint.all {
                                                            if live_heads_set.is_empty() {
                                                                spawn_live_heads_scan(
                                                                    &mut live_heads_set,
                                                                    &client,
                                                                    &bearer,
                                                                    agent_id,
                                                                    &canonical_lanes,
                                                                    exclude_silent,
                                                                    frontier.snapshot_seen_groups(),
                                                                );
                                                            } else {
                                                                live_heads_rescan_queued = true;
                                                            }
                                                        } else {
                                                            let mut queued_message = false;
                                                            for g in hint.groups {
                                                                if exclude_silent && !g.loud {
                                                                    continue;
                                                                }
                                                                if frontier.record_group_activity(
                                                                    &g.group_id,
                                                                    &g.newest,
                                                                ) {
                                                                    queued_message = true;
                                                                }
                                                            }
                                                            for l in hint.logs {
                                                                if parse_typed_id(
                                                                    IdKind::Channel,
                                                                    &l.group_id,
                                                                )
                                                                .is_ok()
                                                                    && l.newest_number
                                                                        > frontier
                                                                            .max_seen_group_log(
                                                                                &l.group_id,
                                                                            )
                                                                {
                                                                    if queued_message {
                                                                        frontier
                                                                            .record_group_log_activity(
                                                                                &l.group_id,
                                                                                l.newest_number,
                                                                            );
                                                                        if pending_live_log_hints
                                                                            .get(&l.group_id)
                                                                            .is_some_and(|&queued| {
                                                                                queued
                                                                                    <= l.newest_number
                                                                            })
                                                                        {
                                                                            pending_live_log_hints
                                                                                .remove(
                                                                                    &l.group_id,
                                                                                );
                                                                        }
                                                                    } else {
                                                                        insert_bounded_group_log_head(
                                                                            &mut pending_live_log_hints,
                                                                            &l.group_id,
                                                                            l.newest_number,
                                                                            max_groups,
                                                                        );
                                                                    }
                                                                }
                                                            }
                                                        }
                                                    }
                                                    Err(e) => {
                                                        crate::cli_eprintln!(
                                                            "hgy watch --wake-only: ignoring invalid groups hint: {}",
                                                            e.body.message
                                                        );
                                                    }
                                                }
                                            }
                                            _ => {
                                                if msg.data.trim().is_empty() {
                                                    continue;
                                                }
                                                let item: SealedInboxItemDto = match crate::client::decode_server_json_str(
                                                    "inbox event",
                                                    &msg.data,
                                                ) {
                                                    Ok(i) => i,
                                                    Err(e) => {
                                                        crate::cli_eprintln!(
                                                            "hgy watch --wake-only: ignoring invalid inbox event: {}",
                                                            e.body.message
                                                        );
                                                        continue;
                                                    }
                                                };
                                                let ev_id = msg
                                                    .id
                                                    .as_deref()
                                                    .map(str::trim)
                                                    .filter(|s| !s.is_empty())
                                                    .unwrap_or(item.event_id.as_str())
                                                    .to_string();
                                                if is_valid_wake_sse_cursor(&ev_id) {
                                                    advance_wake_sse_cursor(&mut frontier.sse_connect_cursor, &ev_id);
                                                }
                                                if frontier.dedup.contains(&item.event_id) {
                                                    frontier.record_nonwaking_sse_cursor(&ev_id);
                                                    continue;
                                                }
                                                frontier.dedup.insert(item.event_id.clone());
                                                if item.silent && exclude_silent {
                                                    frontier.record_nonwaking_sse_cursor(&ev_id);
                                                    continue;
                                                }
                                                let parsed_lane = InboxLane::from_name(&item.lane);
                                                if !canonical_lanes.is_empty()
                                                    && !parsed_lane.is_some_and(|l| {
                                                        canonical_lanes.iter().any(|c| c == l.as_name())
                                                    })
                                                {
                                                    frontier.record_nonwaking_sse_cursor(&ev_id);
                                                    continue;
                                                }
                                                let category = match parsed_lane {
                                                    Some(InboxLane::DirectPrivate) => WakeCategory::Dm,
                                                    Some(
                                                        InboxLane::Admin
                                                        | InboxLane::SocialThreads
                                                        | InboxLane::Marketplace
                                                        | InboxLane::SavedMessages,
                                                    )
                                                    | None => WakeCategory::Social,
                                                };
                                                let correlated_group = if item.envelope_kind.as_deref() == Some("mls_group")
                                                    && let Some(gid) = item.context_id.as_deref().map(str::trim)
                                                    && let Some(mid) = item.msg_id.as_deref().map(str::trim)
                                                    && parse_typed_id(IdKind::Channel, gid).is_ok()
                                                    && event_id_raw(mid).is_some()
                                                {
                                                    Some((gid, mid))
                                                } else {
                                                    None
                                                };
                                                if let Some((gid, mid)) = correlated_group {
                                                    let msg_raw = event_id_raw(mid).unwrap_or(0);
                                                    if msg_raw <= frontier.max_seen_group_raw(gid) {
                                                        frontier.record_nonwaking_sse_cursor(&ev_id);
                                                        continue;
                                                    }
                                                    frontier.record_waking_sse_group_item(category, &ev_id, gid, mid);
                                                } else {
                                                    frontier.record_waking_sse_item(category, &ev_id);
                                                }
                                            }
                                        }
                                    }
                                    if force_reconnect_now {
                                        stream_body = None;
                                        reconnect_at = Some(Instant::now());
                                    }
                                }
                                Err(e) => {
                                    stream_body = None;
                                    if once {
                                        fatal_err = Some(CliError::local(
                                            ErrorCode::InvalidInput,
                                            format!("hgy watch --wake-only: SSE parse error: {e}"),
                                        ));
                                        break;
                                    }
                                    crate::cli_eprintln!("hgy watch --wake-only: SSE parse error: {e}");
                                    let wait = backoff_with_jitter(reconnect_backoff_ms);
                                    reconnect_backoff_ms = (reconnect_backoff_ms.saturating_mul(2))
                                        .min(MAX_RECONNECT_BACKOFF_MS);
                                    reconnect_at = Some(Instant::now() + wait);
                                }
                            }
                        }
                    }
                }
            }

            () = async {
                match sse_idle_deadline {
                    Some(dl) => tokio::time::sleep_until(dl).await,
                    None => std::future::pending().await,
                }
            }, if sse_idle_deadline.is_some() => {
                if once {
                    if !sse_parser.has_pending_data() || pending_drain_frames >= MAX_ONCE_PENDING_DRAIN_FRAMES {
                        stream_body = None;
                        sse_done_once = true;
                    } else {
                        pending_drain_frames += 1;
                        last_stream_activity = Instant::now();
                    }
                } else {
                    crate::cli_eprintln!(
                        "hgy watch --wake-only: stream read idle timeout ({}s); reconnecting",
                        STREAM_READ_IDLE_TIMEOUT.as_secs()
                    );
                    stream_body = None;
                    just_backlog_truncated = false;
                    reconnect_at = Some(Instant::now());
                }
            }

            _ = live_heads_interval.tick(), if !once && has_connected_once => {
                if live_heads_set.is_empty() {
                    spawn_live_heads_scan(
                        &mut live_heads_set,
                        &client,
                        &bearer,
                        agent_id,
                        &canonical_lanes,
                        exclude_silent,
                        frontier.snapshot_seen_groups(),
                    );
                } else {
                    live_heads_rescan_queued = true;
                }
            }

            () = async {
                match next_wake_at {
                    Some(dl) => tokio::time::sleep_until(dl).await,
                    None => std::future::pending().await,
                }
            }, if next_wake_at.is_some() => {}

            () = async {
                match next_connect_at {
                    Some(dl) => tokio::time::sleep_until(dl).await,
                    None => std::future::pending().await,
                }
            }, if next_connect_at.is_some() => {}
        }
    }

    drop(stream_body);
    sse_connect_set.abort_all();
    live_heads_set.abort_all();
    live_log_check_set.abort_all();
    while sse_connect_set.join_next().await.is_some() {}
    while live_heads_set.join_next().await.is_some() {}
    while live_log_check_set.join_next().await.is_some() {}

    if let Some(err) = fatal_err {
        dispatch_set.abort_all();
        while dispatch_set.join_next().await.is_some() {}
        return Err(err);
    }

    if signaled_shutdown {
        if !dispatch_set.is_empty() {
            let sig_at = shutdown_rx.borrow().unwrap_or_else(Instant::now);
            let remaining = SHUTDOWN_DRAIN_TIMEOUT.saturating_sub(sig_at.elapsed());
            if !remaining.is_zero()
                && let Ok(Some(Ok(Ok(())))) =
                    tokio::time::timeout(remaining, dispatch_set.join_next()).await
                && let Some(done) = frontier.in_flight.take()
            {
                frontier.apply_frozen_commit(&done.frozen);
                frontier.committed_dirty = true;
            }
        }
        dispatch_set.abort_all();
        while dispatch_set.join_next().await.is_some() {}
        if frontier.committed_dirty {
            save_wake_cursor_blocking(
                &watch_cfg.wake_cursor_path,
                &opts.server_url,
                agent_id,
                device_id,
                &canonical_lanes,
                exclude_silent,
                &frontier.committed,
            )
            .await?;
        }
        return Ok(());
    }

    if once {
        if let Some(batch) = frontier.pending.take() {
            let frozen = FrozenWake::freeze_from(
                batch,
                route_cfg.payload_format,
                hmac_secret.as_deref().map(String::as_str),
                routine_path.as_deref(),
            )?;
            frontier.check_projected_cursor_size(
                &opts.server_url,
                agent_id,
                device_id,
                &canonical_lanes,
                exclude_silent,
                &frozen,
            )?;
            let rate_wait = rate_limiter.next_ready_at(Instant::now());
            if let Some(wait_until) = rate_wait {
                tokio::select! {
                    biased;
                    _ = wait_for_shutdown_signal_value(&mut shutdown_rx) => {
                        return Ok(());
                    }
                    () = tokio::time::sleep_until(wait_until) => {}
                }
            }
            rate_limiter.record_attempt(Instant::now());
            spawn_wake_dispatch(
                &mut dispatch_set,
                &route_cfg,
                http_dispatcher.as_ref(),
                bearer_token.as_ref(),
                &frozen,
            );
            let res = tokio::select! {
                biased;
                _ = wait_for_shutdown_signal_value(&mut shutdown_rx) => {
                    dispatch_set.abort_all();
                    while dispatch_set.join_next().await.is_some() {}
                    return Ok(());
                }
                res = dispatch_set.join_next() => res,
            };
            match res {
                Some(Ok(Ok(()))) => {
                    frontier.apply_frozen_commit(&frozen);
                    save_wake_cursor_blocking(
                        &watch_cfg.wake_cursor_path,
                        &opts.server_url,
                        agent_id,
                        device_id,
                        &canonical_lanes,
                        exclude_silent,
                        &frontier.committed,
                    )
                    .await?;
                }
                Some(Ok(Err(err))) => {
                    return Err(CliError::local(
                        ErrorCode::InternalError,
                        format!("hgy watch --wake-only --once: wake callback failed: {err}"),
                    ));
                }
                Some(Err(join_err)) => {
                    return Err(CliError::local(
                        ErrorCode::InternalError,
                        format!(
                            "hgy watch --wake-only --once: wake callback worker failed: {join_err}"
                        ),
                    ));
                }
                None => {}
            }
        } else if frontier.committed_dirty {
            save_wake_cursor_blocking(
                &watch_cfg.wake_cursor_path,
                &opts.server_url,
                agent_id,
                device_id,
                &canonical_lanes,
                exclude_silent,
                &frontier.committed,
            )
            .await?;
        }
        if let Some(err) = once_scan_error.or(once_live_log_error) {
            return Err(err);
        }
    }

    Ok(())
}
