//! Cross-event callback burst coalescer per hook target for `hgy watch` and
//! `hgy inbox --run-hooks` (`[watch].coalesce_ms`).
//!
//! When `[watch].coalesce_ms == 0` (the default), callers keep the existing per-event
//! `debounce_ms` spacing path unchanged. When `coalesce_ms > 0`, events routed to the same
//! canonical [`WatchRouteTarget`] (`command`, `http_url`, or `unix_socket`) — across distinct
//! event names (`on_dm_message`, `on_group_message`, `on_following_post`, `on_mention`, etc.) —
//! are collected into a single bounded burst bucket and delivered in **one** callback invocation
//! while preserving per-event cursor barriers, disappearing-message expiry checks, and per-event
//! DLQ persistence on failure.

use crate::hooks_config::{WatchRouteConfig, WatchRouteTarget};
use crate::hooks_runtime::dispatch_watch_route;
use crate::watch_hints::watch_rate_limit_window;
use serde_json::{Map, Value};
use std::collections::{BTreeSet, HashMap, HashSet, VecDeque};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};
use tokio::sync::{OwnedSemaphorePermit, Semaphore, mpsc, oneshot, watch as tokio_watch};
use tokio::task::JoinSet;

/// Maximum events folded into a single coalesced callback burst before flushing immediately.
pub(crate) const MAX_COALESCED_EVENTS_PER_BURST: usize = 64;

/// Maximum serialized payload size folded into one multi-event coalesced burst (`256 KiB`)
/// before flushing earlier items so memory and callback payloads stay strictly bounded.
pub(crate) const MAX_COALESCED_PAYLOAD_BYTES: usize = 256 * 1024;

const MAX_CANCELLED_PAGE_GROUPS: usize = 4_096;

/// Outcome delivered back to each caller awaiting a coalesced burst member.
#[derive(Debug, Clone)]
pub(crate) enum CoalesceDispatchOutcome {
    /// Callback executed once for the burst and returned `Ok(())` or `Err(err)`.
    Dispatched(Result<(), String>),
    /// Rolling `max_callbacks_per_min` cap was full when the burst flushed (or an earlier item
    /// on the same poll page hit the cap first).
    RateLimited,
    /// Item's pre-dispatch expiry guard reported the disappearing message expired before send.
    SkippedExpired,
    /// Bounded shutdown cancelled the queued or waiting burst before a callback started.
    ShutdownCancelled,
}

/// One routed event submitted to [`WatchCoalescerHandle`].
pub(crate) struct CoalesceSubmit {
    pub(crate) route_name: String,
    pub(crate) event_id: String,
    pub(crate) route_cfg: WatchRouteConfig,
    pub(crate) payload: Value,
    pub(crate) expiry_check: Option<Box<dyn Fn() -> bool + Send>>,
    pub(crate) page_group_id: Option<u64>,
}

struct CoalescedItem {
    route_name: String,
    event_id: String,
    payload: Value,
    expiry_check: Option<Box<dyn Fn() -> bool + Send>>,
    page_group_id: Option<u64>,
    reply: oneshot::Sender<CoalesceDispatchOutcome>,
}

impl CoalescedItem {
    fn is_vanishable(&self) -> bool {
        self.expiry_check.is_some() || self.page_group_id.is_some()
    }

    fn is_expired(&self) -> bool {
        self.expiry_check.as_ref().is_some_and(|check| check())
    }
}

struct OpenBurst {
    route_cfg: WatchRouteConfig,
    items: Vec<CoalescedItem>,
    flush_at: Instant,
}

struct ReadyBurst {
    route_cfg: WatchRouteConfig,
    items: Vec<CoalescedItem>,
}

enum CoalescerCmd {
    Submit {
        item: Box<CoalesceSubmit>,
        reply: oneshot::Sender<CoalesceDispatchOutcome>,
    },
    FlushAll(oneshot::Sender<()>),
    CancelPageGroup {
        page_group_id: u64,
        ack: oneshot::Sender<()>,
    },
    BeginBoundedShutdown(oneshot::Sender<()>),
    CutoffNow(oneshot::Sender<()>),
}

/// Lock-free handle to the single-owner cross-event coalescer task.
#[derive(Clone)]
pub(crate) struct WatchCoalescerHandle {
    tx: mpsc::Sender<CoalescerCmd>,
    next_page_id: Arc<AtomicU64>,
}

impl WatchCoalescerHandle {
    /// Allocate a unique non-zero poll-page identifier for [`CoalesceSubmit::page_group_id`].
    pub(crate) fn allocate_page_group_id(&self) -> u64 {
        self.next_page_id.fetch_add(1, Ordering::Relaxed)
    }

    /// Enqueue one routed event for cross-event coalescing by its canonical [`WatchRouteTarget`].
    /// Returns a receiver that resolves once the coalesced callback completes (or is rate-limited,
    /// skipped as expired, or cancelled by bounded shutdown).
    pub(crate) async fn submit(
        &self,
        item: CoalesceSubmit,
    ) -> oneshot::Receiver<CoalesceDispatchOutcome> {
        let (reply_tx, reply_rx) = oneshot::channel();
        if self
            .tx
            .send(CoalescerCmd::Submit {
                item: Box::new(item),
                reply: reply_tx,
            })
            .await
            .is_err()
        {
            let (err_tx, err_rx) = oneshot::channel();
            let _ = err_tx.send(CoalesceDispatchOutcome::ShutdownCancelled);
            return err_rx;
        }
        reply_rx
    }

    /// Immediately close every open burst bucket onto its ready queue without waiting for
    /// `coalesce_ms` to expire. Debounce spacing, rate limits, and concurrency caps still apply.
    pub(crate) async fn flush_all(&self) {
        let (ack_tx, ack_rx) = oneshot::channel();
        if self.tx.send(CoalescerCmd::FlushAll(ack_tx)).await.is_ok() {
            let _ = ack_rx.await;
        }
    }

    /// Mark `page_group_id` cancelled and resolve every still-queued member of that poll page as
    /// [`CoalesceDispatchOutcome::RateLimited`] without cancelling unrelated events sharing a burst.
    pub(crate) async fn cancel_page_group(&self, page_group_id: u64) {
        let (ack_tx, ack_rx) = oneshot::channel();
        if self
            .tx
            .send(CoalescerCmd::CancelPageGroup {
                page_group_id,
                ack: ack_tx,
            })
            .await
            .is_ok()
        {
            let _ = ack_rx.await;
        }
    }

    /// Begin bounded shutdown: immediately cancel all open, ready, and permit-waiting bursts with
    /// [`CoalesceDispatchOutcome::ShutdownCancelled`] while letting already-started in-flight
    /// callbacks finish within the caller's drain budget.
    pub(crate) async fn begin_bounded_shutdown(&self) {
        let (ack_tx, ack_rx) = oneshot::channel();
        if self
            .tx
            .send(CoalescerCmd::BeginBoundedShutdown(ack_tx))
            .await
            .is_ok()
        {
            let _ = ack_rx.await;
        }
    }

    /// Abort any remaining in-flight callbacks after the bounded shutdown drain timeout expires so
    /// zero callbacks remain running when the caller takes DLQ ownership.
    pub(crate) async fn cutoff_now(&self) {
        let (ack_tx, ack_rx) = oneshot::channel();
        if self.tx.send(CoalescerCmd::CutoffNow(ack_tx)).await.is_ok() {
            let _ = ack_rx.await;
        }
    }
}

struct BoundedByteCounter {
    bytes: usize,
    limit: usize,
    exceeded: bool,
}

impl BoundedByteCounter {
    const fn new(limit: usize) -> Self {
        Self {
            bytes: 0,
            limit,
            exceeded: false,
        }
    }
}

impl std::io::Write for BoundedByteCounter {
    fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
        let next = self.bytes.saturating_add(data.len());
        if next > self.limit {
            self.bytes = next;
            self.exceeded = true;
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "coalesced payload exceeds byte limit",
            ));
        }
        self.bytes = next;
        Ok(data.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

fn serialized_fits_within(val: &Value, limit: usize) -> bool {
    let mut counter = BoundedByteCounter::new(limit);
    serde_json::to_writer(&mut counter, val).is_ok() && !counter.exceeded
}

fn merge_route_cfg(dst: &mut WatchRouteConfig, src: &WatchRouteConfig) {
    dst.timeout_ms = dst.timeout_ms.max(src.timeout_ms);
    dst.system_floor_loaded |= src.system_floor_loaded;
    if dst.system_floor.is_none() {
        dst.system_floor = src.system_floor.clone();
    }
}

fn item_ref(item: &CoalescedItem) -> (&str, &str, &Value) {
    (
        item.route_name.as_str(),
        item.event_id.as_str(),
        &item.payload,
    )
}

fn candidate_fits_coalesced_limit(
    existing: &[CoalescedItem],
    new_route: &str,
    new_event_id: &str,
    new_payload: &Value,
) -> bool {
    let mut refs: Vec<(&str, &str, &Value)> = Vec::with_capacity(existing.len() + 1);
    let mut vanishable_prefix: Vec<bool> = Vec::with_capacity(existing.len() + 1);
    for item in existing {
        refs.push(item_ref(item));
        vanishable_prefix.push(item.is_vanishable());
    }
    refs.push((new_route, new_event_id, new_payload));
    vanishable_prefix.push(false);

    // Every item in `existing` before index `p` could expire or be cancelled before dispatch,
    // promoting `refs[p]` to primary top-level fields alongside any surviving follower. Verify
    // the full serialized multi-event payload fits <= MAX_COALESCED_PAYLOAD_BYTES under every
    // reachable primary `p` with at least two items remaining.
    for p in 0..refs.len().saturating_sub(1) {
        let payload = build_coalesced_payload(&refs[p..]);
        if !serialized_fits_within(&payload, MAX_COALESCED_PAYLOAD_BYTES) {
            return false;
        }
        if !vanishable_prefix[p] {
            break;
        }
    }
    true
}

/// Build the callback payload sent for a flushed burst of `live` non-expired items.
///
/// - A single-item burst sends that item's exact payload unchanged (zero schema overhead).
/// - A multi-item burst preserves the first item's top-level fields and adds `coalesced: true`,
///   `coalesced_count`, sorted unique `coalesced_routes`, ordered `coalesced_event_ids`, and the
///   full ordered `coalesced_events` array so both wake-only scripts and batch-aware hooks work.
pub(crate) fn build_coalesced_payload(items: &[(&str, &str, &Value)]) -> Value {
    debug_assert!(!items.is_empty());
    if items.len() == 1 {
        return items[0].2.clone();
    }
    let mut routes_set: BTreeSet<&str> = BTreeSet::new();
    let mut event_ids: Vec<Value> = Vec::with_capacity(items.len());
    let mut events: Vec<Value> = Vec::with_capacity(items.len());
    for &(route_name, event_id, payload) in items {
        routes_set.insert(route_name);
        event_ids.push(Value::String(event_id.to_string()));
        events.push(payload.clone());
    }
    let routes: Vec<Value> = routes_set
        .into_iter()
        .map(|r| Value::String(r.to_string()))
        .collect();
    let mut obj = match items[0].2.clone() {
        Value::Object(map) => map,
        other => {
            let mut m = Map::new();
            m.insert("primary_event".to_string(), other);
            m
        }
    };
    obj.insert("coalesced".to_string(), Value::Bool(true));
    obj.insert("coalesced_count".to_string(), Value::from(items.len()));
    obj.insert("coalesced_routes".to_string(), Value::Array(routes));
    obj.insert("coalesced_event_ids".to_string(), Value::Array(event_ids));
    obj.insert("coalesced_events".to_string(), Value::Array(events));
    Value::Object(obj)
}

struct CoalescerState {
    coalesce_window: Duration,
    debounce_window: Duration,
    rate_window: Duration,
    max_callbacks_per_min: usize,
    open: HashMap<WatchRouteTarget, OpenBurst>,
    ready: HashMap<WatchRouteTarget, VecDeque<ReadyBurst>>,
    waiting_permit: HashSet<WatchRouteTarget>,
    last_dispatch_started_at: HashMap<WatchRouteTarget, Instant>,
    recent_window: VecDeque<Instant>,
    cancelled_page_groups: HashSet<u64>,
    cancelled_page_order: VecDeque<u64>,
    sem: Arc<Semaphore>,
    permit_waiters: JoinSet<(WatchRouteTarget, Option<OwnedSemaphorePermit>)>,
    in_flight: JoinSet<()>,
    draining_shutdown: bool,
    cutoff_stopped: bool,
}

impl CoalescerState {
    fn is_idle(&self) -> bool {
        self.open.is_empty()
            && self.ready.is_empty()
            && self.waiting_permit.is_empty()
            && self.permit_waiters.is_empty()
            && self.in_flight.is_empty()
    }

    fn prune_recent_window(&mut self, now: Instant) {
        while self
            .recent_window
            .front()
            .is_some_and(|t| now.duration_since(*t) >= self.rate_window)
        {
            self.recent_window.pop_front();
        }
    }

    fn record_cancelled_page_id(&mut self, pid: u64) -> bool {
        if !self.cancelled_page_groups.insert(pid) {
            return false;
        }
        self.cancelled_page_order.push_back(pid);
        while self.cancelled_page_order.len() > MAX_CANCELLED_PAGE_GROUPS {
            if let Some(oldest) = self.cancelled_page_order.pop_front() {
                self.cancelled_page_groups.remove(&oldest);
            }
        }
        true
    }

    fn mark_and_purge_page_group(&mut self, pid: u64) {
        let _ = self.record_cancelled_page_id(pid);
        let open_targets: Vec<WatchRouteTarget> = self.open.keys().cloned().collect();
        for target in open_targets {
            if let Some(mut burst) = self.open.remove(&target) {
                let mut kept = Vec::with_capacity(burst.items.len());
                for item in burst.items {
                    if item.page_group_id == Some(pid) {
                        let _ = item.reply.send(CoalesceDispatchOutcome::RateLimited);
                    } else if !item.reply.is_closed() {
                        kept.push(item);
                    }
                }
                if !kept.is_empty() {
                    burst.items = kept;
                    self.open.insert(target, burst);
                }
            }
        }

        let ready_targets: Vec<WatchRouteTarget> = self.ready.keys().cloned().collect();
        for target in ready_targets {
            if let Some(queue) = self.ready.get_mut(&target) {
                let old = std::mem::take(queue);
                for mut burst in old {
                    let mut kept = Vec::with_capacity(burst.items.len());
                    for item in burst.items {
                        if item.page_group_id == Some(pid) {
                            let _ = item.reply.send(CoalesceDispatchOutcome::RateLimited);
                        } else if !item.reply.is_closed() {
                            kept.push(item);
                        }
                    }
                    if !kept.is_empty() {
                        burst.items = kept;
                        queue.push_back(burst);
                    }
                }
            }
        }
        self.ready.retain(|_, q| !q.is_empty());
    }

    fn cancel_all_pending_shutdown(&mut self) {
        for (_, burst) in self.open.drain() {
            for item in burst.items {
                let _ = item.reply.send(CoalesceDispatchOutcome::ShutdownCancelled);
            }
        }
        for (_, mut queue) in self.ready.drain() {
            while let Some(burst) = queue.pop_front() {
                for item in burst.items {
                    let _ = item.reply.send(CoalesceDispatchOutcome::ShutdownCancelled);
                }
            }
        }
    }

    async fn enter_bounded_shutdown(&mut self) {
        self.draining_shutdown = true;
        self.permit_waiters.abort_all();
        while self.permit_waiters.join_next().await.is_some() {}
        self.waiting_permit.clear();
        self.cancel_all_pending_shutdown();
    }

    async fn cutoff_shutdown(&mut self) {
        self.cutoff_stopped = true;
        self.enter_bounded_shutdown().await;
        self.in_flight.abort_all();
        while self.in_flight.join_next().await.is_some() {}
    }

    fn move_open_to_ready(&mut self, target: &WatchRouteTarget) {
        if let Some(burst) = self.open.remove(target) {
            self.ready
                .entry(target.clone())
                .or_default()
                .push_back(ReadyBurst {
                    route_cfg: burst.route_cfg,
                    items: burst.items,
                });
        }
    }

    fn partition_survivors(&mut self, items: Vec<CoalescedItem>) -> Vec<CoalescedItem> {
        let mut survivors = Vec::with_capacity(items.len());
        for item in items {
            if item.reply.is_closed() {
                continue;
            }
            if let Some(pid) = item.page_group_id
                && self.cancelled_page_groups.contains(&pid)
            {
                let _ = item.reply.send(CoalesceDispatchOutcome::RateLimited);
                continue;
            }
            if item.is_expired() {
                let _ = item.reply.send(CoalesceDispatchOutcome::SkippedExpired);
                continue;
            }
            survivors.push(item);
        }
        survivors
    }

    fn reject_rate_limited(&mut self, items: Vec<CoalescedItem>) {
        let mut pids: Vec<u64> = Vec::new();
        for item in items {
            if item.reply.is_closed() {
                continue;
            }
            if let Some(pid) = item.page_group_id {
                pids.push(pid);
            }
            let _ = item.reply.send(CoalesceDispatchOutcome::RateLimited);
        }
        for pid in pids {
            self.mark_and_purge_page_group(pid);
        }
    }

    fn next_eligible_at(&self, target: &WatchRouteTarget, now: Instant) -> Instant {
        if self.debounce_window.is_zero() {
            return now;
        }
        self.last_dispatch_started_at
            .get(target)
            .map_or(now, |prev| *prev + self.debounce_window)
    }

    fn next_wakeup(&self) -> Option<Instant> {
        let open_min = self.open.values().map(|b| b.flush_at).min();
        let ready_min =
            if self.draining_shutdown || self.cutoff_stopped || self.debounce_window.is_zero() {
                None
            } else {
                self.ready
                    .keys()
                    .filter(|t| !self.waiting_permit.contains(*t))
                    .filter_map(|t| {
                        self.last_dispatch_started_at
                            .get(t)
                            .map(|prev| *prev + self.debounce_window)
                    })
                    .min()
            };
        match (open_min, ready_min) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (Some(a), None) | (None, Some(a)) => Some(a),
            (None, None) => None,
        }
    }

    fn pump_ready(&mut self, now: Instant) {
        if self.draining_shutdown || self.cutoff_stopped {
            self.cancel_all_pending_shutdown();
            return;
        }
        let targets: Vec<WatchRouteTarget> = self.ready.keys().cloned().collect();
        for target in targets {
            if self.waiting_permit.contains(&target) {
                continue;
            }
            let eligible_at = self.next_eligible_at(&target, now);
            if eligible_at > now {
                continue;
            }
            loop {
                let Some(burst) = self.ready.get_mut(&target).and_then(VecDeque::pop_front) else {
                    break;
                };
                let survivors = self.partition_survivors(burst.items);
                if survivors.is_empty() {
                    continue;
                }
                self.prune_recent_window(now);
                if self.recent_window.len() >= self.max_callbacks_per_min {
                    self.reject_rate_limited(survivors);
                    continue;
                }
                self.ready
                    .entry(target.clone())
                    .or_default()
                    .push_front(ReadyBurst {
                        route_cfg: burst.route_cfg,
                        items: survivors,
                    });
                self.waiting_permit.insert(target.clone());
                let sem_clone = Arc::clone(&self.sem);
                let target_clone = target.clone();
                self.permit_waiters.spawn(async move {
                    let permit = sem_clone.acquire_owned().await.ok();
                    (target_clone, permit)
                });
                break;
            }
        }
        self.ready.retain(|_, q| !q.is_empty());
    }

    fn on_permit_acquired(
        &mut self,
        target: WatchRouteTarget,
        permit_opt: Option<OwnedSemaphorePermit>,
    ) {
        self.waiting_permit.remove(&target);
        if self.draining_shutdown || self.cutoff_stopped {
            drop(permit_opt);
            self.cancel_all_pending_shutdown();
            return;
        }
        let Some(burst) = self.ready.get_mut(&target).and_then(VecDeque::pop_front) else {
            drop(permit_opt);
            self.ready.retain(|_, q| !q.is_empty());
            return;
        };
        let mut survivors = self.partition_survivors(burst.items);
        if survivors.is_empty() {
            drop(permit_opt);
            self.ready.retain(|_, q| !q.is_empty());
            return;
        }
        let Some(permit) = permit_opt else {
            for item in survivors {
                let _ = item.reply.send(CoalesceDispatchOutcome::Dispatched(Err(
                    "callback semaphore closed".to_string(),
                )));
            }
            self.ready.retain(|_, q| !q.is_empty());
            return;
        };
        let now = Instant::now();
        self.prune_recent_window(now);
        if self.recent_window.len() >= self.max_callbacks_per_min {
            drop(permit);
            self.reject_rate_limited(survivors);
            self.ready.retain(|_, q| !q.is_empty());
            return;
        }

        // Split off any tail if a surviving multi-event batch would exceed MAX_COALESCED_PAYLOAD_BYTES
        // (e.g. if an earlier prefix member's receiver closed between submit and permit acquisition).
        let mut dispatch_count = survivors.len();
        if dispatch_count >= 2 {
            let refs: Vec<(&str, &str, &Value)> = survivors.iter().map(item_ref).collect();
            while dispatch_count >= 2 {
                let candidate = build_coalesced_payload(&refs[..dispatch_count]);
                if serialized_fits_within(&candidate, MAX_COALESCED_PAYLOAD_BYTES) {
                    break;
                }
                dispatch_count -= 1;
            }
        }
        let tail = survivors.split_off(dispatch_count);
        if !tail.is_empty() {
            self.ready
                .entry(target.clone())
                .or_default()
                .push_front(ReadyBurst {
                    route_cfg: burst.route_cfg.clone(),
                    items: tail,
                });
        }

        let payload_refs: Vec<(&str, &str, &Value)> = survivors.iter().map(item_ref).collect();
        let batch_payload = build_coalesced_payload(&payload_refs);
        self.recent_window.push_back(now);
        self.last_dispatch_started_at.insert(target, now);

        let replies: Vec<oneshot::Sender<CoalesceDispatchOutcome>> =
            survivors.into_iter().map(|item| item.reply).collect();
        let route_cfg = burst.route_cfg;
        self.in_flight.spawn(async move {
            let _permit = permit;
            let res = dispatch_watch_route(&route_cfg, &batch_payload).await;
            for reply in replies {
                let _ = reply.send(CoalesceDispatchOutcome::Dispatched(res.clone()));
            }
        });
        self.ready.retain(|_, q| !q.is_empty());
    }

    fn enqueue_submit(
        &mut self,
        item: CoalesceSubmit,
        reply: oneshot::Sender<CoalesceDispatchOutcome>,
    ) {
        if self.draining_shutdown || self.cutoff_stopped {
            let _ = reply.send(CoalesceDispatchOutcome::ShutdownCancelled);
            return;
        }
        if let Some(pid) = item.page_group_id
            && self.cancelled_page_groups.contains(&pid)
        {
            let _ = reply.send(CoalesceDispatchOutcome::RateLimited);
            return;
        }
        let now = Instant::now();
        let target = item.route_cfg.target.clone();
        let solo_exceeds_coalesced_cap =
            !serialized_fits_within(&item.payload, MAX_COALESCED_PAYLOAD_BYTES);

        let must_flush_existing = self.open.get(&target).is_some_and(|existing| {
            solo_exceeds_coalesced_cap
                || existing.items.len() >= MAX_COALESCED_EVENTS_PER_BURST
                || !candidate_fits_coalesced_limit(
                    &existing.items,
                    &item.route_name,
                    &item.event_id,
                    &item.payload,
                )
        });
        if must_flush_existing {
            self.move_open_to_ready(&target);
        }

        let member = CoalescedItem {
            route_name: item.route_name,
            event_id: item.event_id,
            payload: item.payload,
            expiry_check: item.expiry_check,
            page_group_id: item.page_group_id,
            reply,
        };

        if solo_exceeds_coalesced_cap {
            // Single-event payloads above 256 KiB stay unchanged (up to 4 MiB) and flush
            // immediately onto the ready queue behind any closed predecessor without waiting out
            // `coalesce_ms`.
            self.ready
                .entry(target.clone())
                .or_default()
                .push_back(ReadyBurst {
                    route_cfg: item.route_cfg,
                    items: vec![member],
                });
            self.pump_ready(now);
            return;
        }

        let burst_full = if let Some(existing) = self.open.get_mut(&target) {
            merge_route_cfg(&mut existing.route_cfg, &item.route_cfg);
            existing.items.push(member);
            existing.items.len() >= MAX_COALESCED_EVENTS_PER_BURST
        } else {
            self.open.insert(
                target.clone(),
                OpenBurst {
                    route_cfg: item.route_cfg,
                    items: vec![member],
                    flush_at: now + self.coalesce_window,
                },
            );
            MAX_COALESCED_EVENTS_PER_BURST <= 1
        };

        if burst_full {
            self.move_open_to_ready(&target);
        }
        self.pump_ready(now);
    }

    fn flush_all_pending(&mut self) {
        let now = Instant::now();
        let all_open: Vec<WatchRouteTarget> = self.open.keys().cloned().collect();
        for target in all_open {
            self.move_open_to_ready(&target);
        }
        self.pump_ready(now);
    }

    fn flush_due(&mut self) {
        let now = Instant::now();
        let due_targets: Vec<WatchRouteTarget> = self
            .open
            .iter()
            .filter(|(_, b)| b.flush_at <= now)
            .map(|(k, _)| k.clone())
            .collect();
        for target in due_targets {
            self.move_open_to_ready(&target);
        }
        self.pump_ready(now);
    }
}

/// Spawn the single-owner cross-event coalescer task onto `hb_set`.
pub(crate) fn spawn_watch_coalescer(
    hb_set: &mut JoinSet<()>,
    coalesce_ms: u64,
    debounce_ms: u64,
    max_callbacks_per_min: usize,
    sem: Arc<Semaphore>,
    mut stop_rx: tokio_watch::Receiver<bool>,
) -> WatchCoalescerHandle {
    let (tx, mut rx) = mpsc::channel::<CoalescerCmd>(512);
    let mut state = CoalescerState {
        coalesce_window: Duration::from_millis(coalesce_ms),
        debounce_window: Duration::from_millis(debounce_ms),
        rate_window: watch_rate_limit_window(),
        max_callbacks_per_min,
        open: HashMap::new(),
        ready: HashMap::new(),
        waiting_permit: HashSet::new(),
        last_dispatch_started_at: HashMap::new(),
        recent_window: VecDeque::new(),
        cancelled_page_groups: HashSet::new(),
        cancelled_page_order: VecDeque::new(),
        sem,
        permit_waiters: JoinSet::new(),
        in_flight: JoinSet::new(),
        draining_shutdown: false,
        cutoff_stopped: false,
    };

    hb_set.spawn(async move {
        loop {
            let next_deadline = state.next_wakeup();
            tokio::select! {
                biased;
                cmd = rx.recv() => {
                    match cmd {
                        Some(CoalescerCmd::Submit { item, reply }) => {
                            state.enqueue_submit(*item, reply);
                        }
                        Some(CoalescerCmd::FlushAll(ack_tx)) => {
                            state.flush_all_pending();
                            let _ = ack_tx.send(());
                        }
                        Some(CoalescerCmd::CancelPageGroup { page_group_id, ack }) => {
                            state.mark_and_purge_page_group(page_group_id);
                            state.pump_ready(Instant::now());
                            let _ = ack.send(());
                        }
                        Some(CoalescerCmd::BeginBoundedShutdown(ack)) => {
                            state.enter_bounded_shutdown().await;
                            let _ = ack.send(());
                        }
                        Some(CoalescerCmd::CutoffNow(ack)) => {
                            state.cutoff_shutdown().await;
                            let _ = ack.send(());
                            break;
                        }
                        None => break,
                    }
                }
                res = state.permit_waiters.join_next(), if !state.permit_waiters.is_empty() => {
                    if let Some(Ok((target, permit_opt))) = res {
                        state.on_permit_acquired(target, permit_opt);
                    }
                    state.pump_ready(Instant::now());
                }
                _ = async {
                    if let Some(deadline) = next_deadline {
                        tokio::time::sleep_until(tokio::time::Instant::from_std(deadline)).await;
                    } else {
                        std::future::pending::<()>().await;
                    }
                }, if next_deadline.is_some() => {
                    state.flush_due();
                }
                Some(_) = state.in_flight.join_next(), if !state.in_flight.is_empty() => {}
                _ = stop_rx.changed() => {
                    if *stop_rx.borrow_and_update() {
                        if state.is_idle() {
                            break;
                        }
                        // Cancel any still-queued or permit-waiting bursts on bounded shutdown
                        // while staying responsive to CutoffNow and finishing already-dispatched
                        // in-flight callbacks inside the drain timeout.
                        state.enter_bounded_shutdown().await;
                    }
                }
            }
        }

        // A command that was accepted before the channel closed still gets its answer: its sender
        // waits for it without a limit. After `close`, `recv` returns `None` only when no accepted
        // command is still on its way. `try_recv` can miss one.
        rx.close();
        while let Some(cmd) = rx.recv().await {
            match cmd {
                CoalescerCmd::Submit { reply, .. } => {
                    let _ = reply.send(CoalesceDispatchOutcome::ShutdownCancelled);
                }
                CoalescerCmd::FlushAll(ack_tx)
                | CoalescerCmd::CancelPageGroup { ack: ack_tx, .. }
                | CoalescerCmd::BeginBoundedShutdown(ack_tx)
                | CoalescerCmd::CutoffNow(ack_tx) => {
                    let _ = ack_tx.send(());
                }
            }
        }
        if state.cutoff_stopped || state.draining_shutdown {
            state.cutoff_shutdown().await;
        }
    });

    WatchCoalescerHandle {
        tx,
        next_page_id: Arc::new(AtomicU64::new(1)),
    }
}
