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
use std::collections::{BTreeSet, HashMap, VecDeque};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::{Semaphore, mpsc, oneshot, watch as tokio_watch};
use tokio::task::JoinSet;

/// Maximum events folded into a single coalesced callback burst before flushing immediately.
pub(crate) const MAX_COALESCED_EVENTS_PER_BURST: usize = 64;

/// Maximum approximate serialized payload size folded into one coalesced burst (`256 KiB`)
/// before flushing immediately so memory stays strictly bounded.
pub(crate) const MAX_COALESCED_PAYLOAD_BYTES: usize = 256 * 1024;

/// Outcome delivered back to each caller awaiting a coalesced burst member.
#[derive(Debug, Clone)]
pub(crate) enum CoalesceDispatchOutcome {
    /// Callback executed once for the burst and returned `Ok(())` or `Err(err)`.
    Dispatched(Result<(), String>),
    /// Rolling `max_callbacks_per_min` cap was full when the burst flushed.
    RateLimited,
    /// Item's pre-dispatch expiry guard reported the disappearing message expired before send.
    SkippedExpired,
}

/// One routed event submitted to [`WatchCoalescerHandle`].
pub(crate) struct CoalesceSubmit {
    pub(crate) route_name: String,
    pub(crate) event_id: String,
    pub(crate) route_cfg: WatchRouteConfig,
    pub(crate) payload: Value,
    pub(crate) expiry_check: Option<Box<dyn FnOnce() -> bool + Send>>,
}

struct CoalescedItem {
    route_name: String,
    event_id: String,
    payload: Value,
    expiry_check: Option<Box<dyn FnOnce() -> bool + Send>>,
    reply: oneshot::Sender<CoalesceDispatchOutcome>,
}

struct PendingBurst {
    route_cfg: WatchRouteConfig,
    items: Vec<CoalescedItem>,
    approx_bytes: usize,
    flush_at: Instant,
}

enum CoalescerCmd {
    Submit {
        item: CoalesceSubmit,
        reply: oneshot::Sender<CoalesceDispatchOutcome>,
    },
    FlushAll(oneshot::Sender<()>),
}

/// Lock-free handle to the single-owner cross-event coalescer task.
#[derive(Clone)]
pub(crate) struct WatchCoalescerHandle {
    tx: mpsc::Sender<CoalescerCmd>,
}

impl WatchCoalescerHandle {
    /// Enqueue one routed event for cross-event coalescing by its canonical [`WatchRouteTarget`].
    /// Returns a receiver that resolves once the coalesced callback completes (or is rate-limited /
    /// skipped as expired).
    pub(crate) async fn submit(
        &self,
        item: CoalesceSubmit,
    ) -> oneshot::Receiver<CoalesceDispatchOutcome> {
        let (reply_tx, reply_rx) = oneshot::channel();
        if self
            .tx
            .send(CoalescerCmd::Submit {
                item,
                reply: reply_tx,
            })
            .await
            .is_err()
        {
            let (err_tx, err_rx) = oneshot::channel();
            let _ = err_tx.send(CoalesceDispatchOutcome::Dispatched(Err(
                "watch coalescer stopped".to_string(),
            )));
            return err_rx;
        }
        reply_rx
    }

    /// Immediately flush every open burst bucket without waiting for `coalesce_ms` to expire.
    pub(crate) async fn flush_all(&self) {
        let (ack_tx, ack_rx) = oneshot::channel();
        if self.tx.send(CoalescerCmd::FlushAll(ack_tx)).await.is_ok() {
            let _ = ack_rx.await;
        }
    }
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
    pending: HashMap<WatchRouteTarget, PendingBurst>,
    recent_window: VecDeque<Instant>,
    last_dispatched_at: HashMap<WatchRouteTarget, Instant>,
    sem: Arc<Semaphore>,
    in_flight: JoinSet<()>,
}

impl CoalescerState {
    fn flush_burst(&mut self, target: WatchRouteTarget, burst: PendingBurst, now: Instant) {
        let mut live: Vec<CoalescedItem> = Vec::with_capacity(burst.items.len());
        for mut item in burst.items {
            if item.expiry_check.take().is_some_and(|check| check()) {
                let _ = item.reply.send(CoalesceDispatchOutcome::SkippedExpired);
                continue;
            }
            live.push(item);
        }
        if live.is_empty() {
            return;
        }
        while self
            .recent_window
            .front()
            .is_some_and(|t| now.duration_since(*t) >= self.rate_window)
        {
            self.recent_window.pop_front();
        }
        if self.recent_window.len() >= self.max_callbacks_per_min {
            for item in live {
                let _ = item.reply.send(CoalesceDispatchOutcome::RateLimited);
            }
            return;
        }
        self.recent_window.push_back(now);
        self.last_dispatched_at.insert(target, now);

        let payload_refs: Vec<(&str, &str, &Value)> = live
            .iter()
            .map(|item| {
                (
                    item.route_name.as_str(),
                    item.event_id.as_str(),
                    &item.payload,
                )
            })
            .collect();
        let batch_payload = build_coalesced_payload(&payload_refs);
        let replies: Vec<oneshot::Sender<CoalesceDispatchOutcome>> =
            live.into_iter().map(|item| item.reply).collect();
        let route_cfg = burst.route_cfg;
        let sem_clone = Arc::clone(&self.sem);

        self.in_flight.spawn(async move {
            let Ok(_permit) = sem_clone.acquire_owned().await else {
                for reply in replies {
                    let _ = reply.send(CoalesceDispatchOutcome::Dispatched(Err(
                        "callback semaphore closed".to_string(),
                    )));
                }
                return;
            };
            let res = dispatch_watch_route(&route_cfg, &batch_payload).await;
            for reply in replies {
                let _ = reply.send(CoalesceDispatchOutcome::Dispatched(res.clone()));
            }
        });
    }

    fn enqueue_submit(
        &mut self,
        item: CoalesceSubmit,
        reply: oneshot::Sender<CoalesceDispatchOutcome>,
    ) {
        let now = Instant::now();
        let target = item.route_cfg.target.clone();
        let approx_len = serde_json::to_vec(&item.payload).map_or(0, |b| b.len());

        let must_flush_existing = self.pending.get(&target).is_some_and(|existing| {
            existing.items.len() >= MAX_COALESCED_EVENTS_PER_BURST
                || (!existing.items.is_empty()
                    && existing.approx_bytes.saturating_add(approx_len)
                        > MAX_COALESCED_PAYLOAD_BYTES)
        });
        if must_flush_existing && let Some(existing) = self.pending.remove(&target) {
            self.flush_burst(target.clone(), existing, now);
        }

        let member = CoalescedItem {
            route_name: item.route_name,
            event_id: item.event_id,
            payload: item.payload,
            expiry_check: item.expiry_check,
            reply,
        };

        let burst_full = if let Some(existing) = self.pending.get_mut(&target) {
            existing.route_cfg.timeout_ms =
                existing.route_cfg.timeout_ms.max(item.route_cfg.timeout_ms);
            existing.route_cfg.system_floor_loaded |= item.route_cfg.system_floor_loaded;
            if existing.route_cfg.system_floor.is_none() {
                existing.route_cfg.system_floor = item.route_cfg.system_floor;
            }
            existing.approx_bytes = existing.approx_bytes.saturating_add(approx_len);
            existing.items.push(member);
            existing.items.len() >= MAX_COALESCED_EVENTS_PER_BURST
        } else {
            let min_by_coalesce = now + self.coalesce_window;
            let min_by_debounce = self
                .last_dispatched_at
                .get(&target)
                .map_or(now, |prev| *prev + self.debounce_window);
            let flush_at = min_by_coalesce.max(min_by_debounce);
            self.pending.insert(
                target.clone(),
                PendingBurst {
                    route_cfg: item.route_cfg,
                    items: vec![member],
                    approx_bytes: approx_len,
                    flush_at,
                },
            );
            MAX_COALESCED_EVENTS_PER_BURST <= 1
        };

        if burst_full && let Some(full_burst) = self.pending.remove(&target) {
            self.flush_burst(target, full_burst, now);
        }
    }

    fn flush_all_pending(&mut self) {
        let now = Instant::now();
        let all: Vec<(WatchRouteTarget, PendingBurst)> = self.pending.drain().collect();
        for (target, burst) in all {
            self.flush_burst(target, burst, now);
        }
    }

    fn flush_due(&mut self) {
        let now = Instant::now();
        let due_targets: Vec<WatchRouteTarget> = self
            .pending
            .iter()
            .filter(|(_, b)| b.flush_at <= now)
            .map(|(k, _)| k.clone())
            .collect();
        for target in due_targets {
            if let Some(burst) = self.pending.remove(&target) {
                self.flush_burst(target, burst, now);
            }
        }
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
        pending: HashMap::new(),
        recent_window: VecDeque::new(),
        last_dispatched_at: HashMap::new(),
        sem,
        in_flight: JoinSet::new(),
    };

    hb_set.spawn(async move {
        loop {
            let next_deadline = state.pending.values().map(|b| b.flush_at).min();
            tokio::select! {
                biased;
                cmd = rx.recv() => {
                    match cmd {
                        Some(CoalescerCmd::Submit { item, reply }) => {
                            state.enqueue_submit(item, reply);
                        }
                        Some(CoalescerCmd::FlushAll(ack_tx)) => {
                            state.flush_all_pending();
                            let _ = ack_tx.send(());
                        }
                        None => break,
                    }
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
                    if *stop_rx.borrow() {
                        break;
                    }
                }
            }
        }

        // Drain any already-queued submits before shutting down so callers awaiting a `oneshot`
        // during clean `--once` or bounded shutdown receive a real outcome instead of a dropped channel.
        while let Ok(cmd) = rx.try_recv() {
            match cmd {
                CoalescerCmd::Submit { item, reply } => {
                    state.enqueue_submit(item, reply);
                }
                CoalescerCmd::FlushAll(ack_tx) => {
                    let _ = ack_tx.send(());
                }
            }
        }
        state.flush_all_pending();
        while state.in_flight.join_next().await.is_some() {}
    });

    WatchCoalescerHandle { tx }
}
