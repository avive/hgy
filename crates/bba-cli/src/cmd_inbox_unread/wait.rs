//! `--wait <seconds>` non-consuming live SSE wakeup phase for `hgy inbox --unread`.
//!
//! Runs strictly when Phase 1 found nothing new (`!report.has_new && wait_secs > 0`).
//! Opens `GET /v1/events/stream?lanes=admin,dm,social,market,saved&hints=following,groups&metadata_only=true`
//! (never decrypting, never burning zero-delay messages, never starting disappearing timers),
//! deduplicates incoming events against persisted `read_event_id` markers, and triggers a fresh
//! non-consuming Phase 1 metadata scan under ONE absolute deadline with a non-resetting
//! 3-reconnect budget.

use crate::GlobalOpts;
use crate::client::{BbaHttpClient, CliError};
use crate::cmd_inbox_unread::scan::{UnreadReport, UnreadScanRuntime, run_unread_scan};
use crate::cmd_inbox_unread::state::{
    STORED_INBOX_LANES, UnreadStateFile, event_id_raw, pick_higher_event_id,
};
use crate::keystore::LocalKeystoreState;
use crate::stderr_out::{StderrLevel, emit_structured};
use crate::watch_stream::{SseStreamParser, build_sse_stream_path_with_hints};
use bba_proto::{ErrorCode, SealedInboxItemDto};
use http_body_util::BodyExt as _;
use std::time::{Duration, Instant};

pub(crate) const MAX_WAIT_SECS: u64 = 300;
pub(crate) const MAX_WAIT_RECONNECTS: usize = 3;
pub(crate) const MAX_WAIT_RESCANS: usize = 8;
pub(crate) const WAIT_COALESCE_MS: u64 = 500;

/// Build the non-consuming metadata-only SSE path for `--wait`.
pub(crate) fn build_wait_sse_path(include_silent: bool) -> String {
    let lanes: Vec<String> = STORED_INBOX_LANES
        .iter()
        .map(|s| (*s).to_string())
        .collect();
    let hints = vec!["following".to_string(), "groups".to_string()];
    let mut path = build_sse_stream_path_with_hints(&lanes, &hints, !include_silent);
    if path.contains('?') {
        path.push_str("&metadata_only=true");
    } else {
        path.push_str("?metadata_only=true");
    }
    path
}

/// Compute a safe SSE resume cursor that can never skip any lane: only uses a non-empty `since`
/// when ALL 5 stored lanes have a persisted `read_event_id`, choosing the minimum across lanes.
fn safe_initial_sse_cursor(state: &UnreadStateFile) -> Option<String> {
    let mut min_pair: Option<(u64, String)> = None;
    for lane in STORED_INBOX_LANES {
        let id = state
            .inbox_lanes
            .get(lane)
            .and_then(|m| m.read_event_id.as_deref())?;
        let raw = event_id_raw(id)?;
        match &min_pair {
            Some((cur_min, _)) if raw >= *cur_min => {}
            _ => min_pair = Some((raw, id.to_string())),
        }
    }
    min_pair.map(|(_, id)| id)
}

fn is_already_acked_sse_item(
    state: &UnreadStateFile,
    item: &SealedInboxItemDto,
    include_silent: bool,
) -> bool {
    if item.silent && !include_silent {
        return true;
    }
    let Some(evt_raw) = event_id_raw(&item.event_id) else {
        return true;
    };
    let lane_read = state
        .inbox_lanes
        .get(&item.lane)
        .and_then(|m| m.read_event_id.as_deref())
        .and_then(event_id_raw)
        .unwrap_or(0);
    if evt_raw <= lane_read {
        return true;
    }
    // Also deduplicate per-DM acks when `lane=dm` replays older inbox events.
    if item.lane == "dm" {
        if item.envelope_kind.as_deref() == Some("dm_request")
            && let Some(dm_id) = item.context_id.as_deref()
            && let Some(dm_marker) = state.dms.get(dm_id)
        {
            let dm_inbox_read = dm_marker
                .read_inbox_event_id
                .as_deref()
                .and_then(event_id_raw)
                .unwrap_or(0);
            if dm_marker.opening_acked || evt_raw <= dm_inbox_read {
                return true;
            }
        }
        if item.envelope_kind.as_deref() == Some("mls_group")
            && let Some(ctx) = item.context_id.as_deref()
        {
            if let Some(grp_marker) = state.groups.get(ctx)
                && let Some(msg_raw) = item.msg_id.as_deref().and_then(event_id_raw)
            {
                let grp_read = grp_marker
                    .read_event_id
                    .as_deref()
                    .and_then(event_id_raw)
                    .unwrap_or(0);
                if msg_raw <= grp_read {
                    return true;
                }
            }
            for dm_marker in state.dms.values() {
                if dm_marker.group_id.as_deref() == Some(ctx) {
                    let dm_inbox_read = dm_marker
                        .read_inbox_event_id
                        .as_deref()
                        .and_then(event_id_raw)
                        .unwrap_or(0);
                    let dm_mls_read = dm_marker
                        .read_mls_event_id
                        .as_deref()
                        .and_then(event_id_raw)
                        .unwrap_or(0);
                    let msg_raw = item.msg_id.as_deref().and_then(event_id_raw);
                    if evt_raw <= dm_inbox_read || msg_raw.is_some_and(|mr| mr <= dm_mls_read) {
                        return true;
                    }
                }
            }
        }
    }
    false
}

/// Listen on `GET /v1/events/stream?...&metadata_only=true` for up to `wait_secs` when Phase 1
/// returned nothing new.
///
/// Uses ONE absolute deadline across connect, stream reads, backoff sleeps, and wakeup rescans,
/// never resets the 3-reconnect cap on immediate EOF, and propagates initial connect failures and
/// non-retryable proxy/TLS/auth errors instead of silently returning `has_new: false`.
#[allow(
    clippy::too_many_arguments,
    reason = "Phase 2 SSE wait uses borrowed CLI/auth handles and updates scan state and report in place"
)]
pub(crate) async fn run_unread_wait(
    opts: &GlobalOpts,
    ks: &mut LocalKeystoreState,
    pass: &[u8],
    client: &BbaHttpClient,
    state: &mut UnreadStateFile,
    runtime: &mut UnreadScanRuntime,
    report: &mut UnreadReport,
    wait_secs: u64,
) -> Result<(), CliError> {
    if report.has_new || wait_secs == 0 {
        return Ok(());
    }

    let start = Instant::now();
    let hard_deadline = start + Duration::from_secs(wait_secs);
    let sse_path = build_wait_sse_path(runtime.include_silent);

    let mut stream_cursor = safe_initial_sse_cursor(state);
    let mut connected_once = false;
    let mut total_reconnects = 0usize;
    let mut total_rescans = 0usize;
    let mut wait_events_received = 0usize;
    let mut wait_interrupted = false;

    'outer: loop {
        let now = Instant::now();
        if now >= hard_deadline {
            break;
        }
        let remaining = hard_deadline.saturating_duration_since(now);

        let bearer = tokio::time::timeout(
            remaining,
            client.ensure_session_token(ks, &opts.keystore_path, pass),
        )
        .await
        .map_err(|_| {
            CliError::local(
                ErrorCode::ServiceUnavailable,
                format!("timed out refreshing session during --wait ({wait_secs}s)"),
            )
        })??;

        let remaining_connect = hard_deadline.saturating_duration_since(Instant::now());
        if remaining_connect.is_zero() {
            if !connected_once {
                return Err(CliError::local(
                    ErrorCode::ServiceUnavailable,
                    format!("timed out connecting to event stream after {wait_secs}s"),
                ));
            }
            break;
        }

        let connect_res = tokio::time::timeout(
            remaining_connect,
            client.open_sse_stream(&sse_path, stream_cursor.as_deref(), &bearer),
        )
        .await;

        let resp = match connect_res {
            Err(_) => {
                if !connected_once {
                    return Err(CliError::local(
                        ErrorCode::ServiceUnavailable,
                        format!("timed out connecting to event stream after {wait_secs}s"),
                    ));
                }
                wait_interrupted = true;
                emit_wait_interrupted_warning("timed out reconnecting to event stream");
                break;
            }
            Ok(Ok(r)) => {
                connected_once = true;
                // Deliberately do NOT reset `total_reconnects` so repeated connect -> immediate
                // EOF loops remain strictly capped at `MAX_WAIT_RECONNECTS`.
                r
            }
            Ok(Err(err)) => {
                if !connected_once || is_non_retryable_wait_error(&err) {
                    return Err(err);
                }
                if total_reconnects >= MAX_WAIT_RECONNECTS {
                    emit_wait_interrupted_warning(&err.body.message);
                    wait_interrupted = true;
                    break;
                }
                total_reconnects += 1;
                let backoff = Duration::from_secs(1u64 << (total_reconnects - 1).min(2));
                let sleep_for =
                    backoff.min(hard_deadline.saturating_duration_since(Instant::now()));
                if sleep_for.is_zero() {
                    emit_wait_interrupted_warning(&err.body.message);
                    wait_interrupted = true;
                    break;
                }
                tokio::time::sleep(sleep_for).await;
                continue;
            }
        };

        let mut body = resp.into_body();
        let mut parser = SseStreamParser::default();
        let mut coalesce_deadline: Option<Instant> = None;
        let mut wakeup_triggered = false;

        loop {
            let now_frame = Instant::now();
            let frame_deadline = coalesce_deadline
                .map(|c| c.min(hard_deadline))
                .unwrap_or(hard_deadline);
            if now_frame >= frame_deadline {
                break;
            }
            let frame_timeout = frame_deadline.saturating_duration_since(now_frame);
            match tokio::time::timeout(frame_timeout, body.frame()).await {
                Err(_) => {
                    // Either coalesce window fired or hard `--wait` deadline elapsed.
                    break;
                }
                Ok(None) => {
                    if wakeup_triggered {
                        break;
                    }
                    if total_reconnects >= MAX_WAIT_RECONNECTS {
                        emit_wait_interrupted_warning("SSE stream closed by proxy or server");
                        wait_interrupted = true;
                        break 'outer;
                    }
                    total_reconnects += 1;
                    let backoff = Duration::from_secs(1u64 << (total_reconnects - 1).min(2));
                    let sleep_for =
                        backoff.min(hard_deadline.saturating_duration_since(Instant::now()));
                    if sleep_for.is_zero() {
                        break 'outer;
                    }
                    tokio::time::sleep(sleep_for).await;
                    continue 'outer;
                }
                Ok(Some(Err(err))) => {
                    if wakeup_triggered {
                        break;
                    }
                    if total_reconnects >= MAX_WAIT_RECONNECTS {
                        emit_wait_interrupted_warning(&format!("SSE stream reset: {err}"));
                        wait_interrupted = true;
                        break 'outer;
                    }
                    total_reconnects += 1;
                    let backoff = Duration::from_secs(1u64 << (total_reconnects - 1).min(2));
                    let sleep_for =
                        backoff.min(hard_deadline.saturating_duration_since(Instant::now()));
                    if sleep_for.is_zero() {
                        emit_wait_interrupted_warning(&format!("SSE stream reset: {err}"));
                        wait_interrupted = true;
                        break 'outer;
                    }
                    tokio::time::sleep(sleep_for).await;
                    continue 'outer;
                }
                Ok(Some(Ok(frame))) => {
                    let Some(bytes) = frame.data_ref() else {
                        continue;
                    };
                    let messages = match parser.push_bytes(bytes) {
                        Ok(m) => m,
                        Err(reason) => {
                            emit_wait_interrupted_warning(&reason);
                            wait_interrupted = true;
                            break 'outer;
                        }
                    };
                    for msg in messages {
                        if let Some(ref eid) = msg.id {
                            stream_cursor =
                                pick_higher_event_id(stream_cursor.as_deref(), Some(eid));
                        }
                        let event_name = msg.event.as_deref().unwrap_or("message");
                        match event_name {
                            "resync" => {
                                wakeup_triggered = true;
                                coalesce_deadline.get_or_insert_with(|| {
                                    (Instant::now() + Duration::from_millis(WAIT_COALESCE_MS))
                                        .min(hard_deadline)
                                });
                            }
                            "groups" | "following" | "following_degraded" => {
                                wait_events_received += 1;
                                wakeup_triggered = true;
                                coalesce_deadline.get_or_insert_with(|| {
                                    (Instant::now() + Duration::from_millis(WAIT_COALESCE_MS))
                                        .min(hard_deadline)
                                });
                            }
                            _ => {
                                if let Ok(item) =
                                    serde_json::from_str::<SealedInboxItemDto>(&msg.data)
                                    && !is_already_acked_sse_item(
                                        state,
                                        &item,
                                        runtime.include_silent,
                                    )
                                {
                                    wait_events_received += 1;
                                    wakeup_triggered = true;
                                    coalesce_deadline.get_or_insert_with(|| {
                                        (Instant::now() + Duration::from_millis(WAIT_COALESCE_MS))
                                            .min(hard_deadline)
                                    });
                                }
                            }
                        }
                    }
                }
            }
        }

        if wakeup_triggered {
            // Re-run one fresh non-consuming metadata scan bounded strictly by `hard_deadline` so
            // unfamiliar DMs, opening DMs, group messages, and following posts are reconstructed
            // cleanly with zero skipped gaps and zero duplicated counts.
            let rem = hard_deadline.saturating_duration_since(Instant::now());
            let scan_timeout = rem.max(Duration::from_millis(250));
            let rescan = tokio::time::timeout(
                scan_timeout,
                run_unread_scan(
                    opts,
                    ks,
                    pass,
                    client,
                    state,
                    runtime.identity.clone(),
                    runtime.max_groups,
                    runtime.include_filtered,
                    runtime.no_filter,
                    runtime.include_silent,
                ),
            )
            .await;
            match rescan {
                Ok(Ok((fresh_report, fresh_runtime))) => {
                    *runtime = fresh_runtime;
                    if fresh_report.has_new {
                        *report = fresh_report;
                        break;
                    }
                    // Wakeup was a self-sent group message or filtered/muted item; stay listening
                    // until `hard_deadline` (capped at `MAX_WAIT_RESCANS`) if time remains.
                    total_rescans += 1;
                    if total_rescans >= MAX_WAIT_RESCANS || Instant::now() >= hard_deadline {
                        break;
                    }
                    continue;
                }
                Ok(Err(err)) => {
                    if is_non_retryable_wait_error(&err) {
                        return Err(err);
                    }
                    emit_wait_interrupted_warning(&err.body.message);
                    wait_interrupted = true;
                    break;
                }
                Err(_) => {
                    emit_wait_interrupted_warning(
                        "timed out refreshing unread metadata after wakeup",
                    );
                    wait_interrupted = true;
                    break;
                }
            }
        }

        break;
    }

    report.scan.waited_secs = start.elapsed().as_secs().min(wait_secs);
    report.scan.wait_events_received = wait_events_received;
    report.scan.wait_interrupted = wait_interrupted;
    Ok(())
}

fn is_non_retryable_wait_error(err: &CliError) -> bool {
    if !err.body.retryable {
        return true;
    }
    matches!(
        err.body.code,
        ErrorCode::Unauthorized
            | ErrorCode::Forbidden
            | ErrorCode::SessionExpired
            | ErrorCode::InvalidInput
            | ErrorCode::CliOutdated
    ) || matches!(
        err.body.hint.as_deref(),
        Some(
            "proxy_refused" | "tls_intercepted" | "proxy_scheme_unsupported" | "proxy_url_invalid"
        )
    )
}

fn emit_wait_interrupted_warning(reason: &str) {
    let msg = format!("warning: --wait ended early ({reason}); returning unread summary so far");
    emit_structured(
        StderrLevel::Warn,
        Some("inbox_unread_wait_interrupted"),
        &msg,
        None,
        &msg,
    );
}
