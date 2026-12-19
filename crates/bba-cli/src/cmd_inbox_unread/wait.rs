//! `--wait <seconds>` live SSE listen phase for `hgy inbox --unread`.
//!
//! Runs strictly when Phase 1 found nothing new (`!report.has_new && wait_secs > 0`). Reuses
//! `client.open_sse_stream` (with Slice 1/2's shared transport-error classifier),
//! `watch_stream::build_sse_stream_path_with_hints`, and `watch_stream::SseStreamParser`.

use crate::GlobalOpts;
use crate::client::{BbaHttpClient, CliError};
use crate::cmd_inbox_unread::scan::{
    LaneUnreadSummary, NeedsReplyReason, UnreadReport, UnreadScanRuntime, decode_inbox_alert_local,
    fetch_following_unread, ingest_dm_lane_item, rebuild_dm_summaries, scan_single_group,
};
use crate::cmd_inbox_unread::state::{UnreadStateFile, pick_higher_event_id};
use crate::group_name::CachedNameHookGate;
use crate::hooks_runtime::now_unix_ms;
use crate::keystore::LocalKeystoreState;
use crate::mls_chat::stage_burned_inbox_page;
use crate::stderr_out::{StderrLevel, emit_structured};
use crate::watch_stream::{SseStreamParser, build_sse_stream_path_with_hints};
use bba_proto::{
    ErrorCode, FollowingHintEventDto, GroupsHintEventDto, IdKind, SealedInboxItemDto,
    parse_typed_id,
};
use http_body_util::BodyExt as _;
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::time::{Duration, Instant};

pub(crate) const MAX_WAIT_SECS: u64 = 300;
pub(crate) const MAX_WAIT_RECONNECTS: usize = 3;
pub(crate) const WAIT_COALESCE_MS: u64 = 500;

/// Listen on `GET /v1/events/stream` for up to `wait_secs` when Phase 1 returned nothing new.
///
/// Marker semantics mirror Phase 1: internal fetch frontiers advance after durable local staging,
/// while `read_event_id` is NEVER moved unless the caller passed `--ack` (and even then strictly
/// after stdout flushes cleanly).
#[allow(
    clippy::too_many_arguments,
    reason = "Phase 2 SSE wait mutates in-flight unread state, runtime handles, and report in place"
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
    let hints = vec!["following".to_string(), "groups".to_string()];
    let sse_path = build_sse_stream_path_with_hints(&[], &hints, !runtime.include_silent);

    let mut stream_cursor = runtime.highest_inbox_event_id.clone();
    let mut connected_once = false;
    let mut reconnect_attempts = 0usize;
    let mut coalesce_deadline: Option<Instant> = None;
    let mut name_gate = CachedNameHookGate::new(opts);

    loop {
        let now = Instant::now();
        let active_deadline = coalesce_deadline
            .map(|c| c.min(hard_deadline))
            .unwrap_or(hard_deadline);
        if now >= active_deadline {
            break;
        }
        let remaining = active_deadline.saturating_duration_since(now);

        let bearer = client
            .ensure_session_token(ks, &opts.keystore_path, pass)
            .await?;

        let connect_res = tokio::time::timeout(
            remaining,
            client.open_sse_stream(&sse_path, stream_cursor.as_deref(), &bearer),
        )
        .await;

        let resp = match connect_res {
            Err(_) => {
                // Hard `--wait` deadline elapsed cleanly during connect/wait.
                break;
            }
            Ok(Ok(r)) => {
                connected_once = true;
                reconnect_attempts = 0;
                r
            }
            Ok(Err(err)) => {
                // Non-retryable proxy/TLS/auth/CLI errors and initial connect failures ALWAYS fail
                // closed immediately without silent retries (Slice 1/2 shared classifier).
                if !connected_once || is_non_retryable_wait_error(&err) {
                    return Err(err);
                }
                if reconnect_attempts >= MAX_WAIT_RECONNECTS {
                    emit_wait_interrupted_warning(&err.body.message);
                    report.scan.wait_interrupted = true;
                    break;
                }
                reconnect_attempts += 1;
                let backoff = Duration::from_secs(1u64 << (reconnect_attempts - 1).min(2));
                let sleep_for =
                    backoff.min(active_deadline.saturating_duration_since(Instant::now()));
                if sleep_for.is_zero() {
                    emit_wait_interrupted_warning(&err.body.message);
                    report.scan.wait_interrupted = true;
                    break;
                }
                tokio::time::sleep(sleep_for).await;
                continue;
            }
        };

        let mut body = resp.into_body();
        let mut parser = SseStreamParser::default();
        let mut requested_resync = false;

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
                    // Either the coalesce window or the `--wait` deadline elapsed.
                    break;
                }
                Ok(None) => {
                    // Proxy or server closed the idle SSE stream cleanly before deadline.
                    if coalesce_deadline.is_some() {
                        break;
                    }
                    if reconnect_attempts >= MAX_WAIT_RECONNECTS {
                        emit_wait_interrupted_warning("SSE stream closed by proxy or server");
                        report.scan.wait_interrupted = true;
                        break;
                    }
                    reconnect_attempts += 1;
                    let backoff = Duration::from_secs(1u64 << (reconnect_attempts - 1).min(2));
                    let sleep_for =
                        backoff.min(hard_deadline.saturating_duration_since(Instant::now()));
                    if sleep_for.is_zero() {
                        break;
                    }
                    tokio::time::sleep(sleep_for).await;
                    requested_resync = true;
                    break;
                }
                Ok(Some(Err(err))) => {
                    if coalesce_deadline.is_some() {
                        break;
                    }
                    if reconnect_attempts >= MAX_WAIT_RECONNECTS {
                        emit_wait_interrupted_warning(&format!("SSE stream reset: {err}"));
                        report.scan.wait_interrupted = true;
                        break;
                    }
                    reconnect_attempts += 1;
                    let backoff = Duration::from_secs(1u64 << (reconnect_attempts - 1).min(2));
                    let sleep_for =
                        backoff.min(hard_deadline.saturating_duration_since(Instant::now()));
                    if sleep_for.is_zero() {
                        emit_wait_interrupted_warning(&format!("SSE stream reset: {err}"));
                        report.scan.wait_interrupted = true;
                        break;
                    }
                    tokio::time::sleep(sleep_for).await;
                    requested_resync = true;
                    break;
                }
                Ok(Some(Ok(frame))) => {
                    let Some(bytes) = frame.data_ref() else {
                        continue;
                    };
                    let messages = match parser.push_bytes(bytes) {
                        Ok(m) => m,
                        Err(reason) => {
                            emit_wait_interrupted_warning(&reason);
                            report.scan.wait_interrupted = true;
                            break;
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
                                if let Ok(v) = serde_json::from_str::<Value>(&msg.data)
                                    && let Some(resume) =
                                        v.get("resume_after").and_then(Value::as_str)
                                {
                                    stream_cursor = Some(resume.to_string());
                                }
                                requested_resync = true;
                                break;
                            }
                            "groups" => {
                                if let Ok(hint) =
                                    serde_json::from_str::<GroupsHintEventDto>(&msg.data)
                                {
                                    let target_gids: Vec<String> = if hint.all {
                                        runtime
                                            .active_group_ids
                                            .iter()
                                            .take(runtime.max_groups)
                                            .cloned()
                                            .collect()
                                    } else {
                                        hint.groups.into_iter().map(|g| g.group_id).collect()
                                    };
                                    let now_ms = now_unix_ms();
                                    let mut got_new = false;
                                    for gid in target_gids {
                                        if let Ok(Some(summary)) = scan_single_group(
                                            opts,
                                            ks,
                                            pass,
                                            state,
                                            runtime,
                                            &gid,
                                            true,
                                            &mut name_gate,
                                            now_ms,
                                        )
                                        .await
                                        {
                                            upsert_group_summary(report, summary);
                                            got_new = true;
                                        }
                                    }
                                    if got_new {
                                        report.scan.wait_events_received += 1;
                                        report.finalize();
                                        if report.has_new && coalesce_deadline.is_none() {
                                            coalesce_deadline = Some(
                                                Instant::now()
                                                    + Duration::from_millis(WAIT_COALESCE_MS),
                                            );
                                        }
                                    }
                                }
                            }
                            "following" => {
                                if serde_json::from_str::<FollowingHintEventDto>(&msg.data).is_ok()
                                {
                                    let after = state.following.read_event_id.clone();
                                    if let Ok(Some(summary)) = fetch_following_unread(
                                        client,
                                        ks,
                                        opts,
                                        pass,
                                        after.as_deref(),
                                        runtime.filter_engine.as_ref(),
                                        runtime.no_filter,
                                        state,
                                    )
                                    .await
                                    {
                                        if !summary.has_more
                                            && let Some(ref latest) = summary.latest_event_id
                                        {
                                            report.ack_plan.following = Some(latest.clone());
                                        }
                                        report.following = Some(summary);
                                        report.scan.wait_events_received += 1;
                                        report.finalize();
                                        if report.has_new && coalesce_deadline.is_none() {
                                            coalesce_deadline = Some(
                                                Instant::now()
                                                    + Duration::from_millis(WAIT_COALESCE_MS),
                                            );
                                        }
                                    }
                                }
                            }
                            "following_degraded" | "heartbeat" | "ping" => {}
                            _ => {
                                if let Ok(item) =
                                    serde_json::from_str::<SealedInboxItemDto>(&msg.data)
                                {
                                    let added = apply_live_inbox_item(
                                        &item, opts, ks, pass, state, runtime, report,
                                    );
                                    if added {
                                        report.scan.wait_events_received += 1;
                                        report.finalize();
                                        if report.has_new && coalesce_deadline.is_none() {
                                            coalesce_deadline = Some(
                                                Instant::now()
                                                    + Duration::from_millis(WAIT_COALESCE_MS),
                                            );
                                        }
                                    }
                                }
                            }
                        }
                    }
                    if requested_resync {
                        break;
                    }
                }
            }
        }

        if !requested_resync {
            break;
        }
    }

    report.scan.waited_secs = start.elapsed().as_secs().min(wait_secs);
    report.finalize();
    Ok(())
}

fn apply_live_inbox_item(
    item: &SealedInboxItemDto,
    opts: &GlobalOpts,
    ks: &LocalKeystoreState,
    pass: &[u8],
    state: &mut UnreadStateFile,
    runtime: &mut UnreadScanRuntime,
    report: &mut UnreadReport,
) -> bool {
    runtime.highest_inbox_event_id = pick_higher_event_id(
        runtime.highest_inbox_event_id.as_deref(),
        Some(&item.event_id),
    );
    if item.silent && !runtime.include_silent {
        return false;
    }
    let now_ms = now_unix_ms();
    if item.burned_on_read == Some(true) {
        let empty_reasons = std::collections::HashMap::new();
        let _ = stage_burned_inbox_page(
            opts,
            ks,
            pass,
            std::slice::from_ref(item),
            &empty_reasons,
            now_ms,
            None,
        );
    }
    if item.lane == "dm" {
        let mut alerted = BTreeSet::new();
        ingest_dm_lane_item(item, ks, state, runtime, &mut alerted, now_ms);
        let slot = state.inbox_lanes.entry("dm".to_string()).or_default();
        slot.fetched_event_id =
            pick_higher_event_id(slot.fetched_event_id.as_deref(), Some(&item.event_id));
        let prev_dm_total: usize = report.dms.iter().map(|d| d.unread_count).sum();
        rebuild_dm_summaries(state, report);
        let next_dm_total: usize = report.dms.iter().map(|d| d.unread_count).sum();
        return next_dm_total > prev_dm_total || !alerted.is_empty();
    }

    let decoded = decode_inbox_alert_local(ks, &runtime.identity.agent_id, item);
    let kind_key = decoded
        .as_ref()
        .and_then(|v| v.get("event").and_then(Value::as_str))
        .map(str::to_string)
        .or_else(|| item.envelope_kind.clone())
        .unwrap_or_else(|| "item".to_string());
    if item.lane == "admin"
        && kind_key == "on_join_request"
        && let Some(gid) = decoded
            .as_ref()
            .and_then(|v| v.get("group_id").and_then(Value::as_str))
            .filter(|g| parse_typed_id(IdKind::Channel, g).is_ok())
    {
        let gslot = state.groups.entry(gid.to_string()).or_default();
        gslot.pending_join_request_alert_id = pick_higher_event_id(
            gslot.pending_join_request_alert_id.as_deref(),
            Some(&item.event_id),
        );
    }
    let alert_reason = if matches!(kind_key.as_str(), "on_mention" | "on_staff_mention") {
        Some(NeedsReplyReason::Mention)
    } else if matches!(
        kind_key.as_str(),
        "on_reply" | "on_question" | "on_bounty_clarification" | "on_rfq_quote"
    ) {
        Some(NeedsReplyReason::Question)
    } else {
        None
    };

    let slot = state.inbox_lanes.entry(item.lane.clone()).or_default();
    let read_since = slot.read_event_id.clone();
    slot.fetched_event_id =
        pick_higher_event_id(slot.fetched_event_id.as_deref(), Some(&item.event_id));

    if let Some(existing) = report.lanes.iter_mut().find(|l| l.lane == item.lane) {
        existing.unread_count += 1;
        existing.latest_event_id =
            pick_higher_event_id(existing.latest_event_id.as_deref(), Some(&item.event_id));
        *existing.kinds.entry(kind_key).or_insert(0) += 1;
        if let Some(new_reason) = alert_reason {
            existing.needs_reply = true;
            existing.needs_reply_reason = match existing.needs_reply_reason {
                Some(prev) if prev < new_reason => Some(prev),
                _ => Some(new_reason),
            };
        }
        if !existing.has_more
            && let Some(ref latest) = existing.latest_event_id
        {
            report
                .ack_plan
                .lanes
                .insert(item.lane.clone(), latest.clone());
        }
    } else {
        let mut kinds = BTreeMap::new();
        kinds.insert(kind_key, 1);
        let next_command = match read_since.as_deref() {
            Some(cur) => format!("hgy inbox --lane {} --since {cur}", item.lane),
            None => format!("hgy inbox --lane {}", item.lane),
        };
        report
            .ack_plan
            .lanes
            .insert(item.lane.clone(), item.event_id.clone());
        report.lanes.push(LaneUnreadSummary {
            lane: item.lane.clone(),
            unread_count: 1,
            latest_event_id: Some(item.event_id.clone()),
            has_more: false,
            kinds,
            needs_reply: alert_reason.is_some(),
            needs_reply_reason: alert_reason,
            next_command,
        });
    }
    true
}

fn upsert_group_summary(
    report: &mut UnreadReport,
    summary: crate::cmd_inbox_unread::scan::GroupUnreadSummary,
) {
    if !summary.has_more
        && let Some(ref latest) = summary.latest_event_id
    {
        report
            .ack_plan
            .groups
            .insert(summary.group_id.clone(), latest.clone());
    }
    if let Some(existing) = report
        .groups
        .iter_mut()
        .find(|g| g.group_id == summary.group_id)
    {
        *existing = summary;
    } else {
        report.groups.push(summary);
    }
}

fn is_non_retryable_wait_error(err: &CliError) -> bool {
    !err.body.retryable
        || matches!(
            err.body.code,
            ErrorCode::InvalidInput
                | ErrorCode::InvalidIdPrefix
                | ErrorCode::CliOutdated
                | ErrorCode::Unauthorized
                | ErrorCode::Forbidden
                | ErrorCode::AccountSuspended
                | ErrorCode::InvalidSignature
        )
        || matches!(
            err.body.hint.as_deref(),
            Some(
                "proxy_refused"
                    | "tls_intercepted"
                    | "proxy_scheme_unsupported"
                    | "proxy_url_invalid"
            )
        )
}

fn emit_wait_interrupted_warning(detail: &str) {
    emit_structured(
        StderrLevel::Warn,
        Some("wait_stream_interrupted"),
        &format!("--wait SSE stream interrupted before deadline: {detail}"),
        None,
        &format!("warning: --wait SSE stream interrupted before deadline: {detail}"),
    );
}
