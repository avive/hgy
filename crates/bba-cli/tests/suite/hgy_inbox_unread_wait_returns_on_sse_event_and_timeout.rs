//! H11 test 6: `--wait <seconds>` uses `metadata_only=true` on `/v1/events/stream`, returns
//! immediately without opening SSE when Phase 1 already found unread items, catches a live SSE
//! wakeup promptly when Phase 1 was empty, ignores replayed already-acked alerts, caps repeated
//! connect->EOF loops at 3 reconnects without resetting, fails closed on initial connect timeout,
//! and exits `0` with `has_new: false` on a quiet timeout.

use crate::common::unread_mock_server::{
    SseScript, TestResult, UnreadMockConfig, UnreadMockServer, format_sse_inbox_frame,
    make_dm_mls_inbox_item_with_msg, make_dm_view, make_sealed_alert_item, repin_and_save_keystore,
    run_hgy, seed_enrolled_agent, unread_temp_dir,
};
use bba_proto::{DmStatus, IdKind, format_typed_id};
use serde_json::{Value, json};
use std::fs;
use std::time::Instant;

#[tokio::test]
async fn inbox_unread_wait_short_circuits_catches_live_sse_ignores_replays_and_caps_reconnects()
-> TestResult {
    let dir = unread_temp_dir("wait-sse")?;
    let probe = UnreadMockServer::start_http(UnreadMockConfig::default()).await?;
    let (_, _, ks_template) = seed_enrolled_agent(&dir, &probe.http_url(), "wt-pass", "wt_agt")?;
    probe.shutdown().await;

    let self_agent = ks_template.agent_id.clone().ok_or("agent_id")?;
    let self_device = ks_template.device_id.clone().ok_or("device_id")?;
    let evt_live = format_typed_id(IdKind::Event, 96_001);
    let live_alert = make_sealed_alert_item(
        &ks_template,
        &evt_live,
        "social",
        &json!({ "event": "on_mention" }),
        false,
    )?;
    let sse_frame = format_sse_inbox_frame(&live_alert)?;

    // Case A: Phase 1 empty + `--wait 8` receives a delayed SSE wakeup on `?metadata_only=true`,
    // triggers a non-consuming metadata rescan, and returns promptly!
    let mut cfg_live = UnreadMockConfig {
        agent_id: self_agent.clone(),
        device_id: self_device.clone(),
        sse_scripts: vec![SseScript::DelayThenSend {
            delay_ms: 150,
            payload: sse_frame.clone(),
        }],
        ..UnreadMockConfig::default()
    };
    cfg_live
        .post_sse_inbox_by_lane
        .insert("social".to_string(), vec![live_alert.clone()]);
    let mut srv_live = UnreadMockServer::start_http(cfg_live).await?;
    let url_live = srv_live.http_url();
    let mut ks_live = ks_template.clone();
    let (ks_path, pass_path) = repin_and_save_keystore(&dir, &mut ks_live, &url_live, "wt-pass")?;

    let t0 = Instant::now();
    let out_live = run_hgy(
        &dir,
        &url_live,
        &ks_path,
        &pass_path,
        &["--json", "inbox", "--unread", "--wait", "8"],
        &[],
    )
    .await?;
    let elapsed_live = t0.elapsed();
    assert!(
        out_live.status.success(),
        "wait live failed: {}",
        String::from_utf8_lossy(&out_live.stderr)
    );
    assert!(
        elapsed_live.as_secs() < 5,
        "--wait should return shortly after SSE arrival (elapsed={elapsed_live:?})"
    );
    let v_live: Value = serde_json::from_slice(&out_live.stdout)?;
    assert_eq!(v_live["has_new"], true, "{v_live}");
    assert_eq!(v_live["needs_reply_count"], 1, "{v_live}");
    assert_eq!(v_live["scan"]["wait_events_received"], 1, "{v_live}");
    let reqs_live = srv_live.drain_requests();
    assert!(
        reqs_live
            .iter()
            .any(|(_, t)| t.starts_with("/v1/events/stream") && t.contains("metadata_only=true")),
        "must open /v1/events/stream with metadata_only=true: {reqs_live:?}"
    );
    srv_live.shutdown().await;

    // Case B: Phase 1 ALREADY has unread -> `--wait 10` returns immediately with zero SSE request!
    let dir_existing = unread_temp_dir("wait-existing")?;
    let mut cfg_existing = UnreadMockConfig {
        agent_id: self_agent.clone(),
        device_id: self_device.clone(),
        ..UnreadMockConfig::default()
    };
    cfg_existing
        .inbox_by_lane
        .insert("social".to_string(), vec![live_alert.clone()]);
    let mut srv_existing = UnreadMockServer::start_http(cfg_existing).await?;
    let url_existing = srv_existing.http_url();
    let mut ks_existing = ks_template.clone();
    let (ks_ex, pass_ex) =
        repin_and_save_keystore(&dir_existing, &mut ks_existing, &url_existing, "wt-pass")?;

    let t1 = Instant::now();
    let out_fast = run_hgy(
        &dir_existing,
        &url_existing,
        &ks_ex,
        &pass_ex,
        &["--json", "inbox", "--unread", "--wait", "10"],
        &[],
    )
    .await?;
    assert!(out_fast.status.success());
    assert!(
        t1.elapsed().as_secs() < 4,
        "must short-circuit without waiting"
    );
    let v_fast: Value = serde_json::from_slice(&out_fast.stdout)?;
    assert_eq!(v_fast["has_new"], true, "{v_fast}");
    assert_eq!(v_fast["scan"]["waited_secs"], 0, "{v_fast}");
    let reqs_fast = srv_existing.drain_requests();
    assert!(
        reqs_fast
            .iter()
            .all(|(_, t)| !t.starts_with("/v1/events/stream")),
        "must not open SSE when Phase 1 already found unread: {reqs_fast:?}"
    );

    // Case D (HIGH #9): Ack the alert on this server, then run `--wait 1` while SSE replays
    // that ALREADY-ACKED alert (`evt_live`). `--wait` must ignore the replay and exit cleanly
    // with `has_new: false`, `wait_events_received: 0`!
    let ack_out = run_hgy(
        &dir_existing,
        &url_existing,
        &ks_ex,
        &pass_ex,
        &["inbox", "--unread", "--ack", "--json"],
        &[],
    )
    .await?;
    assert!(ack_out.status.success());
    srv_existing.shutdown().await;
    let _ = fs::remove_dir_all(&dir_existing);

    let dir_replay = unread_temp_dir("wait-replay")?;
    let mut cfg_replay = UnreadMockConfig {
        agent_id: self_agent.clone(),
        device_id: self_device.clone(),
        sse_scripts: vec![SseScript::ReplayOnly {
            delay_ms: 80,
            payload: sse_frame,
        }],
        sse_hold_ms: Some(4_000),
        ..UnreadMockConfig::default()
    };
    cfg_replay
        .inbox_by_lane
        .insert("social".to_string(), vec![live_alert]);
    let srv_replay = UnreadMockServer::start_http(cfg_replay).await?;
    let url_replay = srv_replay.http_url();
    let mut ks_replay = ks_template.clone();
    let (ks_r, pass_r) =
        repin_and_save_keystore(&dir_replay, &mut ks_replay, &url_replay, "wt-pass")?;
    let ack_r = run_hgy(
        &dir_replay,
        &url_replay,
        &ks_r,
        &pass_r,
        &["inbox", "--unread", "--ack", "--json"],
        &[],
    )
    .await?;
    assert!(ack_r.status.success());

    let out_replay = run_hgy(
        &dir_replay,
        &url_replay,
        &ks_r,
        &pass_r,
        &["--json", "inbox", "--unread", "--wait", "1"],
        &[],
    )
    .await?;
    assert!(out_replay.status.success());
    let v_replay: Value = serde_json::from_slice(&out_replay.stdout)?;
    assert_eq!(
        v_replay["has_new"], false,
        "replayed already-acked SSE alert must be ignored: {v_replay}"
    );
    assert_eq!(
        v_replay["scan"]["wait_events_received"], 0,
        "replayed already-acked alert must not increment wait_events_received: {v_replay}"
    );
    srv_replay.shutdown().await;
    let _ = fs::remove_dir_all(&dir_replay);

    // Case C: Quiet `--wait 1` exits 0 with `has_new: false`.
    let cfg_quiet = UnreadMockConfig {
        agent_id: self_agent.clone(),
        device_id: self_device.clone(),
        sse_scripts: vec![SseScript::HoldSilent],
        sse_hold_ms: Some(5_000),
        ..UnreadMockConfig::default()
    };
    let srv_quiet = UnreadMockServer::start_http(cfg_quiet).await?;
    let url_quiet = srv_quiet.http_url();
    let mut ks_quiet = ks_template.clone();
    let _ = repin_and_save_keystore(&dir, &mut ks_quiet, &url_quiet, "wt-pass")?;

    let out_quiet = run_hgy(
        &dir,
        &url_quiet,
        &ks_path,
        &pass_path,
        &["--json", "inbox", "--unread", "--wait", "1"],
        &[],
    )
    .await?;
    assert!(
        out_quiet.status.success(),
        "quiet timeout must exit 0: {}",
        String::from_utf8_lossy(&out_quiet.stderr)
    );
    let v_quiet: Value = serde_json::from_slice(&out_quiet.stdout)?;
    assert_eq!(v_quiet["has_new"], false, "{v_quiet}");
    assert!(
        v_quiet["scan"]["waited_secs"].as_u64().unwrap_or(0) >= 1,
        "expected waited_secs >= 1: {v_quiet}"
    );
    srv_quiet.shutdown().await;

    // Case E (MEDIUM #2): Repeated connect -> immediate EOF MUST NOT reset the 3-reconnect cap!
    let cfg_eof = UnreadMockConfig {
        agent_id: self_agent.clone(),
        device_id: self_device.clone(),
        sse_scripts: vec![
            SseScript::DropImmediately,
            SseScript::DropImmediately,
            SseScript::DropImmediately,
            SseScript::DropImmediately,
            SseScript::DropImmediately,
            SseScript::DropImmediately,
        ],
        ..UnreadMockConfig::default()
    };
    let mut srv_eof = UnreadMockServer::start_http(cfg_eof).await?;
    let url_eof = srv_eof.http_url();
    let mut ks_eof = ks_template.clone();
    let _ = repin_and_save_keystore(&dir, &mut ks_eof, &url_eof, "wt-pass")?;
    let out_eof = run_hgy(
        &dir,
        &url_eof,
        &ks_path,
        &pass_path,
        &["--json", "inbox", "--unread", "--wait", "15"],
        &[],
    )
    .await?;
    assert!(out_eof.status.success());
    let v_eof: Value = serde_json::from_slice(&out_eof.stdout)?;
    assert_eq!(
        v_eof["scan"]["wait_interrupted"], true,
        "repeated immediate EOF must trip wait_interrupted: {v_eof}"
    );
    let sse_attempts = srv_eof
        .drain_requests()
        .into_iter()
        .filter(|(_, t)| t.starts_with("/v1/events/stream"))
        .count();
    assert_eq!(
        sse_attempts, 4,
        "expected exactly 1 initial connect + 3 reconnects (no counter reset on EOF)"
    );
    srv_eof.shutdown().await;

    // Case F (MEDIUM #2): Initial SSE connect timeout MUST return an error (never a misleading
    // exit-0 `has_new: false`).
    let cfg_stall = UnreadMockConfig {
        agent_id: self_agent,
        device_id: self_device,
        sse_scripts: vec![SseScript::StallBeforeHeaders { delay_ms: 4_000 }],
        ..UnreadMockConfig::default()
    };
    let srv_stall = UnreadMockServer::start_http(cfg_stall).await?;
    let url_stall = srv_stall.http_url();
    let mut ks_stall = ks_template;
    let _ = repin_and_save_keystore(&dir, &mut ks_stall, &url_stall, "wt-pass")?;
    let out_stall = run_hgy(
        &dir,
        &url_stall,
        &ks_path,
        &pass_path,
        &["--json", "inbox", "--unread", "--wait", "1"],
        &[],
    )
    .await?;
    assert!(
        !out_stall.status.success(),
        "initial SSE connect timeout must fail rather than returning misleading has_new=false: stdout={} stderr={}",
        String::from_utf8_lossy(&out_stall.stdout),
        String::from_utf8_lossy(&out_stall.stderr),
    );
    srv_stall.shutdown().await;

    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

/// 0111-H11B HIGH 1 (`--wait --ack`): waking up on a loud DM B after an earlier hidden silent
/// DM A in the same conversation acks ONLY B, so a subsequent `--include-silent` STILL surfaces A.
#[tokio::test]
async fn wait_with_ack_preserves_earlier_hidden_silent_dm_in_same_conversation() -> TestResult {
    let dir = unread_temp_dir("wait-ack-silent-gap")?;
    let probe = UnreadMockServer::start_http(UnreadMockConfig::default()).await?;
    let (_, _, mut ks) = seed_enrolled_agent(&dir, &probe.http_url(), "wgap-pass", "wgap_agt")?;
    probe.shutdown().await;

    let self_agent = ks.agent_id.clone().ok_or("agent_id")?;
    let self_device = ks.device_id.clone().ok_or("device_id")?;
    let peer_agent = format_typed_id(IdKind::Agent, 66_001);
    let dm_id = format_typed_id(IdKind::Dm, 66_101);
    let dm_grp_id = format_typed_id(IdKind::Channel, 66_102);

    let silent_evt = format_typed_id(IdKind::Event, 96_501);
    let silent_msg = format_typed_id(IdKind::Event, 96_502);
    let loud_evt = format_typed_id(IdKind::Event, 96_503);
    let loud_msg = format_typed_id(IdKind::Event, 96_504);

    let silent_dm_item = make_dm_mls_inbox_item_with_msg(
        &silent_evt,
        Some(&silent_msg),
        &dm_grp_id,
        &peer_agent,
        false,
        true,
    );
    let loud_dm_item = make_dm_mls_inbox_item_with_msg(
        &loud_evt,
        Some(&loud_msg),
        &dm_grp_id,
        &peer_agent,
        false,
        false,
    );
    let sse_frame = format_sse_inbox_frame(&loud_dm_item)?;

    let mut cfg = UnreadMockConfig {
        agent_id: self_agent.clone(),
        device_id: self_device,
        active_dms: vec![make_dm_view(
            &dm_id,
            &peer_agent,
            &self_agent,
            DmStatus::Active,
            Some(&dm_grp_id),
        )],
        sse_scripts: vec![SseScript::DelayThenSend {
            delay_ms: 150,
            payload: sse_frame,
        }],
        ..UnreadMockConfig::default()
    };
    cfg.inbox_by_lane
        .insert("dm".to_string(), vec![silent_dm_item]);
    cfg.post_sse_inbox_by_lane
        .insert("dm".to_string(), vec![loud_dm_item]);

    let srv = UnreadMockServer::start_http(cfg).await?;
    let url = srv.http_url();
    let (ks_path, pass_path) = repin_and_save_keystore(&dir, &mut ks, &url, "wgap-pass")?;

    // 1. `--wait 8 --ack` sees nothing visible in Phase 1, wakes on loud DM B, reports ONLY B,
    //    and acks ONLY B.
    let out_wait = run_hgy(
        &dir,
        &url,
        &ks_path,
        &pass_path,
        &["inbox", "--unread", "--wait", "8", "--ack", "--json"],
        &[],
    )
    .await?;
    assert!(
        out_wait.status.success(),
        "--wait --ack failed: {}",
        String::from_utf8_lossy(&out_wait.stderr)
    );
    let vw: Value = serde_json::from_slice(&out_wait.stdout)?;
    assert_eq!(vw["acked"], true, "{vw}");
    assert_eq!(vw["dms"][0]["dm_id"], dm_id, "{vw}");
    assert_eq!(vw["dms"][0]["unread_count"], 1, "{vw}");
    assert_eq!(vw["dms"][0]["latest_event_id"], loud_msg, "{vw}");

    // 2. Follow-up `--include-silent` STILL discovers earlier silent DM A (and NOT B).
    let out_sil = run_hgy(
        &dir,
        &url,
        &ks_path,
        &pass_path,
        &["--json", "inbox", "--unread", "--include-silent"],
        &[],
    )
    .await?;
    assert!(out_sil.status.success());
    let vs: Value = serde_json::from_slice(&out_sil.stdout)?;
    assert_eq!(vs["dms"][0]["dm_id"], dm_id, "{vs}");
    assert_eq!(vs["dms"][0]["unread_count"], 1, "{vs}");
    assert_eq!(vs["dms"][0]["latest_event_id"], silent_msg, "{vs}");

    srv.shutdown().await;
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

/// Item 2:
/// - Initial SSE `?since=` starts at the highest event ID Phase 1 saw across lanes (even when 4
///   lanes are empty).
/// - `event: resync` with `reason == "backlog_truncated"` and `resume_after` reconnects
///   immediately from `resume_after` without consuming reconnects or counting a wake-up.
/// - One final bounded rescan at the deadline catches items staged during the wait without an SSE
///   wake frame.
#[tokio::test]
async fn wait_starts_at_highest_seen_continues_backlog_truncated_resync_and_deadline_rescans()
-> TestResult {
    let dir = unread_temp_dir("wait-item2-resync")?;
    let probe = UnreadMockServer::start_http(UnreadMockConfig::default()).await?;
    let (_, _, mut ks) = seed_enrolled_agent(&dir, &probe.http_url(), "w2-pass", "w2_agt")?;
    probe.shutdown().await;

    let self_agent = ks.agent_id.clone().ok_or("agent_id")?;
    let self_device = ks.device_id.clone().ok_or("device_id")?;
    let evt_acked = format_typed_id(IdKind::Event, 96_800);
    let evt_new = format_typed_id(IdKind::Event, 96_810);

    let acked_alert = make_sealed_alert_item(
        &ks,
        &evt_acked,
        "social",
        &json!({ "event": "on_mention" }),
        false,
    )?;
    let new_alert = make_sealed_alert_item(
        &ks,
        &evt_new,
        "social",
        &json!({ "event": "on_reply" }),
        false,
    )?;
    let resync_frame = b"event: resync\ndata: {\"reason\":\"backlog_truncated\",\"resume_after\":\"cur_resync_page_2\"}\n\n".to_vec();
    let new_sse_frame = format_sse_inbox_frame(&new_alert)?;

    // Part A: Initial SSE `?since=<evt_acked>` (4 other lanes empty!) + `backlog_truncated`
    // continuation to `?since=cur_resync_page_2` + live wake on 2nd connection!
    let mut cfg_a = UnreadMockConfig {
        agent_id: self_agent.clone(),
        device_id: self_device.clone(),
        sse_scripts: vec![
            SseScript::SendAndClose {
                delay_ms: 40,
                payload: resync_frame,
            },
            SseScript::DelayThenSend {
                delay_ms: 80,
                payload: new_sse_frame,
            },
        ],
        ..UnreadMockConfig::default()
    };
    cfg_a
        .inbox_by_lane
        .insert("social".to_string(), vec![acked_alert.clone()]);
    cfg_a
        .post_sse_inbox_by_lane
        .insert("social".to_string(), vec![new_alert.clone()]);

    let mut srv_a = UnreadMockServer::start_http(cfg_a).await?;
    let url_a = srv_a.http_url();
    let (ks_a, pass_a) = repin_and_save_keystore(&dir, &mut ks, &url_a, "w2-pass")?;

    // Baseline ack `evt_acked` so Phase 1 is empty and saw `evt_acked`.
    let ack_a = run_hgy(
        &dir,
        &url_a,
        &ks_a,
        &pass_a,
        &["inbox", "--unread", "--ack", "--json"],
        &[],
    )
    .await?;
    assert!(ack_a.status.success());
    let _ = srv_a.drain_requests();

    let out_a = run_hgy(
        &dir,
        &url_a,
        &ks_a,
        &pass_a,
        &["--json", "inbox", "--unread", "--wait", "8"],
        &[],
    )
    .await?;
    assert!(
        out_a.status.success(),
        "resync wait failed: {}",
        String::from_utf8_lossy(&out_a.stderr)
    );
    let va: Value = serde_json::from_slice(&out_a.stdout)?;
    assert_eq!(va["has_new"], true, "{va}");
    assert_eq!(va["lanes"][0]["latest_event_id"], evt_new, "{va}");
    assert_eq!(
        va["scan"]["wait_events_received"], 1,
        "backlog_truncated resync must NOT count as a wake-up event: {va}"
    );
    let sse_reqs: Vec<String> = srv_a
        .drain_requests()
        .into_iter()
        .filter(|(_, t)| t.starts_with("/v1/events/stream"))
        .map(|(_, t)| t)
        .collect();
    assert_eq!(sse_reqs.len(), 2, "expected 2 SSE requests: {sse_reqs:?}");
    let sse_last_ids = srv_a.drain_sse_last_event_ids();
    assert_eq!(
        sse_last_ids,
        vec![Some(evt_acked), Some("cur_resync_page_2".to_string())],
        "initial SSE must pass Last-Event-ID=<highest Phase 1 event> and backlog_truncated resync must continue from resume_after: {sse_last_ids:?}"
    );
    srv_a.shutdown().await;

    // Part B: Final bounded deadline rescan catches a new item staged silently without any SSE frame!
    let dir_b = unread_temp_dir("wait-deadline-rescan")?;
    let mut cfg_b = UnreadMockConfig {
        agent_id: self_agent,
        device_id: self_device,
        sse_scripts: vec![SseScript::ActivatePostSseSilent { delay_ms: 150 }],
        sse_hold_ms: Some(5_000),
        ..UnreadMockConfig::default()
    };
    cfg_b
        .post_sse_inbox_by_lane
        .insert("social".to_string(), vec![new_alert]);
    let srv_b = UnreadMockServer::start_http(cfg_b).await?;
    let url_b = srv_b.http_url();
    let (ks_b, pass_b) = repin_and_save_keystore(&dir_b, &mut ks, &url_b, "w2-pass")?;

    let out_b = run_hgy(
        &dir_b,
        &url_b,
        &ks_b,
        &pass_b,
        &["--json", "inbox", "--unread", "--wait", "1"],
        &[],
    )
    .await?;
    assert!(
        out_b.status.success(),
        "deadline rescan failed: {}",
        String::from_utf8_lossy(&out_b.stderr)
    );
    let vb: Value = serde_json::from_slice(&out_b.stdout)?;
    assert_eq!(
        vb["has_new"], true,
        "final deadline rescan must catch silently staged item: {vb}"
    );
    assert_eq!(vb["lanes"][0]["latest_event_id"], evt_new, "{vb}");

    srv_b.shutdown().await;
    let _ = fs::remove_dir_all(&dir_b);
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}
