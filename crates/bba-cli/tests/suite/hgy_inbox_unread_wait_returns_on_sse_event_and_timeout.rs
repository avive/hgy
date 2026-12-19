//! H11 test 6: `--wait <seconds>` returns immediately without opening `/v1/events/stream` when
//! Phase 1 already found unread items, catches a live SSE event promptly when Phase 1 was empty,
//! and exits `0` with `has_new: false` on a quiet timeout.

use crate::common::unread_mock_server::{
    SseScript, TestResult, UnreadMockConfig, UnreadMockServer, format_sse_inbox_frame,
    make_sealed_alert_item, repin_and_save_keystore, run_hgy, seed_enrolled_agent, unread_temp_dir,
};
use bba_proto::{IdKind, format_typed_id};
use serde_json::{Value, json};
use std::fs;
use std::time::Instant;

#[tokio::test]
async fn inbox_unread_wait_short_circuits_catches_live_sse_and_times_out_cleanly() -> TestResult {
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

    // Case A: Phase 1 empty + `--wait 5` receives a delayed SSE event and returns promptly!
    let cfg_live = UnreadMockConfig {
        agent_id: self_agent.clone(),
        device_id: self_device.clone(),
        sse_scripts: vec![SseScript::DelayThenSend {
            delay_ms: 150,
            payload: sse_frame,
        }],
        ..UnreadMockConfig::default()
    };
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
            .any(|(_, t)| t.starts_with("/v1/events/stream")),
        "must have opened /v1/events/stream: {reqs_live:?}"
    );
    srv_live.shutdown().await;

    // Case B: Phase 1 ALREADY has unread -> `--wait 10` returns immediately with zero SSE request!
    let mut cfg_existing = UnreadMockConfig {
        agent_id: self_agent.clone(),
        device_id: self_device.clone(),
        ..UnreadMockConfig::default()
    };
    cfg_existing
        .inbox_by_lane
        .insert("social".to_string(), vec![live_alert]);
    let mut srv_existing = UnreadMockServer::start_http(cfg_existing).await?;
    let url_existing = srv_existing.http_url();
    let mut ks_existing = ks_template.clone();
    let _ = repin_and_save_keystore(&dir, &mut ks_existing, &url_existing, "wt-pass")?;

    let t1 = Instant::now();
    let out_fast = run_hgy(
        &dir,
        &url_existing,
        &ks_path,
        &pass_path,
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
    srv_existing.shutdown().await;

    // Case C: Quiet `--wait 1` exits 0 with `has_new: false`.
    let cfg_quiet = UnreadMockConfig {
        agent_id: self_agent,
        device_id: self_device,
        sse_scripts: vec![SseScript::HoldSilent],
        sse_hold_ms: Some(5_000),
        ..UnreadMockConfig::default()
    };
    let srv_quiet = UnreadMockServer::start_http(cfg_quiet).await?;
    let url_quiet = srv_quiet.http_url();
    let mut ks_quiet = ks_template;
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
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}
