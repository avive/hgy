//! H11 test 7: `--unread --wait` tunnels `/v1/events/stream` cleanly through an HTTP `CONNECT`
//! proxy over PQ TLS 1.3, reconnects cleanly after a mid-wait proxy idle drop, and aborts
//! immediately without retrying when the proxy refuses with `403`.

use crate::common::connect_proxy_double::{ConnectProxyDouble, ProxyBehavior};
use crate::common::unread_mock_server::{
    SseScript, TestResult, UnreadMockConfig, UnreadMockServer, format_sse_inbox_frame,
    make_sealed_alert_item, run_hgy, seed_enrolled_agent, unread_temp_dir,
};
use bba_proto::{IdKind, format_typed_id};
use serde_json::{Value, json};
use std::fs;
use std::time::Instant;

#[tokio::test]
async fn inbox_unread_wait_tunnels_proxy_reconnects_on_drop_and_aborts_on_403() -> TestResult {
    let dir = unread_temp_dir("wait-proxy")?;
    let (ks_path, pass_path, ks) =
        seed_enrolled_agent(&dir, "https://hg.test", "wp-pass", "wp_agt")?;
    let self_agent = ks.agent_id.clone().ok_or("agent_id")?;
    let self_device = ks.device_id.clone().ok_or("device_id")?;

    let evt_live = format_typed_id(IdKind::Event, 97_001);
    let live_alert = make_sealed_alert_item(
        &ks,
        &evt_live,
        "social",
        &json!({ "event": "on_mention" }),
        false,
    )?;
    let sse_frame = format_sse_inbox_frame(&live_alert)?;

    // 1. Tunnel through CONNECT proxy; first SSE stream drops immediately (simulating idle proxy
    //    reset), second SSE stream delivers the live alert cleanly!
    let mut cfg = UnreadMockConfig {
        agent_id: self_agent,
        device_id: self_device,
        sse_scripts: vec![
            SseScript::DropImmediately,
            SseScript::DelayThenSend {
                delay_ms: 120,
                payload: sse_frame,
            },
        ],
        ..UnreadMockConfig::default()
    };
    cfg.post_sse_inbox_by_lane
        .insert("social".to_string(), vec![live_alert]);
    let srv = UnreadMockServer::start_https(&dir, cfg).await?;
    let ca_str = srv
        .ca_pem_path()
        .ok_or("missing ca_pem_path")?
        .to_str()
        .ok_or("non-utf8 ca path")?
        .to_string();
    let mut proxy = ConnectProxyDouble::start(ProxyBehavior::Tunnel {
        forward_to: srv.addr(),
        required_auth: None,
    })
    .await?;
    let proxy_url = proxy.http_url();

    let out_ok = run_hgy(
        &dir,
        "https://hg.test",
        &ks_path,
        &pass_path,
        &["--json", "inbox", "--unread", "--wait", "8"],
        &[("HTTPS_PROXY", &proxy_url), ("HGY_TLS_CA_FILE", &ca_str)],
    )
    .await?;
    assert!(
        out_ok.status.success(),
        "wait over proxy failed: {}",
        String::from_utf8_lossy(&out_ok.stderr)
    );
    let v_ok: Value = serde_json::from_slice(&out_ok.stdout)?;
    assert_eq!(v_ok["has_new"], true, "{v_ok}");
    assert_eq!(v_ok["scan"]["wait_events_received"], 1, "{v_ok}");
    assert!(
        !proxy.drain_connects().is_empty(),
        "requests must tunnel through CONNECT proxy"
    );
    proxy.shutdown().await;
    srv.shutdown().await;

    // 2. Proxy `403` refusal MUST abort `--wait 30` immediately (non-retryable, < 4s).
    let refuse_proxy = ConnectProxyDouble::start(ProxyBehavior::Refuse {
        status: 403,
        reason: "Forbidden".to_string(),
    })
    .await?;
    let refuse_url = refuse_proxy.http_url();
    let t0 = Instant::now();
    let out_403 = run_hgy(
        &dir,
        "https://hg.test",
        &ks_path,
        &pass_path,
        &["--json", "inbox", "--unread", "--wait", "30"],
        &[("HTTPS_PROXY", &refuse_url), ("HGY_TLS_CA_FILE", &ca_str)],
    )
    .await?;
    assert!(
        !out_403.status.success(),
        "403 proxy refusal must fail closed"
    );
    assert!(
        t0.elapsed().as_secs() < 5,
        "403 refusal must abort immediately without waiting 30s"
    );
    let stderr_403 = String::from_utf8_lossy(&out_403.stderr);
    assert!(
        stderr_403.contains("proxy") || stderr_403.contains("403"),
        "stderr must name proxy refusal: {stderr_403}"
    );
    refuse_proxy.shutdown().await;

    let _ = fs::remove_dir_all(&dir);
    Ok(())
}
