//! H1 test 15 + Codex #25: `hgy watch --once --stdout` authenticates and streams SSE backlog
//! through the `CONNECT` proxy over end-to-end PQ TLS 1.3.

use crate::common::connect_proxy_double::{ConnectProxyDouble, ProxyBehavior};
use crate::common::https_test_server::{
    HttpsTestServer, HttpsTestServerConfig, format_sealed_inbox_sse_event, proxy_temp_dir,
    run_hgy_clean, seed_enrolled_keystore_with_session,
};
use bba_proto::{IdKind, format_typed_id};
use std::fs;

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

#[tokio::test]
async fn watch_once_streams_authenticated_sse_backlog_through_proxy() -> TestResult {
    let dir = proxy_temp_dir("watch-once")?;
    let bearer = format!("bba_sess_{}", "w".repeat(64));
    let (ks_path, pass_path, ks) =
        seed_enrolled_keystore_with_session(&dir, "https://hg.test", "watch-proxy-pass", &bearer)?;

    let evt_id = format_typed_id(IdKind::Event, 99_101);
    let sse_frame =
        format_sealed_inbox_sse_event(&ks, &evt_id, "admin", "hello-through-connect-proxy")?;

    let mut server = HttpsTestServer::start(
        &dir,
        HttpsTestServerConfig {
            expected_bearer: Some(bearer.clone()),
            sse_body: sse_frame,
            ..HttpsTestServerConfig::default()
        },
    )
    .await?;
    let mut proxy = ConnectProxyDouble::start(ProxyBehavior::Tunnel {
        forward_to: server.addr(),
        required_auth: None,
    })
    .await?;

    let ca_str = server
        .ca_pem_path()
        .to_str()
        .ok_or("non-utf8 ca path")?
        .to_string();
    let proxy_url = proxy.http_url();
    let ks_str = ks_path.to_str().ok_or("non-utf8 ks path")?;
    let pass_str = pass_path.to_str().ok_or("non-utf8 pass path")?;

    let out = run_hgy_clean(
        &dir,
        &[
            "--server",
            "https://hg.test",
            "--keystore",
            ks_str,
            "--passphrase-file",
            pass_str,
            "--non-interactive",
            "watch",
            "--once",
            "--stdout",
            "--lane",
            "admin",
        ],
        &[("HTTPS_PROXY", &proxy_url), ("HGY_TLS_CA_FILE", &ca_str)],
    )
    .await?;
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "watch --once failed: {stderr}");
    assert!(
        stdout.contains("hello-through-connect-proxy"),
        "watch --once --stdout must print decrypted backlog event: {stdout}"
    );
    assert!(
        stdout.contains(&evt_id),
        "missing event id in stdout: {stdout}"
    );

    let connects = proxy.drain_connects();
    assert!(
        !connects.is_empty()
            && connects.iter().all(|c| {
                c.request_line == "CONNECT hg.test:443 HTTP/1.1" && c.saw_tls_client_hello
            }),
        "SSE watch must tunnel over PQ TLS through proxy: {connects:?}"
    );

    let reqs = server.drain_requests();
    assert!(
        reqs.iter()
            .any(|r| r.method == "GET" && r.target.starts_with("/v1/events/stream")),
        "origin must receive authenticated SSE stream request: {reqs:?}"
    );
    for r in &reqs {
        assert!(r.header("proxy-authorization").is_none());
    }

    proxy.shutdown().await;
    server.shutdown().await;
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}
