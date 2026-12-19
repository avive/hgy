//! Regression test for 0111-S1 M4: when a proxy accepts TCP and stalls during `CONNECT`, outer
//! request timeouts (`hgy version --check`'s 3-second probe deadline) preserve `proxy_unreachable`
//! classification and name the proxy variable, whereas a timeout after `CONNECT 200` (while
//! waiting on the origin server) stays a generic origin timeout rather than `proxy_unreachable`.

use crate::common::connect_proxy_double::{ConnectProxyDouble, ProxyBehavior};
use crate::common::https_test_server::{
    HttpsTestServer, HttpsTestServerConfig, proxy_temp_dir, run_hgy_clean,
};
use serde_json::Value;
use std::fs;
use std::time::Instant;

type TestResult = Result<(), Box<dyn std::error::Error>>;

#[tokio::test]
async fn proxy_connect_timeout_preserves_proxy_unreachable_while_origin_timeout_stays_generic()
-> TestResult {
    let dir = proxy_temp_dir("m4-connect-timeout")?;

    // 1. Proxy accepts TCP and reads CONNECT, then stalls forever. `hgy version --check` hits its
    //    3-second outer timeout before the 10-second CONNECT timeout and MUST still classify as
    //    `proxy_unreachable` naming `HTTPS_PROXY` and the proxy host.
    let stall_proxy = ConnectProxyDouble::start(ProxyBehavior::StallConnect).await?;
    let stall_url = stall_proxy.http_url();
    let stall_host = stall_proxy.addr().to_string();

    let started = Instant::now();
    let out = run_hgy_clean(
        &dir,
        &[
            "--json",
            "--server",
            "https://hg.test",
            "version",
            "--check",
        ],
        &[("HTTPS_PROXY", &stall_url), ("HGY_CONNECT_RETRIES", "0")],
    )
    .await?;
    let elapsed = started.elapsed();
    assert_eq!(
        out.status.code(),
        Some(1),
        "stalled CONNECT must fail with exit 1; stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        elapsed.as_secs() < 9,
        "version --check should hit outer 3s timeout well before 10s CONNECT cap (took {elapsed:?})"
    );
    let parsed: Value = serde_json::from_str(String::from_utf8_lossy(&out.stderr).trim())?;
    assert_eq!(parsed["code"].as_str(), Some("SERVICE_UNAVAILABLE"));
    assert_eq!(parsed["retryable"].as_bool(), Some(true));
    assert_eq!(
        parsed["hint"].as_str(),
        Some("proxy_unreachable"),
        "outer timeout during CONNECT must keep proxy_unreachable hint: {parsed}"
    );
    let msg = parsed["message"].as_str().unwrap_or("");
    assert!(
        msg.contains("HTTPS_PROXY") && msg.contains(&stall_host),
        "message must name HTTPS_PROXY and proxy host: {msg}"
    );
    assert_eq!(stall_proxy.connect_count(), 1);
    stall_proxy.shutdown().await;

    // 2. Contrast: proxy answers `200 Connection Established` and PQ TLS completes, then the
    //    origin stalls for 30s. `hgy version --check` times out waiting on the origin and MUST NOT
    //    misclassify the origin timeout as `proxy_unreachable`.
    let stalling_origin = HttpsTestServer::start(
        &dir,
        HttpsTestServerConfig {
            stall_origin_response: true,
            ..HttpsTestServerConfig::default()
        },
    )
    .await?;
    let good_proxy = ConnectProxyDouble::start(ProxyBehavior::Tunnel {
        forward_to: stalling_origin.addr(),
        required_auth: None,
    })
    .await?;
    let good_url = good_proxy.http_url();
    let ca_str = stalling_origin.ca_pem_path().to_string_lossy().into_owned();

    let origin_out = run_hgy_clean(
        &dir,
        &[
            "--json",
            "--server",
            "https://hg.test",
            "version",
            "--check",
        ],
        &[
            ("HTTPS_PROXY", &good_url),
            ("HGY_TLS_CA_FILE", &ca_str),
            ("HGY_CONNECT_RETRIES", "0"),
        ],
    )
    .await?;
    assert_eq!(origin_out.status.code(), Some(1));
    let origin_parsed: Value =
        serde_json::from_str(String::from_utf8_lossy(&origin_out.stderr).trim())?;
    assert_eq!(origin_parsed["code"].as_str(), Some("SERVICE_UNAVAILABLE"));
    assert_ne!(
        origin_parsed["hint"].as_str(),
        Some("proxy_unreachable"),
        "origin response timeout after CONNECT 200 must NOT be classified as proxy_unreachable: {origin_parsed}"
    );
    assert_eq!(stalling_origin.request_count(), 1);

    good_proxy.shutdown().await;
    stalling_origin.shutdown().await;
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}
