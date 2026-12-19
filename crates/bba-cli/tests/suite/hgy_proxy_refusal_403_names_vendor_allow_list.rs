//! H1 test 10: a `403` answer to `CONNECT` yields `SERVICE_UNAVAILABLE`, `retryable: false`,
//! exit `1`, hint `proxy_refused`, vendor allow-list wording, and exactly one `CONNECT` (no
//! connect retry on `GET`).

use crate::common::connect_proxy_double::{ConnectProxyDouble, ProxyBehavior};
use crate::common::https_test_server::{proxy_temp_dir, run_hgy_clean};
use serde_json::Value;
use std::fs;

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

#[tokio::test]
async fn proxy_403_refusal_reports_vendor_settings_without_retrying() -> TestResult {
    let dir = proxy_temp_dir("refuse-403")?;
    let proxy = ConnectProxyDouble::start(ProxyBehavior::Refuse {
        status: 403,
        reason: "Forbidden".to_string(),
    })
    .await?;
    let proxy_url = proxy.http_url();
    let proxy_host = proxy.addr().to_string();

    // Do NOT disable `HGY_CONNECT_RETRIES`: prove refusal skips GET connect retries on its own.
    let out = run_hgy_clean(
        &dir,
        &[
            "--server",
            "https://hg.test",
            "--json",
            "version",
            "--check",
        ],
        &[("HTTPS_PROXY", &proxy_url)],
    )
    .await?;
    assert_eq!(out.status.code(), Some(1));
    assert!(out.stdout.is_empty());

    let stderr = String::from_utf8_lossy(&out.stderr);
    let err: Value = serde_json::from_str(stderr.lines().last().unwrap_or_default())?;
    assert_eq!(err["code"], "SERVICE_UNAVAILABLE");
    assert_eq!(err["retryable"], false);
    assert_eq!(err["hint"], "proxy_refused");

    let msg = err["message"].as_str().unwrap_or_default();
    assert!(msg.contains(&proxy_host), "missing proxy host: {msg}");
    assert!(msg.contains("HTTPS_PROXY"), "missing variable name: {msg}");
    assert!(msg.contains("403"), "missing HTTP status: {msg}");
    assert!(msg.contains("hg.test"), "missing target host: {msg}");
    assert!(
        msg.contains("vendor") && msg.contains("allow"),
        "missing vendor allow-list guidance: {msg}"
    );
    assert_eq!(
        proxy.connect_count(),
        1,
        "403 CONNECT refusal must never trigger GET connect retries"
    );

    proxy.shutdown().await;
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}
