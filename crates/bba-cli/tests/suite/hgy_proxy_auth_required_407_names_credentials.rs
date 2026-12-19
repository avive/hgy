//! H1 test 11: a `407` answer to `CONNECT` yields `SERVICE_UNAVAILABLE`, `retryable: false`,
//! exit `1`, hint `proxy_refused`, names the variable and proxy host, and says the proxy requires
//! credentials.

use crate::common::connect_proxy_double::{ConnectProxyDouble, ProxyBehavior};
use crate::common::https_test_server::{proxy_temp_dir, run_hgy_clean};
use serde_json::Value;
use std::fs;

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

#[tokio::test]
async fn proxy_407_auth_required_names_credentials_without_retrying() -> TestResult {
    let dir = proxy_temp_dir("refuse-407")?;
    let proxy = ConnectProxyDouble::start(ProxyBehavior::Refuse {
        status: 407,
        reason: "Proxy Authentication Required".to_string(),
    })
    .await?;
    let proxy_url = proxy.http_url();
    let proxy_host = proxy.addr().to_string();

    let out = run_hgy_clean(
        &dir,
        &[
            "--server",
            "https://hg.test",
            "--json",
            "version",
            "--check",
        ],
        &[("all_proxy", &proxy_url)],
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
    assert!(msg.contains("all_proxy"), "missing variable name: {msg}");
    assert!(msg.contains("407"), "missing HTTP status: {msg}");
    assert!(
        msg.contains("credentials"),
        "407 refusal must explain that the proxy requires credentials: {msg}"
    );
    assert_eq!(proxy.connect_count(), 1);

    proxy.shutdown().await;
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}
