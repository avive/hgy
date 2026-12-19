//! H1 test 12: an unreachable proxy port yields `SERVICE_UNAVAILABLE`, `retryable: true`, exit
//! `1`, hint `proxy_unreachable`, naming the proxy variable and host (and respecting GET connect
//! retries).

use crate::common::https_test_server::{proxy_temp_dir, run_hgy_clean};
use serde_json::Value;
use std::fs;
use tokio::net::TcpListener;

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

#[tokio::test]
async fn unreachable_proxy_reports_variable_and_retryable_true() -> TestResult {
    let dir = proxy_temp_dir("unreachable")?;
    let probe = TcpListener::bind("127.0.0.1:0").await?;
    let dead_addr = probe.local_addr()?;
    drop(probe);

    let proxy_url = format!("http://{dead_addr}");
    let out = run_hgy_clean(
        &dir,
        &[
            "--server",
            "https://hg.test",
            "--json",
            "version",
            "--check",
        ],
        &[("ALL_PROXY", &proxy_url), ("HGY_CONNECT_RETRIES", "1")],
    )
    .await?;
    assert_eq!(out.status.code(), Some(1));
    assert!(out.stdout.is_empty());

    let stderr = String::from_utf8_lossy(&out.stderr);
    let err: Value = serde_json::from_str(stderr.lines().last().unwrap_or_default())?;
    assert_eq!(err["code"], "SERVICE_UNAVAILABLE");
    assert_eq!(err["retryable"], true);
    assert_eq!(err["hint"], "proxy_unreachable");

    let msg = err["message"].as_str().unwrap_or_default();
    assert!(msg.contains("ALL_PROXY"), "missing variable name: {msg}");
    assert!(
        msg.contains(&dead_addr.to_string()),
        "missing proxy host: {msg}"
    );
    assert!(
        msg.contains("after 1 connect retry"),
        "expected GET connect retry suffix on unreachable proxy: {msg}"
    );

    let _ = fs::remove_dir_all(&dir);
    Ok(())
}
