//! Codex #16: malformed non-empty values on the selected proxy variable are rejected with
//! `INVALID_INPUT` (exit `2`) naming the variable and never its value, and never silently fall
//! back to `ALL_PROXY` or to a direct connection.

use crate::common::connect_proxy_double::{ConnectProxyDouble, ProxyBehavior};
use crate::common::https_test_server::{
    HttpsTestServer, HttpsTestServerConfig, proxy_temp_dir, run_hgy_clean,
};
use serde_json::Value;
use std::fs;

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

#[tokio::test]
async fn malformed_proxy_url_is_refused_without_fallback_or_echo() -> TestResult {
    let dir = proxy_temp_dir("malformed-url")?;
    let server = HttpsTestServer::start(&dir, HttpsTestServerConfig::default()).await?;
    let fallback_proxy = ConnectProxyDouble::start(ProxyBehavior::Tunnel {
        forward_to: server.addr(),
        required_auth: None,
    })
    .await?;

    let ca_str = server
        .ca_pem_path()
        .to_str()
        .ok_or("non-utf8 ca path")?
        .to_string();
    let fallback_url = fallback_proxy.http_url();
    let direct_target = format!("https://0.0.0.0:{}", server.addr().port());
    let proxy_port = fallback_proxy.addr().port();

    let extra_at_url = format!("http://bad_user:p@ss_secret@127.0.0.1:{proxy_port}");
    let bad_percent_url = format!("http://bad_user:bad_pass%ZZ@127.0.0.1:{proxy_port}");

    let cases: &[(&str, &str, &[&str], bool)] = &[
        (
            "HTTPS_PROXY",
            "http://bad_user:bad_pass@bad host:8080",
            &["bad_user", "bad_pass", "bad host"],
            true,
        ),
        (
            "HTTPS_PROXY",
            extra_at_url.as_str(),
            &["bad_user", "p@ss_secret"],
            true,
        ),
        (
            "ALL_PROXY",
            bad_percent_url.as_str(),
            &["bad_user", "bad_pass"],
            false,
        ),
        ("HTTPS_PROXY", "http://:8080", &[":8080"], true),
        ("HTTPS_PROXY", "   ", &[], true),
    ];

    for (var, bad_val, forbidden, set_all_fallback) in cases {
        let mut envs = vec![(*var, *bad_val), ("HGY_TLS_CA_FILE", ca_str.as_str())];
        if *set_all_fallback {
            envs.push(("ALL_PROXY", fallback_url.as_str()));
        }
        let out = run_hgy_clean(
            &dir,
            &["--server", &direct_target, "--json", "version", "--check"],
            &envs,
        )
        .await?;
        assert_eq!(out.status.code(), Some(2), "{var}={bad_val:?} must exit 2");
        assert!(out.stdout.is_empty());

        let stderr = String::from_utf8_lossy(&out.stderr);
        let err: Value = serde_json::from_str(stderr.lines().last().unwrap_or_default())?;
        assert_eq!(err["code"], "INVALID_INPUT");
        assert_eq!(err["retryable"], false);
        assert_eq!(err["hint"], "proxy_url_invalid");

        let msg = err["message"].as_str().unwrap_or_default();
        assert!(msg.contains(var), "error must name {var}: {msg}");
        for needle in *forbidden {
            assert!(
                !stderr.contains(needle),
                "malformed proxy error must never echo `{needle}`: {stderr}"
            );
        }
    }

    assert_eq!(
        fallback_proxy.connect_count(),
        0,
        "malformed HTTPS_PROXY must never fall back to ALL_PROXY"
    );
    assert_eq!(
        server.request_count(),
        0,
        "malformed proxy URL must never fall back to direct connection"
    );

    fallback_proxy.shutdown().await;
    server.shutdown().await;
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}
