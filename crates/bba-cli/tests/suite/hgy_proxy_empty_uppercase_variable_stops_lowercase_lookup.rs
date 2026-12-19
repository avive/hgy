//! H1 test 7: an uppercase proxy variable set to `""` stops the search for its pair so the
//! lowercase variable is not read; with `ALL_PROXY` unset no proxy is used, and with `ALL_PROXY`
//! set the `ALL_PROXY` pair applies.

use crate::common::connect_proxy_double::{ConnectProxyDouble, ProxyBehavior};
use crate::common::https_test_server::{
    HttpsTestServer, HttpsTestServerConfig, proxy_temp_dir, run_hgy_clean,
};
use std::fs;

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

#[tokio::test]
async fn empty_uppercase_https_proxy_stops_lowercase_lookup() -> TestResult {
    let dir = proxy_temp_dir("empty-upper")?;
    let server = HttpsTestServer::start(&dir, HttpsTestServerConfig::default()).await?;
    let lower_proxy = ConnectProxyDouble::start(ProxyBehavior::Tunnel {
        forward_to: server.addr(),
        required_auth: None,
    })
    .await?;
    let all_proxy = ConnectProxyDouble::start(ProxyBehavior::Tunnel {
        forward_to: server.addr(),
        required_auth: None,
    })
    .await?;

    let ca_str = server
        .ca_pem_path()
        .to_str()
        .ok_or("non-utf8 ca path")?
        .to_string();
    let lower_url = lower_proxy.http_url();
    let all_url = all_proxy.http_url();
    let direct_target = format!("https://0.0.0.0:{}", server.addr().port());

    // 1. `HTTPS_PROXY=""` beside `https_proxy=...` with `ALL_PROXY` unset -> direct, zero proxy.
    let direct = run_hgy_clean(
        &dir,
        &["--server", &direct_target, "version", "--check", "--json"],
        &[
            ("HTTPS_PROXY", ""),
            ("https_proxy", &lower_url),
            ("HGY_TLS_CA_FILE", &ca_str),
        ],
    )
    .await?;
    assert!(
        direct.status.success(),
        "direct fallback with empty HTTPS_PROXY failed: {}",
        String::from_utf8_lossy(&direct.stderr)
    );
    assert_eq!(lower_proxy.connect_count(), 0);
    assert_eq!(server.request_count(), 1);

    // 2. `HTTPS_PROXY=""` beside `https_proxy=...` AND `ALL_PROXY=...` -> falls through to ALL_PROXY.
    let via_all = run_hgy_clean(
        &dir,
        &[
            "--server",
            "https://hg.test",
            "version",
            "--check",
            "--json",
        ],
        &[
            ("HTTPS_PROXY", ""),
            ("https_proxy", &lower_url),
            ("ALL_PROXY", &all_url),
            ("HGY_TLS_CA_FILE", &ca_str),
        ],
    )
    .await?;
    assert!(
        via_all.status.success(),
        "ALL_PROXY fallback with empty HTTPS_PROXY failed: {}",
        String::from_utf8_lossy(&via_all.stderr)
    );
    assert_eq!(lower_proxy.connect_count(), 0);
    assert_eq!(all_proxy.connect_count(), 1);
    assert_eq!(server.request_count(), 2);

    lower_proxy.shutdown().await;
    all_proxy.shutdown().await;
    server.shutdown().await;
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}
