//! H1 test 9: an `https://` loopback destination (`127.0.0.1` and `localhost`) bypasses
//! `HTTPS_PROXY` even when `NO_PROXY` is empty.

use crate::common::connect_proxy_double::{ConnectProxyDouble, ProxyBehavior};
use crate::common::https_test_server::{
    HttpsTestServer, HttpsTestServerConfig, proxy_temp_dir, run_hgy_clean,
};
use std::fs;

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

#[tokio::test]
async fn loopback_https_server_bypasses_proxy_with_empty_no_proxy() -> TestResult {
    let dir = proxy_temp_dir("loopback-bypass")?;
    let server = HttpsTestServer::start(&dir, HttpsTestServerConfig::default()).await?;
    let proxy = ConnectProxyDouble::start(ProxyBehavior::Refuse {
        status: 403,
        reason: "Forbidden".to_string(),
    })
    .await?;

    let ca_str = server
        .ca_pem_path()
        .to_str()
        .ok_or("non-utf8 ca path")?
        .to_string();
    let proxy_url = proxy.http_url();
    let port = server.addr().port();

    for origin in [
        format!("https://127.0.0.1:{port}"),
        format!("https://localhost:{port}"),
    ] {
        let out = run_hgy_clean(
            &dir,
            &["--server", &origin, "version", "--check", "--json"],
            &[
                ("HTTPS_PROXY", &proxy_url),
                ("NO_PROXY", ""),
                ("HGY_TLS_CA_FILE", &ca_str),
            ],
        )
        .await?;
        assert!(
            out.status.success(),
            "loopback origin {origin} must bypass proxy: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    assert_eq!(proxy.connect_count(), 0);
    assert_eq!(server.request_count(), 2);

    proxy.shutdown().await;
    server.shutdown().await;
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}
