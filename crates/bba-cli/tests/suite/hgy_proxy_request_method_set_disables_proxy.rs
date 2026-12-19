//! H1 test 8: setting `REQUEST_METHOD` (the CGI guard) disables every proxy variable and
//! connects directly.

use crate::common::connect_proxy_double::{ConnectProxyDouble, ProxyBehavior};
use crate::common::https_test_server::{
    HttpsTestServer, HttpsTestServerConfig, proxy_temp_dir, run_hgy_clean,
};
use std::fs;

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

#[tokio::test]
async fn request_method_env_disables_all_proxy_variables() -> TestResult {
    let dir = proxy_temp_dir("cgi-guard")?;
    let server = HttpsTestServer::start(&dir, HttpsTestServerConfig::default()).await?;
    let proxy = ConnectProxyDouble::start(ProxyBehavior::Tunnel {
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
    let direct_target = format!("https://0.0.0.0:{}", server.addr().port());

    let out = run_hgy_clean(
        &dir,
        &["--server", &direct_target, "version", "--check", "--json"],
        &[
            ("REQUEST_METHOD", "GET"),
            ("HTTPS_PROXY", &proxy_url),
            ("ALL_PROXY", &proxy_url),
            ("HGY_TLS_CA_FILE", &ca_str),
        ],
    )
    .await?;
    assert!(
        out.status.success(),
        "CGI guard direct connection failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(proxy.connect_count(), 0);
    assert_eq!(server.request_count(), 1);

    proxy.shutdown().await;
    server.shutdown().await;
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}
