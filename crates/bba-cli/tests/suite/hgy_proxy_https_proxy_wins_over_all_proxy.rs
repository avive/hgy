//! H1 test 5: when both `HTTPS_PROXY` and `ALL_PROXY` are set, `HTTPS_PROXY` wins and the
//! `ALL_PROXY` proxy receives zero connections.

use crate::common::connect_proxy_double::{ConnectProxyDouble, ProxyBehavior};
use crate::common::https_test_server::{
    HttpsTestServer, HttpsTestServerConfig, proxy_temp_dir, run_hgy_clean,
};
use std::fs;

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

#[tokio::test]
async fn https_proxy_wins_over_all_proxy() -> TestResult {
    let dir = proxy_temp_dir("https-wins")?;
    let server = HttpsTestServer::start(&dir, HttpsTestServerConfig::default()).await?;
    let https_proxy = ConnectProxyDouble::start(ProxyBehavior::Tunnel {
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
    let https_url = https_proxy.http_url();
    let all_url = all_proxy.http_url();

    let out = run_hgy_clean(
        &dir,
        &[
            "--server",
            "https://hg.test",
            "version",
            "--check",
            "--json",
        ],
        &[
            ("HTTPS_PROXY", &https_url),
            ("ALL_PROXY", &all_url),
            ("HGY_TLS_CA_FILE", &ca_str),
        ],
    )
    .await?;
    assert!(
        out.status.success(),
        "version --check failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(https_proxy.connect_count(), 1);
    assert_eq!(all_proxy.connect_count(), 0);
    assert_eq!(server.request_count(), 1);

    https_proxy.shutdown().await;
    all_proxy.shutdown().await;
    server.shutdown().await;
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}
