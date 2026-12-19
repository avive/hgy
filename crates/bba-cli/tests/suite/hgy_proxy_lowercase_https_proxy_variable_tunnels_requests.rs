//! H1 test 2: lowercase `https_proxy` alone tunnels `GET` (`hgy version --check`) and `POST`
//! (`hgy signup`) to `https://hg.test`.

use crate::common::connect_proxy_double::{ConnectProxyDouble, ProxyBehavior};
use crate::common::https_test_server::{
    HttpsTestServer, HttpsTestServerConfig, proxy_temp_dir, run_hgy_clean, seed_unenrolled_keystore,
};
use serde_json::Value;
use std::fs;

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

#[tokio::test]
async fn lowercase_https_proxy_variable_tunnels_get_and_post() -> TestResult {
    let dir = proxy_temp_dir("lower-https")?;
    let mut server = HttpsTestServer::start(&dir, HttpsTestServerConfig::default()).await?;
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

    let check = run_hgy_clean(
        &dir,
        &[
            "--server",
            "https://hg.test",
            "version",
            "--check",
            "--json",
        ],
        &[("https_proxy", &proxy_url), ("HGY_TLS_CA_FILE", &ca_str)],
    )
    .await?;
    assert!(
        check.status.success(),
        "version --check failed: {}",
        String::from_utf8_lossy(&check.stderr)
    );
    let check_json: Value = serde_json::from_slice(&check.stdout)?;
    assert_eq!(check_json["server"]["status"], "current");

    let (ks_path, pass_path) = seed_unenrolled_keystore(&dir, "proxy-test-pass-2")?;
    let ks_str = ks_path.to_str().ok_or("non-utf8 ks path")?;
    let pass_str = pass_path.to_str().ok_or("non-utf8 pass path")?;
    let signup = run_hgy_clean(
        &dir,
        &[
            "--server",
            "https://hg.test",
            "--keystore",
            ks_str,
            "--passphrase-file",
            pass_str,
            "--non-interactive",
            "--json",
            "signup",
            "--email",
            "proxy2@example.com",
            "--username",
            "proxy_lower_https",
        ],
        &[("https_proxy", &proxy_url), ("HGY_TLS_CA_FILE", &ca_str)],
    )
    .await?;
    assert!(
        signup.status.success(),
        "signup failed: {}",
        String::from_utf8_lossy(&signup.stderr)
    );

    let connects = proxy.drain_connects();
    assert_eq!(connects.len(), 2);
    assert!(
        connects.iter().all(|c| {
            c.request_line == "CONNECT hg.test:443 HTTP/1.1" && c.saw_tls_client_hello
        })
    );

    let reqs = server.drain_requests();
    assert_eq!(reqs.len(), 2);
    assert_eq!(reqs[0].target, "/v1");
    assert_eq!(reqs[1].target, "/v1/signup/request");

    proxy.shutdown().await;
    server.shutdown().await;
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}
