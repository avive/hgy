//! H1 test 1: `HTTPS_PROXY` tunnels both `GET` (`hgy version --check`) and `POST` (`hgy signup`)
//! to `https://hg.test`, and the proxy sees only `CONNECT hg.test:443` followed by PQ TLS 1.3 bytes.

use crate::common::connect_proxy_double::{ConnectProxyDouble, ProxyBehavior};
use crate::common::https_test_server::{
    HttpsTestServer, HttpsTestServerConfig, proxy_temp_dir, run_hgy_clean, seed_unenrolled_keystore,
};
use serde_json::Value;
use std::fs;

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

#[tokio::test]
async fn https_proxy_variable_tunnels_get_and_post_over_pq_tls() -> TestResult {
    let dir = proxy_temp_dir("upper-https")?;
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
        &[("HTTPS_PROXY", &proxy_url), ("HGY_TLS_CA_FILE", &ca_str)],
    )
    .await?;
    assert!(
        check.status.success(),
        "version --check failed: {}",
        String::from_utf8_lossy(&check.stderr)
    );
    let check_json: Value = serde_json::from_slice(&check.stdout)?;
    assert_eq!(check_json["server"]["status"], "current");

    let (ks_path, pass_path) = seed_unenrolled_keystore(&dir, "proxy-test-pass-1")?;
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
            "proxy1@example.com",
            "--username",
            "proxy_upper_https",
        ],
        &[("HTTPS_PROXY", &proxy_url), ("HGY_TLS_CA_FILE", &ca_str)],
    )
    .await?;
    assert!(
        signup.status.success(),
        "signup failed: {}",
        String::from_utf8_lossy(&signup.stderr)
    );
    let signup_stdout = String::from_utf8_lossy(&signup.stdout);
    let signup_json: Value = serde_json::from_slice(&signup.stdout)?;
    assert!(
        signup_json.get("signup_token").is_none(),
        "hgy signup --json must omit signup_token: {signup_json}"
    );
    assert!(
        !signup_stdout.contains("sgn_proxy_test_token_01"),
        "hgy signup --json stdout must not expose token: {signup_stdout}"
    );
    assert_eq!(signup_json["expires_in_secs"], 900);
    assert!(
        signup_json["next_command"].as_str().is_some_and(
            |s| s.contains("https://hg.test") && s.contains("verify --code <8-char-code>")
        ),
        "expected next_command in proxied signup --json: {signup_json}"
    );
    let loaded_ks = bba_cli::keystore::load_keystore(&ks_path, b"proxy-test-pass-1")
        .map_err(|e| format!("reload keystore: {e}"))?;
    assert_eq!(
        loaded_ks.pending_signup.as_ref().map(|p| p.token.as_str()),
        Some("sgn_proxy_test_token_01"),
        "proxied signup_token must be stored inside encrypted keystore"
    );

    let connects = proxy.drain_connects();
    assert_eq!(connects.len(), 2, "expected one CONNECT per CLI process");
    for c in &connects {
        assert_eq!(c.request_line, "CONNECT hg.test:443 HTTP/1.1");
        assert_eq!(c.host_header.as_deref(), Some("hg.test:443"));
        assert!(c.proxy_authorization.is_none());
        assert!(
            c.saw_tls_client_hello,
            "proxy must see TLS ClientHello bytes inside the tunnel: {c:?}"
        );
    }

    let reqs = server.drain_requests();
    assert_eq!(reqs.len(), 2);
    assert_eq!(reqs[0].method, "GET");
    assert_eq!(reqs[0].target, "/v1");
    assert_eq!(reqs[1].method, "POST");
    assert_eq!(reqs[1].target, "/v1/signup/request");

    proxy.shutdown().await;
    server.shutdown().await;
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}
