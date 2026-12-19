//! Verifies `hgy version --check` names the exact proxy environment variable (`all_proxy`) and
//! sanitized proxy `host:port` while never printing embedded proxy credentials in JSON or text.

use crate::common::connect_proxy_double::{ConnectProxyDouble, ProxyBehavior};
use crate::common::https_test_server::{
    HttpsTestServer, HttpsTestServerConfig, proxy_temp_dir, run_hgy_clean,
};
use serde_json::Value;
use std::fs;

type TestResult = Result<(), Box<dyn std::error::Error>>;

#[tokio::test]
async fn hgy_version_check_network_names_all_proxy_and_omits_credentials() -> TestResult {
    let dir = proxy_temp_dir("h3-proxy-var")?;
    let origin =
        HttpsTestServer::start(&dir.join("origin"), HttpsTestServerConfig::default()).await?;
    let user = "agent-proxy-user";
    let pass = "top-secret-proxy-token-99";
    let expected_auth = format!(
        "Basic {}",
        bba_proto::b64_encode(format!("{user}:{pass}").as_bytes())
    );
    let proxy = ConnectProxyDouble::start(ProxyBehavior::Tunnel {
        forward_to: origin.addr(),
        required_auth: Some(expected_auth),
    })
    .await?;
    let proxy_host = proxy.addr().to_string();
    let proxy_url = proxy.http_url_with_creds(user, pass);
    let ca_path = origin.ca_pem_path().to_string_lossy().into_owned();

    // 1. JSON mode reports `all_proxy` and `host` with zero credential leakage.
    let out_json = run_hgy_clean(
        &dir,
        &[
            "--json",
            "--server",
            "https://hg.test",
            "version",
            "--check",
        ],
        &[("all_proxy", &proxy_url), ("HGY_TLS_CA_FILE", &ca_path)],
    )
    .await?;
    assert!(
        out_json.status.success(),
        "version --check via all_proxy failed: {}",
        String::from_utf8_lossy(&out_json.stderr)
    );
    let stdout_str = String::from_utf8_lossy(&out_json.stdout);
    let stderr_str = String::from_utf8_lossy(&out_json.stderr);
    assert!(!stdout_str.contains(user) && !stdout_str.contains(pass));
    assert!(!stderr_str.contains(user) && !stderr_str.contains(pass));

    let parsed: Value = serde_json::from_slice(&out_json.stdout)?;
    assert_eq!(parsed["server"]["status"].as_str(), Some("current"));
    assert_eq!(parsed["network"]["proxy"]["used"].as_bool(), Some(true));
    assert_eq!(
        parsed["network"]["proxy"]["variable"].as_str(),
        Some("all_proxy")
    );
    assert_eq!(
        parsed["network"]["proxy"]["host"].as_str(),
        Some(proxy_host.as_str())
    );
    assert!(parsed["network"]["proxy"].get("reason").is_none());
    assert_eq!(
        parsed["network"]["tls_profile"].as_str(),
        Some("strict-hybrid-pq")
    );
    assert_eq!(parsed["network"]["tls_ca"].as_str(), Some("mozilla+file"));
    assert_eq!(
        parsed["network"]["tls_ca_file"].as_str(),
        Some(ca_path.as_str())
    );
    assert!(
        parsed["network"]["issuer"]
            .as_str()
            .is_some_and(|i| i.contains("hg test root CA")),
        "expected verified root CA issuer: {parsed}"
    );

    // 2. Plain-text mode prints proxy host + variable with zero credentials.
    let out_text = run_hgy_clean(
        &dir,
        &["--server", "https://hg.test", "version", "--check"],
        &[("all_proxy", &proxy_url), ("HGY_TLS_CA_FILE", &ca_path)],
    )
    .await?;
    assert!(out_text.status.success());
    let text = String::from_utf8_lossy(&out_text.stdout);
    assert!(!text.contains(user) && !text.contains(pass));
    assert!(
        text.contains(&format!("proxy: {proxy_host} (all_proxy)\n")),
        "expected proxy line in text output:\n{text}"
    );

    proxy.shutdown().await;
    origin.shutdown().await;
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}
