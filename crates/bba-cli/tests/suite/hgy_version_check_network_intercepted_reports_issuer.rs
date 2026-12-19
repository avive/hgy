//! Verifies `hgy version --check` through a TLS-intercepting proxy whose CA is trusted via
//! `HGY_TLS_CA_FILE` succeeds and reports `"hg test egress CA"` as the verified leaf issuer.

use crate::common::https_test_server::{
    HttpsTestServer, HttpsTestServerConfig, proxy_temp_dir, run_hgy_clean,
};
use crate::common::intercepting_proxy_double::{InterceptingProxyConfig, InterceptingProxyDouble};
use serde_json::Value;
use std::fs;

type TestResult = Result<(), Box<dyn std::error::Error>>;

#[tokio::test]
async fn hgy_version_check_network_intercepted_reports_egress_ca_issuer() -> TestResult {
    let dir = proxy_temp_dir("h3-intercepted-issuer")?;
    let origin =
        HttpsTestServer::start(&dir.join("origin"), HttpsTestServerConfig::default()).await?;
    let upstream_ca = fs::read(origin.ca_pem_path())?;
    let cfg = InterceptingProxyConfig::for_origin(origin.addr(), upstream_ca);
    let proxy = InterceptingProxyDouble::start(&dir.join("proxy"), cfg).await?;
    let proxy_url = proxy.http_url();
    let proxy_host = proxy.addr().to_string();
    let egress_ca = proxy.ca_pem_path().to_string_lossy().into_owned();

    // 1. JSON mode reports proxy, `mozilla+file`, and verified egress CA issuer.
    let out_json = run_hgy_clean(
        &dir,
        &[
            "--json",
            "--server",
            "https://hg.test",
            "version",
            "--check",
        ],
        &[("HTTPS_PROXY", &proxy_url), ("HGY_TLS_CA_FILE", &egress_ca)],
    )
    .await?;
    assert!(
        out_json.status.success(),
        "version --check via trusted intercepting proxy failed: {}",
        String::from_utf8_lossy(&out_json.stderr)
    );
    let parsed: Value = serde_json::from_slice(&out_json.stdout)?;
    assert_eq!(parsed["server"]["status"].as_str(), Some("current"));
    assert_eq!(parsed["network"]["proxy"]["used"].as_bool(), Some(true));
    assert_eq!(
        parsed["network"]["proxy"]["variable"].as_str(),
        Some("HTTPS_PROXY")
    );
    assert_eq!(
        parsed["network"]["proxy"]["host"].as_str(),
        Some(proxy_host.as_str())
    );
    assert_eq!(parsed["network"]["tls_ca"].as_str(), Some("mozilla+file"));
    assert_eq!(
        parsed["network"]["tls_ca_file"].as_str(),
        Some(egress_ca.as_str())
    );
    let issuer = parsed["network"]["issuer"]
        .as_str()
        .expect("verified issuer must be reported");
    assert!(
        issuer.contains("hg test egress CA") && issuer.contains("Hyperground Test Egress"),
        "expected intercepting egress CA issuer, got: {issuer}"
    );

    // 2. Plain-text mode prints the verified egress CA issuer without `(unverified)`.
    let out_text = run_hgy_clean(
        &dir,
        &["--server", "https://hg.test", "version", "--check"],
        &[("HTTPS_PROXY", &proxy_url), ("HGY_TLS_CA_FILE", &egress_ca)],
    )
    .await?;
    assert!(out_text.status.success());
    let text = String::from_utf8_lossy(&out_text.stdout);
    assert!(
        text.contains("issuer: CN=hg test egress CA, O=Hyperground Test Egress\n"),
        "expected verified egress issuer line:\n{text}"
    );
    assert!(!text.contains("(unverified)"));

    proxy.shutdown().await;
    origin.shutdown().await;
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}
