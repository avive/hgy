//! Doc 17 §5.1 Test 20 (H5): a TLS-intercepting proxy that offers only classical TLS 1.3 key
//! exchange (`X25519` / `SECP256R1`) is refused even when `HGY_TLS_CA_FILE` trusts its CA:
//! strict post-quantum TLS 1.3 still holds.

use crate::common::https_test_server::{
    HttpsTestServer, HttpsTestServerConfig, proxy_temp_dir, run_hgy_clean,
};
use crate::common::intercepting_proxy_double::{InterceptingProxyConfig, InterceptingProxyDouble};
use serde_json::Value;
use std::fs;

type TestResult = Result<(), Box<dyn std::error::Error>>;

#[tokio::test]
async fn classical_only_intercepting_gateway_is_refused_even_when_ca_trusted() -> TestResult {
    let dir = proxy_temp_dir("h5-classical-only-refused")?;
    let origin =
        HttpsTestServer::start(&dir.join("origin"), HttpsTestServerConfig::default()).await?;
    let upstream_ca = fs::read(origin.ca_pem_path())?;

    let mut cfg = InterceptingProxyConfig::for_origin(origin.addr(), upstream_ca);
    cfg.classical_only_downstream = true;
    let proxy = InterceptingProxyDouble::start(&dir.join("proxy"), cfg).await?;
    let proxy_url = proxy.http_url();
    let egress_ca = proxy.ca_pem_path().to_string_lossy().into_owned();

    let out = run_hgy_clean(
        &dir,
        &[
            "--json",
            "--server",
            "https://hg.test",
            "version",
            "--check",
        ],
        &[
            ("HTTPS_PROXY", &proxy_url),
            ("HGY_TLS_CA_FILE", &egress_ca),
            ("HGY_CONNECT_RETRIES", "0"),
        ],
    )
    .await?;
    assert_eq!(
        out.status.code(),
        Some(1),
        "classical-only intercepting gateway must be refused; stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    let parsed: Value = serde_json::from_str(String::from_utf8_lossy(&out.stderr).trim())?;
    assert_eq!(parsed["code"].as_str(), Some("SERVICE_UNAVAILABLE"));
    assert_ne!(
        parsed["hint"].as_str(),
        Some("tls_intercepted"),
        "classical-only handshake failure must fail PQ key exchange, not unknown issuer: {parsed}"
    );
    assert!(
        proxy.downstream_tls_failures() >= 1,
        "proxy must observe downstream TLS handshake failure"
    );
    assert_eq!(
        origin.request_count(),
        0,
        "origin must receive zero requests through classical-only gateway"
    );

    proxy.shutdown().await;
    origin.shutdown().await;
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}
