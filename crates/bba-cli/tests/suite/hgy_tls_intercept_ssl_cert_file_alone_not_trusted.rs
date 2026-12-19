//! Doc 17 §5.1 Test 17 (H5): `SSL_CERT_FILE` (and `CURL_CA_BUNDLE`) naming the intercepting
//! proxy's CA, with `HGY_TLS_CA_FILE` unset, is NEVER trusted automatically.

use crate::common::https_test_server::{
    HttpsTestServer, HttpsTestServerConfig, proxy_temp_dir, run_hgy_clean,
};
use crate::common::intercepting_proxy_double::{InterceptingProxyConfig, InterceptingProxyDouble};
use serde_json::Value;
use std::fs;

type TestResult = Result<(), Box<dyn std::error::Error>>;

#[tokio::test]
async fn ssl_cert_file_and_curl_ca_bundle_alone_are_never_trusted() -> TestResult {
    let dir = proxy_temp_dir("h5-ssl-cert-not-trusted")?;
    let origin =
        HttpsTestServer::start(&dir.join("origin"), HttpsTestServerConfig::default()).await?;
    let upstream_ca = fs::read(origin.ca_pem_path())?;

    let proxy = InterceptingProxyDouble::start(
        &dir.join("proxy"),
        InterceptingProxyConfig::for_origin(origin.addr(), upstream_ca),
    )
    .await?;
    let proxy_url = proxy.http_url();
    let egress_ca = proxy.ca_pem_path().to_string_lossy().into_owned();

    for env_var in ["SSL_CERT_FILE", "CURL_CA_BUNDLE"] {
        let out = run_hgy_clean(
            &dir,
            &[
                "--json",
                "--server",
                "https://hg.test",
                "version",
                "--check",
            ],
            &[("HTTPS_PROXY", &proxy_url), (env_var, &egress_ca)],
        )
        .await?;
        assert_eq!(
            out.status.code(),
            Some(1),
            "{env_var} alone must still fail; stderr={}",
            String::from_utf8_lossy(&out.stderr)
        );
        let parsed: Value = serde_json::from_str(String::from_utf8_lossy(&out.stderr).trim())?;
        assert_eq!(parsed["code"].as_str(), Some("SERVICE_UNAVAILABLE"));
        assert_eq!(parsed["retryable"].as_bool(), Some(false));
        assert_eq!(parsed["hint"].as_str(), Some("tls_intercepted"));
        let msg = parsed["message"].as_str().unwrap_or("");
        assert!(
            msg.contains("hg test egress CA")
                && msg.contains(&format!("export HGY_TLS_CA_FILE=\"${env_var}\"")),
            "{env_var} diagnostic must name issuer and exact matched variable: {msg}"
        );
    }

    assert_eq!(
        origin.request_count(),
        0,
        "origin must receive zero requests without explicit HGY_TLS_CA_FILE"
    );

    proxy.shutdown().await;
    origin.shutdown().await;
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}
