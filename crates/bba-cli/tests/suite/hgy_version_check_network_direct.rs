//! Verifies `hgy version --check` network diagnostics for direct connections: loopback HTTPS
//! (`reason: "loopback"`, `tls_ca: "mozilla+file"`, verified leaf issuer), explicit pure-PQ
//! profile reporting, and non-loopback unset-proxy failure (`reason: "unset"`, `tls_ca: "mozilla"`,
//! `issuer: null`).

use crate::common::https_test_server::{
    HttpsTestServer, HttpsTestServerConfig, proxy_temp_dir, run_hgy_clean,
};
use serde_json::Value;
use std::fs;

type TestResult = Result<(), Box<dyn std::error::Error>>;

#[tokio::test]
async fn hgy_version_check_network_direct_reports_loopback_profile_and_unset() -> TestResult {
    let dir = proxy_temp_dir("h3-direct")?;
    let origin =
        HttpsTestServer::start(&dir.join("origin"), HttpsTestServerConfig::default()).await?;
    let origin_url = format!("https://{}", origin.addr());
    let ca_path = origin.ca_pem_path().to_string_lossy().into_owned();

    // 1. Direct loopback HTTPS with custom CA (`--json`).
    let out_json = run_hgy_clean(
        &dir,
        &["--json", "--server", &origin_url, "version", "--check"],
        &[("HGY_TLS_CA_FILE", &ca_path)],
    )
    .await?;
    assert!(
        out_json.status.success(),
        "direct loopback version --check --json failed: {}",
        String::from_utf8_lossy(&out_json.stderr)
    );
    let parsed: Value = serde_json::from_slice(&out_json.stdout)?;
    assert_eq!(parsed["server"]["status"].as_str(), Some("current"));
    let net = &parsed["network"];
    assert_eq!(net["proxy"]["used"].as_bool(), Some(false));
    assert_eq!(net["proxy"]["reason"].as_str(), Some("loopback"));
    assert!(net["proxy"].get("variable").is_none());
    assert!(net["proxy"].get("host").is_none());
    assert_eq!(net["tls_profile"].as_str(), Some("strict-hybrid-pq"));
    assert_eq!(net["tls_ca"].as_str(), Some("mozilla+file"));
    assert_eq!(net["tls_ca_file"].as_str(), Some(ca_path.as_str()));
    let issuer = net["issuer"]
        .as_str()
        .expect("verified issuer must be present on HTTPS success");
    assert!(
        issuer.contains("hg test root CA"),
        "expected test root CA issuer, got: {issuer}"
    );

    // 2. Plain-text output prints one line per network field.
    let out_text = run_hgy_clean(
        &dir,
        &["--server", &origin_url, "version", "--check"],
        &[("HGY_TLS_CA_FILE", &ca_path)],
    )
    .await?;
    assert!(
        out_text.status.success(),
        "direct loopback version --check text failed: {}",
        String::from_utf8_lossy(&out_text.stderr)
    );
    let text = String::from_utf8_lossy(&out_text.stdout);
    assert!(
        text.contains("proxy: direct (loopback)\n"),
        "missing proxy line:\n{text}"
    );
    assert!(
        text.contains("tls_profile: strict-hybrid-pq\n"),
        "missing tls_profile line:\n{text}"
    );
    assert!(
        text.contains(&format!("tls_ca: mozilla+file ({ca_path})\n")),
        "missing tls_ca line:\n{text}"
    );
    assert!(
        text.contains("issuer: ")
            && text.contains("hg test root CA")
            && !text.contains("(unverified)"),
        "expected verified issuer line:\n{text}"
    );

    // 3. Pure-PQ TLS profile override is reflected in `network.tls_profile`.
    let out_pure = run_hgy_clean(
        &dir,
        &["--json", "--server", &origin_url, "version", "--check"],
        &[
            ("HGY_TLS_CA_FILE", &ca_path),
            ("HGY_TLS_PROFILE", "strict-pure-mlkem1024"),
        ],
    )
    .await?;
    assert!(
        out_pure.status.success(),
        "pure-pq version --check failed: {}",
        String::from_utf8_lossy(&out_pure.stderr)
    );
    let pure_json: Value = serde_json::from_slice(&out_pure.stdout)?;
    assert_eq!(
        pure_json["network"]["tls_profile"].as_str(),
        Some("strict-pure-mlkem1024")
    );

    // 4. Non-loopback host with no proxy env vars set reports `reason: "unset"`,
    //    `tls_ca: "mozilla"`, and explicit `issuer: null` in the failure report.
    let out_unset = run_hgy_clean(
        &dir,
        &[
            "--json",
            "--server",
            "https://hg.invalid",
            "version",
            "--check",
        ],
        &[("HGY_CONNECT_RETRIES", "0")],
    )
    .await?;
    assert!(!out_unset.status.success());
    assert!(
        out_unset.stdout.is_empty(),
        "failed --json run must keep stdout empty"
    );
    let err_json: Value = serde_json::from_slice(&out_unset.stderr)?;
    let err_net = &err_json["details"]["network"];
    assert_eq!(err_net["proxy"]["used"].as_bool(), Some(false));
    assert_eq!(err_net["proxy"]["reason"].as_str(), Some("unset"));
    assert_eq!(err_net["tls_profile"].as_str(), Some("strict-hybrid-pq"));
    assert_eq!(err_net["tls_ca"].as_str(), Some("mozilla"));
    assert!(err_net.get("tls_ca_file").is_none());
    assert!(
        err_net.get("issuer").is_some_and(Value::is_null),
        "expected explicit issuer: null when no cert arrived: {err_json}"
    );

    // 5. Offline `hgy version --json` (without `--check`) does not emit `network`.
    let out_offline =
        run_hgy_clean(&dir, &["--json", "--server", &origin_url, "version"], &[]).await?;
    assert!(out_offline.status.success());
    let offline_json: Value = serde_json::from_slice(&out_offline.stdout)?;
    assert!(
        offline_json.get("network").is_none(),
        "offline version without --check should not include network object: {offline_json}"
    );

    origin.shutdown().await;
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}
