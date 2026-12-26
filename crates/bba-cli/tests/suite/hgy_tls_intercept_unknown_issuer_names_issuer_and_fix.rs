//! Doc 17 §5.1 Test 16 (H5): behind a TLS-intercepting proxy with no `HGY_TLS_CA_FILE`, `hgy`
//! fails across HTTP (`version --check`), `signup`, and continuous `watch` (non-retryable, zero
//! GET retries, zero reconnect loops) with hint `tls_intercepted`, labeling the peer issuer
//! explicitly as unverified, escaping control/bidi characters and capping field length, never
//! falsely claiming `SSL_CERT_FILE` contains that issuer, and never suggesting copying or
//! opting into a missing, oversized, or invalid-PEM `SSL_CERT_FILE`.

use crate::common::https_test_server::{
    HttpsTestServer, HttpsTestServerConfig, proxy_temp_dir, run_hgy_clean,
    seed_enrolled_keystore_with_session, write_private_file,
};
use crate::common::intercepting_proxy_double::{InterceptingProxyConfig, InterceptingProxyDouble};
use serde_json::Value;
use std::fs;
use std::time::Duration;

type TestResult = Result<(), Box<dyn std::error::Error>>;

#[tokio::test]
async fn tls_intercept_unknown_issuer_names_sanitized_unverified_issuer_and_honest_fix()
-> TestResult {
    let dir = proxy_temp_dir("h5-unknown-issuer")?;
    let origin =
        HttpsTestServer::start(&dir.join("origin"), HttpsTestServerConfig::default()).await?;
    let upstream_ca = fs::read(origin.ca_pem_path())?;

    // Hostile issuer CN carrying ANSI escapes, CR/LF, bidi override, and >150 bytes.
    let hostile_cn = format!("Evil\x1b[31m\r\n\u{202e}Proxy {}", "A".repeat(160));
    let mut cfg = InterceptingProxyConfig::for_origin(origin.addr(), upstream_ca);
    cfg.issuer_common_name = hostile_cn;
    cfg.issuer_organization = Some("Hostile\x1b[0mOrg".to_string());

    let proxy = InterceptingProxyDouble::start(&dir.join("proxy"), cfg).await?;
    let proxy_url = proxy.http_url();

    // 1. HTTP (`version --check`) with valid regular `SSL_CERT_FILE` (not validated against chain):
    //    must fail with zero retries, `tls_intercepted`, sanitized unverified issuer, and honest
    //    provenance + opt-in line.
    let unrelated_ca_str = origin.ca_pem_path().to_string_lossy().into_owned();
    let ver_out = run_hgy_clean(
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
            ("SSL_CERT_FILE", &unrelated_ca_str),
        ],
    )
    .await?;
    assert_eq!(
        ver_out.status.code(),
        Some(1),
        "tls_intercepted must exit 1; stderr={}",
        String::from_utf8_lossy(&ver_out.stderr)
    );
    let ver_json: Value = serde_json::from_str(String::from_utf8_lossy(&ver_out.stderr).trim())?;
    assert_eq!(ver_json["code"].as_str(), Some("SERVICE_UNAVAILABLE"));
    assert_eq!(ver_json["retryable"].as_bool(), Some(false));
    assert_eq!(ver_json["hint"].as_str(), Some("tls_intercepted"));
    let ver_msg = ver_json["message"].as_str().unwrap_or("");
    assert!(
        ver_msg.contains("unverified peer certificate issuer:"),
        "must explicitly label issuer as unverified: {ver_msg}"
    );
    assert!(
        ver_msg.contains("Evil\\x1b[31m\\r\\n\\u{202e}Proxy")
            && ver_msg.contains("...")
            && !ver_msg.contains('\x1b')
            && !ver_msg.contains('\r')
            && !ver_msg.contains('\n')
            && !ver_msg.contains('\u{202e}'),
        "hostile control/bidi chars must be escaped and long CN capped: {ver_msg}"
    );
    assert!(
        ver_msg.contains("intercepted the TLS connection")
            && ver_msg.contains("not an hg server outage"),
        "must explain plainly that proxy intercepted TLS and not an hg outage: {ver_msg}"
    );
    assert!(
        ver_msg.contains("SSL_CERT_FILE")
            && ver_msg.contains("not validated against this certificate chain")
            && ver_msg.contains("refuses system/OS trust stores")
            && ver_msg.contains("export HGY_TLS_CA_FILE=\"$SSL_CERT_FILE\""),
        "must name SSL_CERT_FILE honestly without false provenance and note system trust refusal: {ver_msg}"
    );
    assert_eq!(
        proxy.connect_count(),
        1,
        "tls_intercepted must abort before GET connect retries"
    );

    // 2. `hgy signup` preserves `tls_intercepted` (`retryable: false`, exit 1) instead of
    //    overwriting with signup's generic retry hint.
    let signup_dir = dir.join("signup");
    fs::create_dir_all(&signup_dir)?;
    let pass_file = signup_dir.join("pass.txt");
    write_private_file(&pass_file, b"h5-signup-pass\n")?;
    let ks_file = signup_dir.join("keystore.json");
    let ks_str = ks_file.to_string_lossy().into_owned();
    let pass_str = pass_file.to_string_lossy().into_owned();

    let init_out = run_hgy_clean(
        &signup_dir,
        &[
            "--json",
            "--keystore",
            &ks_str,
            "--passphrase-file",
            &pass_str,
            "init",
            "--label",
            "h5-dev",
        ],
        &[],
    )
    .await?;
    assert!(
        init_out.status.success(),
        "hgy init failed: {}",
        String::from_utf8_lossy(&init_out.stderr)
    );

    let connects_before_signup = proxy.connect_count();
    let signup_out = run_hgy_clean(
        &signup_dir,
        &[
            "--json",
            "--server",
            "https://hg.test",
            "--keystore",
            &ks_str,
            "--passphrase-file",
            &pass_str,
            "signup",
            "--username",
            "h5signup",
            "--email",
            "h5-signup@example.com",
        ],
        &[("HTTPS_PROXY", &proxy_url)],
    )
    .await?;
    assert_eq!(
        signup_out.status.code(),
        Some(1),
        "signup behind untrusted proxy must exit 1; stderr={}",
        String::from_utf8_lossy(&signup_out.stderr)
    );
    let signup_json: Value =
        serde_json::from_str(String::from_utf8_lossy(&signup_out.stderr).trim())?;
    assert_eq!(signup_json["code"].as_str(), Some("SERVICE_UNAVAILABLE"));
    assert_eq!(signup_json["retryable"].as_bool(), Some(false));
    assert_eq!(signup_json["hint"].as_str(), Some("tls_intercepted"));
    let signup_msg = signup_json["message"].as_str().unwrap_or("");
    assert!(
        signup_msg.contains("intercepted the TLS connection")
            && signup_msg.contains("not an hg server outage")
            && signup_msg.contains("refuses system/OS trust stores")
            && signup_msg.contains("HGY_TLS_CA_FILE"),
        "default tls_intercepted branch must state interception, non-outage, system refusal, and HGY_TLS_CA_FILE: {signup_msg}"
    );
    assert_eq!(proxy.connect_count() - connects_before_signup, 1);

    // 3. Continuous `hgy watch` exits immediately on `tls_intercepted` without reconnecting.
    let bearer = format!("bba_sess_{}", "a".repeat(64));
    let (watch_ks, watch_pass, _) = seed_enrolled_keystore_with_session(
        &dir.join("watch"),
        "https://hg.test",
        "w-pass",
        &bearer,
    )?;
    let watch_ks_str = watch_ks.to_string_lossy().into_owned();
    let watch_pass_str = watch_pass.to_string_lossy().into_owned();
    let connects_before_watch = proxy.connect_count();
    let watch_out = tokio::time::timeout(
        Duration::from_secs(10),
        run_hgy_clean(
            &dir.join("watch"),
            &[
                "--json",
                "--server",
                "https://hg.test",
                "--keystore",
                &watch_ks_str,
                "--passphrase-file",
                &watch_pass_str,
                "watch",
                "--stdout",
                "--no-filter",
            ],
            &[("HTTPS_PROXY", &proxy_url)],
        ),
    )
    .await
    .map_err(|_| "continuous hgy watch hung in reconnect loop on tls_intercepted")??;
    assert_eq!(watch_out.status.code(), Some(1));
    let watch_stderr = String::from_utf8_lossy(&watch_out.stderr);
    let watch_json: Value = serde_json::from_str(watch_stderr.lines().last().unwrap_or(""))?;
    assert_eq!(watch_json["code"].as_str(), Some("SERVICE_UNAVAILABLE"));
    assert_eq!(watch_json["retryable"].as_bool(), Some(false));
    assert_eq!(watch_json["hint"].as_str(), Some("tls_intercepted"));
    assert_eq!(
        proxy.connect_count() - connects_before_watch,
        2,
        "continuous watch must exit immediately on tls_intercepted with zero reconnect loops (1 own device list + 1 watch)"
    );

    // 4. Unusable `SSL_CERT_FILE` (missing, oversized >1 MiB, invalid PEM) must report why it is
    //    unusable and NEVER suggest copying or pointing `HGY_TLS_CA_FILE=` at it.
    let missing_path = dir.join("does-not-exist.pem");
    let oversized_path = dir.join("oversized.pem");
    write_private_file(&oversized_path, &vec![b'x'; 1_048_577])?;
    let invalid_pem_path = dir.join("invalid.pem");
    write_private_file(&invalid_pem_path, b"not a pem certificate at all\n")?;

    for (label, path) in [
        ("missing", missing_path.as_path()),
        ("oversized", oversized_path.as_path()),
        ("invalid_pem", invalid_pem_path.as_path()),
    ] {
        let p_str = path.to_string_lossy().into_owned();
        let out = run_hgy_clean(
            &dir,
            &[
                "--json",
                "--server",
                "https://hg.test",
                "version",
                "--check",
            ],
            &[("HTTPS_PROXY", &proxy_url), ("SSL_CERT_FILE", &p_str)],
        )
        .await?;
        assert_eq!(out.status.code(), Some(1));
        let parsed: Value = serde_json::from_str(String::from_utf8_lossy(&out.stderr).trim())?;
        assert_eq!(parsed["hint"].as_str(), Some("tls_intercepted"));
        let msg = parsed["message"].as_str().unwrap_or("");
        assert!(
            msg.contains("unverified peer certificate issuer:")
                && msg.contains("SSL_CERT_FILE is set but unusable"),
            "[{label}] must report unverified issuer and unusable reason: {msg}"
        );
        assert!(
            !msg.contains("HGY_TLS_CA_FILE=")
                && !msg.contains("cat ")
                && !msg.contains("proxy-ca.pem"),
            "[{label}] unusable SSL_CERT_FILE must NEVER suggest copy or opt-in command: {msg}"
        );
    }

    assert_eq!(
        origin.request_count(),
        0,
        "origin must receive zero requests while interception CA is untrusted"
    );

    proxy.shutdown().await;
    origin.shutdown().await;
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}
