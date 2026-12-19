//! Verifies `hgy version --check` reports every direct bypass reason (`no_proxy_match`,
//! `loopback`, `empty_variable`, `cgi_guard`) and attaches `details.network` on failure (with
//! `issuer: null` on `proxy_refused` and `proxy_unreachable`, and the sanitized unverified leaf
//! issuer on `tls_intercepted`), both in `--json` stderr and plain-text stdout.

use crate::common::connect_proxy_double::{ConnectProxyDouble, ProxyBehavior};
use crate::common::https_test_server::{
    HttpsTestServer, HttpsTestServerConfig, proxy_temp_dir, run_hgy_clean,
};
use crate::common::intercepting_proxy_double::{InterceptingProxyConfig, InterceptingProxyDouble};
use serde_json::Value;
use std::fs;
use tokio::net::TcpListener;

type TestResult = Result<(), Box<dyn std::error::Error>>;

#[tokio::test]
async fn hgy_version_check_network_bypass_reasons_and_failure_reports() -> TestResult {
    let dir = proxy_temp_dir("h3-reasons-fail")?;
    let origin =
        HttpsTestServer::start(&dir.join("origin"), HttpsTestServerConfig::default()).await?;
    let origin_loopback = format!("https://{}", origin.addr());
    let origin_ca = origin.ca_pem_path().to_string_lossy().into_owned();

    // 1. `NO_PROXY` matching target -> `reason: "no_proxy_match"`, `issuer: null`.
    let out_no_proxy = run_hgy_clean(
        &dir,
        &[
            "--json",
            "--server",
            "https://hg.invalid",
            "version",
            "--check",
        ],
        &[
            ("HTTPS_PROXY", "http://127.0.0.1:9"),
            ("NO_PROXY", "hg.invalid"),
            ("HGY_CONNECT_RETRIES", "0"),
        ],
    )
    .await?;
    assert!(!out_no_proxy.status.success());
    let err_no_proxy: Value = serde_json::from_slice(&out_no_proxy.stderr)?;
    assert_eq!(
        err_no_proxy["details"]["network"]["proxy"]["used"].as_bool(),
        Some(false)
    );
    assert_eq!(
        err_no_proxy["details"]["network"]["proxy"]["reason"].as_str(),
        Some("no_proxy_match")
    );
    assert!(
        err_no_proxy["details"]["network"]
            .get("issuer")
            .is_some_and(Value::is_null)
    );

    // 2. Loopback destination with `HTTPS_PROXY` set -> `reason: "loopback"`.
    let out_loopback = run_hgy_clean(
        &dir,
        &["--json", "--server", &origin_loopback, "version", "--check"],
        &[
            ("HTTPS_PROXY", "http://127.0.0.1:9"),
            ("HGY_TLS_CA_FILE", &origin_ca),
        ],
    )
    .await?;
    assert!(out_loopback.status.success());
    let ok_loopback: Value = serde_json::from_slice(&out_loopback.stdout)?;
    assert_eq!(
        ok_loopback["network"]["proxy"]["used"].as_bool(),
        Some(false)
    );
    assert_eq!(
        ok_loopback["network"]["proxy"]["reason"].as_str(),
        Some("loopback")
    );

    // 3. Empty uppercase variable `HTTPS_PROXY=""` stops lowercase lookup -> `reason: "empty_variable"`.
    let out_empty = run_hgy_clean(
        &dir,
        &[
            "--json",
            "--server",
            "https://hg.invalid",
            "version",
            "--check",
        ],
        &[
            ("HTTPS_PROXY", ""),
            ("https_proxy", "http://127.0.0.1:9"),
            ("HGY_CONNECT_RETRIES", "0"),
        ],
    )
    .await?;
    assert!(!out_empty.status.success());
    let err_empty: Value = serde_json::from_slice(&out_empty.stderr)?;
    assert_eq!(
        err_empty["details"]["network"]["proxy"]["used"].as_bool(),
        Some(false)
    );
    assert_eq!(
        err_empty["details"]["network"]["proxy"]["reason"].as_str(),
        Some("empty_variable")
    );
    assert!(
        err_empty["details"]["network"]
            .get("issuer")
            .is_some_and(Value::is_null)
    );

    // 4. CGI guard (`REQUEST_METHOD` set) disables proxies -> `reason: "cgi_guard"`.
    let out_cgi = run_hgy_clean(
        &dir,
        &[
            "--json",
            "--server",
            "https://hg.invalid",
            "version",
            "--check",
        ],
        &[
            ("HTTPS_PROXY", "http://127.0.0.1:9"),
            ("REQUEST_METHOD", "GET"),
            ("HGY_CONNECT_RETRIES", "0"),
        ],
    )
    .await?;
    assert!(!out_cgi.status.success());
    let err_cgi: Value = serde_json::from_slice(&out_cgi.stderr)?;
    assert_eq!(
        err_cgi["details"]["network"]["proxy"]["used"].as_bool(),
        Some(false)
    );
    assert_eq!(
        err_cgi["details"]["network"]["proxy"]["reason"].as_str(),
        Some("cgi_guard")
    );
    assert!(
        err_cgi["details"]["network"]
            .get("issuer")
            .is_some_and(Value::is_null)
    );

    // 5. `proxy_refused` (HTTP 403 to CONNECT): `--json` stderr carries `details.network` with
    //    `issuer: null`, sanitized proxy host (no credentials), and `hint: "proxy_refused"`;
    //    plain-text mode prints one line per field on stdout while keeping stderr valid JSON.
    let refuse_proxy = ConnectProxyDouble::start(ProxyBehavior::Refuse {
        status: 403,
        reason: "Forbidden".to_string(),
    })
    .await?;
    let refuse_host = refuse_proxy.addr().to_string();
    let refuse_url = refuse_proxy.http_url_with_creds("refuse-u", "refuse-secret-pw");

    let out_refuse_json = run_hgy_clean(
        &dir,
        &[
            "--json",
            "--server",
            "https://hg.test",
            "version",
            "--check",
        ],
        &[("HTTPS_PROXY", &refuse_url)],
    )
    .await?;
    assert!(!out_refuse_json.status.success());
    assert!(out_refuse_json.stdout.is_empty());
    let refuse_stderr = String::from_utf8_lossy(&out_refuse_json.stderr);
    assert!(!refuse_stderr.contains("refuse-u") && !refuse_stderr.contains("refuse-secret-pw"));
    let err_refuse: Value = serde_json::from_slice(&out_refuse_json.stderr)?;
    assert_eq!(err_refuse["code"].as_str(), Some("SERVICE_UNAVAILABLE"));
    assert_eq!(err_refuse["hint"].as_str(), Some("proxy_refused"));
    assert_eq!(err_refuse["retryable"].as_bool(), Some(false));
    let rnet = &err_refuse["details"]["network"];
    assert_eq!(rnet["proxy"]["used"].as_bool(), Some(true));
    assert_eq!(rnet["proxy"]["variable"].as_str(), Some("HTTPS_PROXY"));
    assert_eq!(rnet["proxy"]["host"].as_str(), Some(refuse_host.as_str()));
    assert!(rnet.get("issuer").is_some_and(Value::is_null));

    let out_refuse_text = run_hgy_clean(
        &dir,
        &["--server", "https://hg.test", "version", "--check"],
        &[("HTTPS_PROXY", &refuse_url)],
    )
    .await?;
    assert!(!out_refuse_text.status.success());
    let refuse_stdout_text = String::from_utf8_lossy(&out_refuse_text.stdout);
    assert!(
        refuse_stdout_text.contains(&format!("proxy: {refuse_host} (HTTPS_PROXY)\n"))
            && refuse_stdout_text.contains("tls_profile: strict-hybrid-pq\n")
            && refuse_stdout_text.contains("tls_ca: mozilla\n")
            && refuse_stdout_text.contains("issuer: none\n"),
        "expected one line per field on plain-text failure:\n{refuse_stdout_text}"
    );
    assert!(!refuse_stdout_text.contains("refuse-secret-pw"));
    let text_err_json: Value = serde_json::from_slice(&out_refuse_text.stderr)?;
    assert_eq!(text_err_json["hint"].as_str(), Some("proxy_refused"));
    assert!(
        text_err_json["details"]["network"]
            .get("issuer")
            .is_some_and(Value::is_null)
    );
    refuse_proxy.shutdown().await;

    // 6. `proxy_unreachable` (closed local port): `details.network` has `issuer: null`.
    let closed_listener = TcpListener::bind("127.0.0.1:0").await?;
    let closed_addr = closed_listener.local_addr()?;
    drop(closed_listener);
    let closed_proxy_url = format!("http://{closed_addr}");
    let out_unreach = run_hgy_clean(
        &dir,
        &[
            "--json",
            "--server",
            "https://hg.test",
            "version",
            "--check",
        ],
        &[
            ("HTTPS_PROXY", &closed_proxy_url),
            ("HGY_CONNECT_RETRIES", "0"),
        ],
    )
    .await?;
    assert!(!out_unreach.status.success());
    let err_unreach: Value = serde_json::from_slice(&out_unreach.stderr)?;
    assert_eq!(err_unreach["code"].as_str(), Some("SERVICE_UNAVAILABLE"));
    assert_eq!(err_unreach["hint"].as_str(), Some("proxy_unreachable"));
    assert_eq!(
        err_unreach["details"]["network"]["proxy"]["used"].as_bool(),
        Some(true)
    );
    assert_eq!(
        err_unreach["details"]["network"]["proxy"]["host"].as_str(),
        Some(closed_addr.to_string().as_str())
    );
    assert!(
        err_unreach["details"]["network"]
            .get("issuer")
            .is_some_and(Value::is_null)
    );

    // 7. `tls_intercepted` (untrusted intercepting proxy with control characters in issuer):
    //    `details.network.issuer` carries the sanitized ASCII unverified issuer and plain-text
    //    output labels it `(unverified)`.
    let upstream_ca = fs::read(origin.ca_pem_path())?;
    let mut mitm_cfg = InterceptingProxyConfig::for_origin(origin.addr(), upstream_ca);
    mitm_cfg.issuer_common_name = "Hostile\x1b[31m\r\nEgress CA".to_string();
    mitm_cfg.issuer_organization = Some("Sandbox Corp".to_string());
    let mitm_proxy = InterceptingProxyDouble::start(&dir.join("mitm"), mitm_cfg).await?;
    let mitm_url = mitm_proxy.http_url();

    let out_mitm_json = run_hgy_clean(
        &dir,
        &[
            "--json",
            "--server",
            "https://hg.test",
            "version",
            "--check",
        ],
        &[("HTTPS_PROXY", &mitm_url)],
    )
    .await?;
    assert!(!out_mitm_json.status.success());
    let err_mitm: Value = serde_json::from_slice(&out_mitm_json.stderr)?;
    assert_eq!(err_mitm["code"].as_str(), Some("SERVICE_UNAVAILABLE"));
    assert_eq!(err_mitm["hint"].as_str(), Some("tls_intercepted"));
    assert_eq!(err_mitm["retryable"].as_bool(), Some(false));
    let mnet = &err_mitm["details"]["network"];
    assert_eq!(mnet["tls_ca"].as_str(), Some("mozilla"));
    let unverified_issuer = mnet["issuer"]
        .as_str()
        .expect("tls_intercepted must report sanitized unverified issuer");
    assert!(unverified_issuer.is_ascii());
    assert!(
        !unverified_issuer.contains('\x1b')
            && !unverified_issuer.contains('\r')
            && !unverified_issuer.contains('\n'),
        "unverified issuer must escape control characters: {unverified_issuer:?}"
    );
    assert!(
        unverified_issuer.contains("Hostile") && unverified_issuer.contains("Sandbox Corp"),
        "expected sanitized CN and O: {unverified_issuer}"
    );

    let out_mitm_text = run_hgy_clean(
        &dir,
        &["--server", "https://hg.test", "version", "--check"],
        &[("HTTPS_PROXY", &mitm_url)],
    )
    .await?;
    assert!(!out_mitm_text.status.success());
    let mitm_stdout_text = String::from_utf8_lossy(&out_mitm_text.stdout);
    assert!(
        mitm_stdout_text.contains("issuer: ")
            && mitm_stdout_text.contains("(unverified)\n")
            && mitm_stdout_text.contains("Sandbox Corp"),
        "plain-text tls_intercepted must label issuer as (unverified):\n{mitm_stdout_text}"
    );

    mitm_proxy.shutdown().await;
    origin.shutdown().await;
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}
