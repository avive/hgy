//! Doc 17 §5.1 Test 19 (H5): when `SSL_CERT_FILE` (and separately `CURL_CA_BUNDLE` alone, with
//! `SSL_CERT_FILE` unset) is a symlink to a verified regular valid-PEM bundle, `tls_intercepted`
//! names the exact matched variable (`$SSL_CERT_FILE` or `$CURL_CA_BUNDLE`) and suggests creating
//! `${HGY_HOME:-$HOME/.hgy}` (`0700`) and copying exclusively without clobbering into
//! `${HGY_HOME:-$HOME/.hgy}/proxy-ca.pem`; a broken symlink or symlink to an invalid/oversized
//! file suggests no copy.

use crate::common::https_test_server::{
    HttpsTestServer, HttpsTestServerConfig, proxy_temp_dir, run_hgy_clean, write_private_file,
};
use crate::common::intercepting_proxy_double::{InterceptingProxyConfig, InterceptingProxyDouble};
use serde_json::Value;
use std::fs;
use tokio::process::Command;

type TestResult = Result<(), Box<dyn std::error::Error>>;

#[cfg(unix)]
#[tokio::test]
async fn symlinked_ca_bundle_hint_names_exact_var_and_suggests_safe_copy() -> TestResult {
    use std::os::unix::fs::{PermissionsExt as _, symlink};

    let dir = proxy_temp_dir("h5-symlink-hint")?;
    let origin =
        HttpsTestServer::start(&dir.join("origin"), HttpsTestServerConfig::default()).await?;
    let upstream_ca = fs::read(origin.ca_pem_path())?;

    let proxy = InterceptingProxyDouble::start(
        &dir.join("proxy"),
        InterceptingProxyConfig::for_origin(origin.addr(), upstream_ca),
    )
    .await?;
    let proxy_url = proxy.http_url();

    let valid_link = dir.join("valid-ca-link.pem");
    symlink(proxy.ca_pem_path(), &valid_link)?;
    let valid_link_str = valid_link.to_string_lossy().into_owned();

    // 1. `SSL_CERT_FILE` symlinked to valid bundle -> names `$SSL_CERT_FILE` and safe copy cmd.
    let ssl_out = run_hgy_clean(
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
            ("SSL_CERT_FILE", &valid_link_str),
        ],
    )
    .await?;
    assert_eq!(ssl_out.status.code(), Some(1));
    let ssl_json: Value = serde_json::from_str(String::from_utf8_lossy(&ssl_out.stderr).trim())?;
    assert_eq!(ssl_json["hint"].as_str(), Some("tls_intercepted"));
    let ssl_msg = ssl_json["message"].as_str().unwrap_or("");
    let expected_ssl_cmd = "mkdir -p -m 700 \"${HGY_HOME:-$HOME/.hgy}\" && ([ -s \"${HGY_HOME:-$HOME/.hgy}/proxy-ca.pem\" ] || (umask 077 && set -C && cat \"$SSL_CERT_FILE\" > \"${HGY_HOME:-$HOME/.hgy}/proxy-ca.pem\")) && export HGY_TLS_CA_FILE=\"${HGY_HOME:-$HOME/.hgy}/proxy-ca.pem\"";
    assert!(
        ssl_msg.contains(expected_ssl_cmd)
            && !ssl_msg.contains("$CURL_CA_BUNDLE")
            && ssl_msg.contains("rotates its CA"),
        "SSL_CERT_FILE symlink hint mismatch: {ssl_msg}"
    );

    // 2. `CURL_CA_BUNDLE` alone (`SSL_CERT_FILE` unset) -> names `$CURL_CA_BUNDLE`, NEVER `$SSL_CERT_FILE`.
    let curl_out = run_hgy_clean(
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
            ("CURL_CA_BUNDLE", &valid_link_str),
        ],
    )
    .await?;
    assert_eq!(curl_out.status.code(), Some(1));
    let curl_json: Value = serde_json::from_str(String::from_utf8_lossy(&curl_out.stderr).trim())?;
    assert_eq!(curl_json["hint"].as_str(), Some("tls_intercepted"));
    let curl_msg = curl_json["message"].as_str().unwrap_or("");
    let expected_curl_cmd = "mkdir -p -m 700 \"${HGY_HOME:-$HOME/.hgy}\" && ([ -s \"${HGY_HOME:-$HOME/.hgy}/proxy-ca.pem\" ] || (umask 077 && set -C && cat \"$CURL_CA_BUNDLE\" > \"${HGY_HOME:-$HOME/.hgy}/proxy-ca.pem\")) && export HGY_TLS_CA_FILE=\"${HGY_HOME:-$HOME/.hgy}/proxy-ca.pem\"";
    assert!(
        curl_msg.contains(expected_curl_cmd) && !curl_msg.contains("SSL_CERT_FILE"),
        "CURL_CA_BUNDLE symlink hint must name CURL_CA_BUNDLE only: {curl_msg}"
    );

    // 3. Execute the suggested copy command with `HGY_HOME` unset: creates `0700` `$HOME/.hgy` and
    //    `0600` regular `proxy-ca.pem`, and `hgy` succeeds with `HGY_TLS_CA_FILE` pointing there.
    let fresh_home = dir.join("fresh-home");
    fs::create_dir_all(&fresh_home)?;
    let copy_status = Command::new("/bin/sh")
        .env_clear()
        .env("HOME", &fresh_home)
        .env("PATH", "/usr/bin:/bin")
        .env("CURL_CA_BUNDLE", &valid_link_str)
        .args([
            "-c",
            "mkdir -p -m 700 \"${HGY_HOME:-$HOME/.hgy}\" && (umask 077 && set -C && cat \"$CURL_CA_BUNDLE\" > \"${HGY_HOME:-$HOME/.hgy}/proxy-ca.pem\")",
        ])
        .status()
        .await?;
    assert!(copy_status.success(), "suggested copy snippet failed");

    let copied_dir = fresh_home.join(".hgy");
    let copied_ca = copied_dir.join("proxy-ca.pem");
    assert_eq!(
        fs::metadata(&copied_dir)?.permissions().mode() & 0o777,
        0o700
    );
    assert_eq!(
        fs::metadata(&copied_ca)?.permissions().mode() & 0o777,
        0o600
    );
    assert!(!fs::symlink_metadata(&copied_ca)?.file_type().is_symlink());

    let copied_ca_str = copied_ca.to_string_lossy().into_owned();
    let ok_out = run_hgy_clean(
        &fresh_home,
        &[
            "--json",
            "--server",
            "https://hg.test",
            "version",
            "--check",
        ],
        &[
            ("HTTPS_PROXY", &proxy_url),
            ("HGY_TLS_CA_FILE", &copied_ca_str),
        ],
    )
    .await?;
    assert!(
        ok_out.status.success(),
        "hgy with copied regular proxy-ca.pem failed: {}",
        String::from_utf8_lossy(&ok_out.stderr)
    );

    // 4. Broken symlink, symlink to invalid PEM, and symlink to >1 MiB file MUST NOT suggest copy.
    let broken_link = dir.join("broken-link.pem");
    symlink(dir.join("nonexistent-target.pem"), &broken_link)?;

    let bad_pem_target = dir.join("bad-pem-target.pem");
    write_private_file(&bad_pem_target, b"definitely not pem\n")?;
    let bad_pem_link = dir.join("bad-pem-link.pem");
    symlink(&bad_pem_target, &bad_pem_link)?;

    let big_target = dir.join("big-target.pem");
    write_private_file(&big_target, &vec![b'z'; 1_048_577])?;
    let big_link = dir.join("big-link.pem");
    symlink(&big_target, &big_link)?;

    for (label, link_path) in [
        ("broken", broken_link.as_path()),
        ("invalid_pem", bad_pem_link.as_path()),
        ("oversized", big_link.as_path()),
    ] {
        let link_str = link_path.to_string_lossy().into_owned();
        let out = run_hgy_clean(
            &dir,
            &[
                "--json",
                "--server",
                "https://hg.test",
                "version",
                "--check",
            ],
            &[("HTTPS_PROXY", &proxy_url), ("SSL_CERT_FILE", &link_str)],
        )
        .await?;
        assert_eq!(out.status.code(), Some(1));
        let parsed: Value = serde_json::from_str(String::from_utf8_lossy(&out.stderr).trim())?;
        assert_eq!(parsed["hint"].as_str(), Some("tls_intercepted"));
        let msg = parsed["message"].as_str().unwrap_or("");
        assert!(
            msg.contains("SSL_CERT_FILE is set but unusable")
                && !msg.contains("cat ")
                && !msg.contains("proxy-ca.pem")
                && !msg.contains("HGY_TLS_CA_FILE="),
            "[{label}] unusable symlink must NEVER suggest copy or opt-in: {msg}"
        );
    }

    proxy.shutdown().await;
    origin.shutdown().await;
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}
