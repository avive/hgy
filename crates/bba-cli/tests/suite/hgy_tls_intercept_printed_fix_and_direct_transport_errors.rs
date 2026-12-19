//! Verifies two CLI transport diagnostics contracts:
//! 1. The exact shell commands printed by `tls_intercepted` (`RegularValid` and `SymlinkValid`)
//!    export `HGY_TLS_CA_FILE` and succeed verbatim when executed in `/bin/sh` followed by
//!    `hgy version --check` in the same shell (with no separately injected `HGY_TLS_CA_FILE`),
//!    including re-running the symlink copy command when `proxy-ca.pem` already exists.
//! 2. Unclassified transport errors append the innermost `source()` detail (TCP connection
//!    refused, DNS lookup failure, expired certificate, classical-only TLS mismatch without
//!    leaking proxy credentials), and direct unknown-issuer TLS failures without a proxy carry
//!    the sanitized unverified issuer into `details.network.issuer` and plain-text `(unverified)`
//!    output without classifying as `tls_intercepted`.

use crate::common::https_test_server::{
    HttpsTestServer, HttpsTestServerConfig, proxy_temp_dir, run_hgy_clean,
};
use crate::common::intercepting_proxy_double::{InterceptingProxyConfig, InterceptingProxyDouble};
use serde_json::Value;
use std::fs;
use std::process::Stdio;
use tokio::net::TcpListener;
use tokio::process::Command;

type TestResult = Result<(), Box<dyn std::error::Error>>;

#[cfg(unix)]
#[tokio::test]
async fn tls_intercepted_printed_commands_work_verbatim_in_same_shell() -> TestResult {
    use std::os::unix::fs::{PermissionsExt as _, symlink};

    let dir = proxy_temp_dir("h5-printed-cmd")?;
    let origin =
        HttpsTestServer::start(&dir.join("origin"), HttpsTestServerConfig::default()).await?;
    let upstream_ca = fs::read(origin.ca_pem_path())?;

    let proxy = InterceptingProxyDouble::start(
        &dir.join("proxy"),
        InterceptingProxyConfig::for_origin(origin.addr(), upstream_ca),
    )
    .await?;
    let proxy_url = proxy.http_url();
    let regular_ca = proxy.ca_pem_path().to_string_lossy().into_owned();
    let hgy_bin = env!("CARGO_BIN_EXE_hgy");

    // 1. Regular CA bundle in `SSL_CERT_FILE`: extract exact printed command and run it +
    //    `hgy version --check` in ONE `/bin/sh -c` invocation (zero test-injected `HGY_TLS_CA_FILE`).
    let reg_err_out = run_hgy_clean(
        &dir,
        &[
            "--json",
            "--server",
            "https://hg.test",
            "version",
            "--check",
        ],
        &[("HTTPS_PROXY", &proxy_url), ("SSL_CERT_FILE", &regular_ca)],
    )
    .await?;
    assert_eq!(reg_err_out.status.code(), Some(1));
    let reg_err: Value = serde_json::from_slice(&reg_err_out.stderr)?;
    assert_eq!(reg_err["hint"].as_str(), Some("tls_intercepted"));
    let reg_msg = reg_err["message"].as_str().unwrap_or("");
    let reg_cmd = reg_msg
        .split_once("opt in explicitly with: ")
        .map(|(_, cmd)| cmd)
        .ok_or_else(|| format!("missing printed opt-in command in: {reg_msg}"))?;
    assert!(
        reg_cmd.starts_with("export HGY_TLS_CA_FILE="),
        "regular hint must export HGY_TLS_CA_FILE: {reg_cmd}"
    );

    let reg_home = dir.join("reg-home");
    fs::create_dir_all(&reg_home)?;
    let reg_shell_out = Command::new("/bin/sh")
        .env_clear()
        .env("HOME", &reg_home)
        .env("PATH", "/usr/bin:/bin")
        .env("HTTPS_PROXY", &proxy_url)
        .env("SSL_CERT_FILE", &regular_ca)
        .stdin(Stdio::null())
        .args([
            "-c",
            &format!("{reg_cmd} && \"{hgy_bin}\" --json --server https://hg.test version --check"),
        ])
        .output()
        .await?;
    assert!(
        reg_shell_out.status.success(),
        "verbatim regular printed command failed in sh: stderr={}",
        String::from_utf8_lossy(&reg_shell_out.stderr)
    );
    let reg_ok: Value = serde_json::from_slice(&reg_shell_out.stdout)?;
    assert_eq!(
        reg_ok["network"]["tls_ca"].as_str(),
        Some("mozilla+file"),
        "expected custom_file CA after printed export: {reg_ok}"
    );
    assert!(
        reg_ok["network"]["issuer"]
            .as_str()
            .is_some_and(|i| i.contains("hg test egress CA")),
        "expected verified egress issuer: {reg_ok}"
    );

    // 2. Symlinked CA bundle in `CURL_CA_BUNDLE`: extract exact printed command and run it +
    //    `hgy version --check` in ONE `/bin/sh -c` invocation on a fresh `$HOME`, then re-run
    //    the exact same command in a second fresh shell when `proxy-ca.pem` ALREADY exists.
    let ca_link = dir.join("egress-ca-link.pem");
    symlink(proxy.ca_pem_path(), &ca_link)?;
    let ca_link_str = ca_link.to_string_lossy().into_owned();

    let sym_err_out = run_hgy_clean(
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
            ("CURL_CA_BUNDLE", &ca_link_str),
        ],
    )
    .await?;
    assert_eq!(sym_err_out.status.code(), Some(1));
    let sym_err: Value = serde_json::from_slice(&sym_err_out.stderr)?;
    assert_eq!(sym_err["hint"].as_str(), Some("tls_intercepted"));
    let sym_msg = sym_err["message"].as_str().unwrap_or("");
    let sym_cmd = sym_msg
        .split_once("rotates its CA): ")
        .map(|(_, cmd)| cmd)
        .ok_or_else(|| format!("missing printed symlink copy command in: {sym_msg}"))?;
    assert!(
        sym_cmd.contains("export HGY_TLS_CA_FILE="),
        "symlink hint must export HGY_TLS_CA_FILE: {sym_cmd}"
    );

    let sym_home = dir.join("sym-home");
    fs::create_dir_all(&sym_home)?;
    let sym_script =
        format!("{sym_cmd} && \"{hgy_bin}\" --json --server https://hg.test version --check");

    for run_idx in 1..=2 {
        let sym_shell_out = Command::new("/bin/sh")
            .env_clear()
            .env("HOME", &sym_home)
            .env("PATH", "/usr/bin:/bin")
            .env("HTTPS_PROXY", &proxy_url)
            .env("CURL_CA_BUNDLE", &ca_link_str)
            .stdin(Stdio::null())
            .args(["-c", &sym_script])
            .output()
            .await?;
        assert!(
            sym_shell_out.status.success(),
            "verbatim symlink printed command failed on run {run_idx}: stderr={}",
            String::from_utf8_lossy(&sym_shell_out.stderr)
        );
        let sym_ok: Value = serde_json::from_slice(&sym_shell_out.stdout)?;
        assert_eq!(
            sym_ok["network"]["tls_ca"].as_str(),
            Some("mozilla+file"),
            "run {run_idx} expected custom_file CA after printed export: {sym_ok}"
        );
        assert!(
            sym_ok["network"]["issuer"]
                .as_str()
                .is_some_and(|i| i.contains("hg test egress CA")),
            "run {run_idx} expected verified egress issuer: {sym_ok}"
        );

        let copied_dir = sym_home.join(".hgy");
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
    }

    proxy.shutdown().await;
    origin.shutdown().await;
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

#[tokio::test]
async fn unclassified_transport_errors_append_innermost_source_and_direct_unknown_issuer()
-> TestResult {
    let dir = proxy_temp_dir("transport-source-and-issuer")?;

    // 1. Direct TCP connection refused appends OS error detail beyond `"client error (Connect)"`.
    let closed_listener = TcpListener::bind("127.0.0.1:0").await?;
    let closed_addr = closed_listener.local_addr()?;
    drop(closed_listener);
    let closed_url = format!("https://{closed_addr}");

    let refused_out = run_hgy_clean(
        &dir,
        &["--json", "--server", &closed_url, "version", "--check"],
        &[("HGY_CONNECT_RETRIES", "0")],
    )
    .await?;
    assert_eq!(refused_out.status.code(), Some(1));
    let refused_json: Value = serde_json::from_slice(&refused_out.stderr)?;
    assert_eq!(refused_json["code"].as_str(), Some("SERVICE_UNAVAILABLE"));
    assert!(refused_json["hint"].is_null());
    assert!(refused_json["details"]["network"]["issuer"].is_null());
    let refused_msg = refused_json["message"].as_str().unwrap_or("");
    let refused_suffix = refused_msg
        .split_once("client error (Connect): ")
        .map(|(_, s)| s)
        .ok_or_else(|| format!("expected innermost source after Connect error: {refused_msg}"))?;
    assert!(
        refused_suffix.to_ascii_lowercase().contains("refused")
            || refused_suffix.to_ascii_lowercase().contains("os error"),
        "expected TCP refused source detail, got: {refused_msg}"
    );

    // 2. Direct DNS failure appends DNS lookup source detail beyond `"client error (Connect)"`.
    let dns_out = run_hgy_clean(
        &dir,
        &[
            "--json",
            "--server",
            "https://nonexistent.hg.invalid",
            "version",
            "--check",
        ],
        &[("HGY_CONNECT_RETRIES", "0")],
    )
    .await?;
    assert_eq!(dns_out.status.code(), Some(1));
    let dns_json: Value = serde_json::from_slice(&dns_out.stderr)?;
    assert_eq!(dns_json["code"].as_str(), Some("SERVICE_UNAVAILABLE"));
    assert!(dns_json["hint"].is_null());
    assert!(dns_json["details"]["network"]["issuer"].is_null());
    let dns_msg = dns_json["message"].as_str().unwrap_or("");
    let dns_suffix = dns_msg
        .split_once("client error (Connect): ")
        .map(|(_, s)| s)
        .ok_or_else(|| format!("expected DNS source after Connect error: {dns_msg}"))?;
    assert!(
        !dns_suffix.trim().is_empty(),
        "expected non-empty DNS source detail, got: {dns_msg}"
    );

    // 3. Direct expired leaf certificate (CA trusted via `HGY_TLS_CA_FILE`) appends certificate
    //    validity error (`Expired`) and keeps `details.network.issuer` null.
    let expired_origin = HttpsTestServer::start(
        &dir.join("expired-origin"),
        HttpsTestServerConfig {
            expired_leaf: true,
            ..HttpsTestServerConfig::default()
        },
    )
    .await?;
    let expired_url = format!("https://{}", expired_origin.addr());
    let expired_ca = expired_origin.ca_pem_path().to_string_lossy().into_owned();

    let expired_out = run_hgy_clean(
        &dir,
        &["--json", "--server", &expired_url, "version", "--check"],
        &[
            ("HGY_TLS_CA_FILE", &expired_ca),
            ("HGY_CONNECT_RETRIES", "0"),
        ],
    )
    .await?;
    assert_eq!(expired_out.status.code(), Some(1));
    let expired_json: Value = serde_json::from_slice(&expired_out.stderr)?;
    assert_eq!(expired_json["code"].as_str(), Some("SERVICE_UNAVAILABLE"));
    assert!(expired_json["hint"].is_null());
    assert!(expired_json["details"]["network"]["issuer"].is_null());
    let expired_msg = expired_json["message"].as_str().unwrap_or("");
    assert!(
        expired_msg.contains("client error (Connect): ")
            && expired_msg.to_ascii_lowercase().contains("expired"),
        "expected expired certificate source detail, got: {expired_msg}"
    );
    expired_origin.shutdown().await;

    // 4. Proxied classical-only TLS failure with credential-bearing `HTTPS_PROXY` appends the
    //    innermost TLS source detail and NEVER leaks proxy credentials.
    let origin =
        HttpsTestServer::start(&dir.join("origin"), HttpsTestServerConfig::default()).await?;
    let upstream_ca = fs::read(origin.ca_pem_path())?;
    let mut classical_cfg = InterceptingProxyConfig::for_origin(origin.addr(), upstream_ca);
    classical_cfg.classical_only_downstream = true;
    let classical_proxy =
        InterceptingProxyDouble::start(&dir.join("classical-proxy"), classical_cfg).await?;
    let cred_proxy_url = format!(
        "http://proxy-user:super-secret-proxy-pw@{}",
        classical_proxy.addr()
    );
    let classical_ca = classical_proxy.ca_pem_path().to_string_lossy().into_owned();

    let classical_out = run_hgy_clean(
        &dir,
        &[
            "--json",
            "--server",
            "https://hg.test",
            "version",
            "--check",
        ],
        &[
            ("HTTPS_PROXY", &cred_proxy_url),
            ("HGY_TLS_CA_FILE", &classical_ca),
            ("HGY_CONNECT_RETRIES", "0"),
        ],
    )
    .await?;
    assert_eq!(classical_out.status.code(), Some(1));
    let classical_stderr = String::from_utf8_lossy(&classical_out.stderr);
    assert!(
        !classical_stderr.contains("proxy-user")
            && !classical_stderr.contains("super-secret-proxy-pw"),
        "proxy credentials must never appear in transport error output: {classical_stderr}"
    );
    let classical_json: Value = serde_json::from_str(classical_stderr.trim())?;
    let classical_msg = classical_json["message"].as_str().unwrap_or("");
    let classical_suffix = classical_msg
        .split_once("client error (Connect): ")
        .map(|(_, s)| s)
        .ok_or_else(|| format!("expected TLS source after Connect error: {classical_msg}"))?;
    assert!(
        !classical_suffix.trim().is_empty(),
        "expected non-empty TLS handshake source detail: {classical_msg}"
    );
    classical_proxy.shutdown().await;

    // 5. Direct unknown-issuer HTTPS origin (no proxy, no `HGY_TLS_CA_FILE`):
    //    - appends unknown-issuer source detail beyond `"client error (Connect)"`,
    //    - does NOT classify as `tls_intercepted` (`hint` is null),
    //    - carries the sanitized unverified issuer in `--json` `details.network.issuer`,
    //    - labels it `(unverified)` in plain-text `hgy version --check` stdout.
    let origin_url = format!("https://{}", origin.addr());
    let direct_json_out = run_hgy_clean(
        &dir,
        &["--json", "--server", &origin_url, "version", "--check"],
        &[("HGY_CONNECT_RETRIES", "0")],
    )
    .await?;
    assert_eq!(direct_json_out.status.code(), Some(1));
    let direct_json: Value = serde_json::from_slice(&direct_json_out.stderr)?;
    assert_eq!(direct_json["code"].as_str(), Some("SERVICE_UNAVAILABLE"));
    assert!(
        direct_json["hint"].is_null(),
        "direct unknown issuer with no proxy must NOT emit tls_intercepted: {direct_json}"
    );
    let direct_msg = direct_json["message"].as_str().unwrap_or("");
    assert!(
        direct_msg.contains("client error (Connect): ")
            && direct_msg.contains(
                "unknown certificate issuer (unverified peer certificate issuer: CN=hg test root CA, O=Hyperground Test)"
            ),
        "expected direct unknown issuer detail in message, got: {direct_msg}"
    );
    assert_eq!(
        direct_json["details"]["network"]["proxy"]["used"].as_bool(),
        Some(false)
    );
    assert_eq!(
        direct_json["details"]["network"]["issuer"].as_str(),
        Some("CN=hg test root CA, O=Hyperground Test")
    );

    let direct_text_out = run_hgy_clean(
        &dir,
        &["--server", &origin_url, "version", "--check"],
        &[("HGY_CONNECT_RETRIES", "0")],
    )
    .await?;
    assert_eq!(direct_text_out.status.code(), Some(1));
    let direct_stdout = String::from_utf8_lossy(&direct_text_out.stdout);
    assert!(
        direct_stdout.contains("issuer: CN=hg test root CA, O=Hyperground Test (unverified)\n"),
        "plain-text direct unknown issuer must carry (unverified) label:\n{direct_stdout}"
    );

    origin.shutdown().await;
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}
