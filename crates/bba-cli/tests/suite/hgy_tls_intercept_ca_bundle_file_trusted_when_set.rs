//! Doc 17 §5.1 Test 18 (H5): `HGY_TLS_CA_FILE` naming a full system-sized CA bundle (~220 KB,
//! Debian root certificates plus the intercepting proxy's CA — larger than the 64 KiB server cap)
//! succeeds through the TLS-intercepting proxy over strict PQ TLS 1.3.

use crate::common::https_test_server::{
    HttpsTestServer, HttpsTestServerConfig, proxy_temp_dir, run_hgy_clean, write_private_file,
};
use crate::common::intercepting_proxy_double::{InterceptingProxyConfig, InterceptingProxyDouble};
use serde_json::Value;
use std::fs;
use std::path::PathBuf;

type TestResult = Result<(), Box<dyn std::error::Error>>;

#[tokio::test]
async fn hgy_tls_ca_file_trusts_full_system_sized_bundle_behind_intercepting_proxy() -> TestResult {
    let dir = proxy_temp_dir("h5-full-bundle")?;
    let origin =
        HttpsTestServer::start(&dir.join("origin"), HttpsTestServerConfig::default()).await?;
    let upstream_ca = fs::read(origin.ca_pem_path())?;

    let proxy = InterceptingProxyDouble::start(
        &dir.join("proxy"),
        InterceptingProxyConfig::for_origin(origin.addr(), upstream_ca),
    )
    .await?;
    let proxy_url = proxy.http_url();

    // Concatenate the real Debian system root bundle (~222 KB) with the intercepting proxy's CA.
    let debian_bundle_path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../bba-crypto/tests/fixtures/debian-ca-certificates.crt");
    let mut bundle = fs::read(&debian_bundle_path)?;
    if !bundle.ends_with(b"\n") {
        bundle.push(b'\n');
    }
    bundle.extend_from_slice(proxy.ca_pem().as_bytes());
    assert!(
        bundle.len() > 180_000,
        "test bundle must exceed Muse's 181 KB bundle size (got {} bytes)",
        bundle.len()
    );

    let bundle_path = dir.join("egress-ca-bundle.pem");
    write_private_file(&bundle_path, &bundle)?;
    let bundle_str = bundle_path.to_string_lossy().into_owned();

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
            ("HGY_TLS_CA_FILE", &bundle_str),
        ],
    )
    .await?;
    assert!(
        ver_out.status.success(),
        "version --check with 222 KB bundle failed: {}",
        String::from_utf8_lossy(&ver_out.stderr)
    );
    let ver_json: Value = serde_json::from_slice(&ver_out.stdout)?;
    assert_eq!(ver_json["server"]["status"].as_str(), Some("current"));
    assert!(
        origin.request_count() >= 1,
        "origin must receive proxied PQ TLS 1.3 request"
    );

    // Also verify a POST (`hgy signup`) succeeds end to end through the intercepting proxy.
    let signup_dir = dir.join("signup");
    fs::create_dir_all(&signup_dir)?;
    let ks_path = signup_dir.join("keystore.json");
    let pass_path = signup_dir.join("pass.txt");
    write_private_file(&pass_path, b"h5-bundle-pass\n")?;
    let ks_str = ks_path.to_string_lossy().into_owned();
    let pass_str = pass_path.to_string_lossy().into_owned();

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
            "h5-bundle-dev",
        ],
        &[],
    )
    .await?;
    assert!(init_out.status.success());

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
            "h5bundle",
            "--email",
            "h5-bundle@example.com",
        ],
        &[
            ("HTTPS_PROXY", &proxy_url),
            ("HGY_TLS_CA_FILE", &bundle_str),
        ],
    )
    .await?;
    assert!(
        signup_out.status.success(),
        "signup through intercepting proxy with full bundle failed: {}",
        String::from_utf8_lossy(&signup_out.stderr)
    );
    let signup_stdout = String::from_utf8_lossy(&signup_out.stdout);
    let signup_json: Value = serde_json::from_slice(&signup_out.stdout)?;
    assert!(
        signup_json.get("signup_token").is_none(),
        "hgy signup --json must omit signup_token through intercepting proxy: {signup_json}"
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
        "expected next_command from origin through intercepting proxy: {signup_json}"
    );
    let loaded_ks = bba_cli::keystore::load_keystore(&ks_path, b"h5-bundle-pass")
        .map_err(|e| format!("reload keystore: {e}"))?;
    assert!(
        loaded_ks
            .pending_signup
            .as_ref()
            .is_some_and(|p| !p.token.is_empty()),
        "expected pending_signup token stored in keystore through intercepting proxy"
    );

    proxy.shutdown().await;
    origin.shutdown().await;
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}
