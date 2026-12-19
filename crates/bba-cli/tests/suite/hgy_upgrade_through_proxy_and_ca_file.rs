//! Self-upgrade: `hgy upgrade` tunnels cleanly through a TLS-intercepting proxy when
//! `HGY_TLS_CA_FILE` trusts the proxy CA, and refuses with `tls_intercepted` when untrusted.
#![cfg(feature = "test-doubles")]

use crate::common::https_test_server::proxy_temp_dir;
use crate::common::intercepting_proxy_double::{InterceptingProxyConfig, InterceptingProxyDouble};
use crate::common::upgrade_release_server::{
    UpgradeReleaseConfig, UpgradeReleaseServer, copy_hgy_into_private_dir, run_hgy_binary,
};
use serde_json::Value;
use std::fs;

type TestResult = Result<(), Box<dyn std::error::Error>>;

#[tokio::test]
async fn hgy_upgrade_through_proxy_and_ca_file() -> TestResult {
    let dir = proxy_temp_dir("upgrade-proxy-ca")?;
    let install_dir = dir.join("install-bin");
    let home = dir.join("home");
    fs::create_dir_all(&home)?;
    let live_exe = copy_hgy_into_private_dir(&install_dir)?;

    let srv = UpgradeReleaseServer::start(
        &dir.join("origin"),
        UpgradeReleaseConfig {
            version_tag: "v9.9.9".to_string(),
            ..UpgradeReleaseConfig::default()
        },
    )
    .await?;
    let proxy = InterceptingProxyDouble::start(
        &dir.join("proxy-ca"),
        InterceptingProxyConfig {
            issuer_organization: None,
            ..InterceptingProxyConfig::for_origin(srv.addr(), fs::read(srv.ca_pem_path())?)
        },
    )
    .await?;
    let proxy_url = proxy.http_url();
    let proxy_ca = proxy.ca_pem_path().to_string_lossy().into_owned();
    let pk = srv.pubkey_pem_path().to_string_lossy().into_owned();

    // 1. Without HGY_TLS_CA_FILE, TLS interception fails closed with tls_intercepted.
    let out_untrusted = run_hgy_binary(
        &live_exe,
        &home,
        &["upgrade", "--json", "--server", "https://hg.test"],
        &[
            ("HTTPS_PROXY", &proxy_url),
            ("HGY_TEST_RELEASE_PUBKEY_FILE", &pk),
        ],
    )
    .await?;
    assert_eq!(out_untrusted.status.code(), Some(1));
    let err: Value = serde_json::from_slice(&out_untrusted.stderr)?;
    assert_eq!(err["code"], "SERVICE_UNAVAILABLE");
    assert_eq!(err["hint"], "tls_intercepted");

    // 2. With HGY_TLS_CA_FILE trusting the proxy CA, the entire upgrade succeeds.
    let out_ok = run_hgy_binary(
        &live_exe,
        &home,
        &["upgrade", "--json", "--server", "https://hg.test"],
        &[
            ("HTTPS_PROXY", &proxy_url),
            ("HGY_TLS_CA_FILE", &proxy_ca),
            ("HGY_TEST_RELEASE_PUBKEY_FILE", &pk),
        ],
    )
    .await?;
    assert!(
        out_ok.status.success(),
        "proxied upgrade with HGY_TLS_CA_FILE failed: {}",
        String::from_utf8_lossy(&out_ok.stderr)
    );
    let json: Value = serde_json::from_slice(&out_ok.stdout)?;
    assert_eq!(json["upgraded"], true);
    assert_eq!(json["to_version"], "9.9.9");
    assert!(proxy.connect_count() >= 4);

    let post_ver = run_hgy_binary(&live_exe, &home, &["version", "--json"], &[]).await?;
    assert!(post_ver.status.success());
    let ver_json: Value = serde_json::from_slice(&post_ver.stdout)?;
    assert_eq!(ver_json["cli_version"], "9.9.9");

    proxy.shutdown().await;
    srv.shutdown().await;
    Ok(())
}
