//! Self-upgrade: requesting `--version <vX.Y.Z>` that is not hosted (`404`) exits `5` (`NOT_FOUND`).
#![cfg(feature = "test-doubles")]

use crate::common::https_test_server::proxy_temp_dir;
use crate::common::upgrade_release_server::{
    UpgradeReleaseConfig, UpgradeReleaseServer, copy_hgy_into_private_dir, run_hgy_binary,
};
use serde_json::Value;
use std::fs;

type TestResult = Result<(), Box<dyn std::error::Error>>;

#[tokio::test]
async fn hgy_upgrade_version_not_hosted_is_not_found() -> TestResult {
    let dir = proxy_temp_dir("upgrade-not-found")?;
    let install_dir = dir.join("install-bin");
    let home = dir.join("home");
    fs::create_dir_all(&home)?;
    let live_exe = copy_hgy_into_private_dir(&install_dir)?;

    let srv = UpgradeReleaseServer::start(
        &dir.join("server"),
        UpgradeReleaseConfig {
            version_tag: "v9.9.9".to_string(),
            omit_release_routes: true,
            ..UpgradeReleaseConfig::default()
        },
    )
    .await?;
    let url = srv.base_url();
    let ca = srv.ca_pem_path().to_string_lossy().into_owned();
    let pk = srv.pubkey_pem_path().to_string_lossy().into_owned();

    let out = run_hgy_binary(
        &live_exe,
        &home,
        &["upgrade", "--version", "v9.8.7", "--json", "--server", &url],
        &[
            ("HGY_TLS_CA_FILE", &ca),
            ("HGY_TEST_RELEASE_PUBKEY_FILE", &pk),
        ],
    )
    .await?;
    assert_eq!(out.status.code(), Some(5));
    let err: Value = serde_json::from_slice(&out.stderr)?;
    assert_eq!(err["code"], "NOT_FOUND");

    srv.shutdown().await;
    Ok(())
}
