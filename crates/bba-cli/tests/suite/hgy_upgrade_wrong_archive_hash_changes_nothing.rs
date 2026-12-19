//! Self-upgrade: wrong archive SHA-384 digest or oversized `2xx` archive response fails closed with
//! `INVALID_SIGNATURE` (exit `3`) and leaves `install_dir`, `HGY_HOME`, and `HOME` unchanged.
#![cfg(feature = "test-doubles")]

use crate::common::https_test_server::{ExtraHttpResponse, proxy_temp_dir};
use crate::common::upgrade_release_server::{
    UpgradeReleaseConfig, UpgradeReleaseServer, copy_hgy_into_private_dir, current_release_target,
    run_hgy_binary, snapshot_dir_tree,
};
use serde_json::Value;
use std::fs;

type TestResult = Result<(), Box<dyn std::error::Error>>;

#[tokio::test]
async fn hgy_upgrade_wrong_archive_hash_changes_nothing() -> TestResult {
    let dir = proxy_temp_dir("upgrade-wrong-hash")?;
    let install_dir = dir.join("install-bin");
    let home = dir.join("home");
    let hgy_home = dir.join("hgy-home");
    fs::create_dir_all(&home)?;
    fs::create_dir_all(&hgy_home)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(&home, fs::Permissions::from_mode(0o700))?;
        fs::set_permissions(&hgy_home, fs::Permissions::from_mode(0o700))?;
    }

    let live_exe = copy_hgy_into_private_dir(&install_dir)?;
    let install_before = snapshot_dir_tree(&install_dir)?;
    let home_before = snapshot_dir_tree(&home)?;
    let hgy_home_before = snapshot_dir_tree(&hgy_home)?;
    let hgy_home_str = hgy_home.to_string_lossy().into_owned();

    // 1. Archive bytes do not match signed SHA384SUMS entry.
    let srv = UpgradeReleaseServer::start(
        &dir.join("srv1"),
        UpgradeReleaseConfig {
            version_tag: "v9.9.9".to_string(),
            wrong_archive_hash: true,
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
        &["upgrade", "--json", "--server", &url],
        &[
            ("HGY_TLS_CA_FILE", &ca),
            ("HGY_TEST_RELEASE_PUBKEY_FILE", &pk),
            ("HGY_HOME", &hgy_home_str),
        ],
    )
    .await?;
    assert_eq!(out.status.code(), Some(3));
    let err: Value = serde_json::from_slice(&out.stderr)?;
    assert_eq!(err["code"], "INVALID_SIGNATURE");
    srv.shutdown().await;

    // 2. Archive Content-Length exceeding 64 MiB cap fails closed with INVALID_SIGNATURE (exit 3).
    let archive_path = format!("/hgy/v9.9.9/hgy-v9.9.9-{}.tar.gz", current_release_target());
    let oversize_srv = UpgradeReleaseServer::start(
        &dir.join("srv2"),
        UpgradeReleaseConfig {
            version_tag: "v9.9.9".to_string(),
            route_overrides: vec![(
                archive_path,
                ExtraHttpResponse {
                    status_line: "200 OK".to_string(),
                    content_type: "application/gzip".to_string(),
                    declared_content_length: Some(64 * 1024 * 1024 + 1),
                    body: vec![0u8; 64],
                    ..ExtraHttpResponse::default()
                },
            )],
            ..UpgradeReleaseConfig::default()
        },
    )
    .await?;
    let url2 = oversize_srv.base_url();
    let ca2 = oversize_srv.ca_pem_path().to_string_lossy().into_owned();
    let pk2 = oversize_srv
        .pubkey_pem_path()
        .to_string_lossy()
        .into_owned();

    let out2 = run_hgy_binary(
        &live_exe,
        &home,
        &["upgrade", "--json", "--server", &url2],
        &[
            ("HGY_TLS_CA_FILE", &ca2),
            ("HGY_TEST_RELEASE_PUBKEY_FILE", &pk2),
            ("HGY_HOME", &hgy_home_str),
        ],
    )
    .await?;
    assert_eq!(out2.status.code(), Some(3));
    let err2: Value = serde_json::from_slice(&out2.stderr)?;
    assert_eq!(err2["code"], "INVALID_SIGNATURE");
    oversize_srv.shutdown().await;

    assert_eq!(snapshot_dir_tree(&install_dir)?, install_before);
    assert_eq!(snapshot_dir_tree(&home)?, home_before);
    assert_eq!(snapshot_dir_tree(&hgy_home)?, hgy_home_before);
    Ok(())
}
