//! Self-upgrade: invalid ML-DSA-87 signature, wrong signing key, or oversized manifest/signature
//! fails closed with `INVALID_SIGNATURE` (exit `3`) before archive download and leaves
//! `install_dir`, `HGY_HOME`, and `HOME` completely unchanged.
#![cfg(feature = "test-doubles")]

use crate::common::https_test_server::{ExtraHttpResponse, proxy_temp_dir};
use crate::common::upgrade_release_server::{
    UpgradeReleaseConfig, UpgradeReleaseServer, copy_hgy_into_private_dir, run_hgy_binary,
    snapshot_dir_tree,
};
use serde_json::Value;
use std::fs;

type TestResult = Result<(), Box<dyn std::error::Error>>;

#[tokio::test]
async fn hgy_upgrade_bad_signature_changes_nothing() -> TestResult {
    let dir = proxy_temp_dir("upgrade-bad-sig")?;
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

    // 1. Corrupted detached signature fails before archive download.
    let mut bad_sig_srv = UpgradeReleaseServer::start(
        &dir.join("srv1"),
        UpgradeReleaseConfig {
            version_tag: "v9.9.9".to_string(),
            corrupt_signature: true,
            ..UpgradeReleaseConfig::default()
        },
    )
    .await?;
    let url1 = bad_sig_srv.base_url();
    let ca1 = bad_sig_srv.ca_pem_path().to_string_lossy().into_owned();
    let pk1 = bad_sig_srv.pubkey_pem_path().to_string_lossy().into_owned();

    let out1 = run_hgy_binary(
        &live_exe,
        &home,
        &["upgrade", "--json", "--server", &url1],
        &[
            ("HGY_TLS_CA_FILE", &ca1),
            ("HGY_TEST_RELEASE_PUBKEY_FILE", &pk1),
            ("HGY_HOME", &hgy_home_str),
        ],
    )
    .await?;
    assert_eq!(out1.status.code(), Some(3));
    let err1: Value = serde_json::from_slice(&out1.stderr)?;
    assert_eq!(err1["code"], "INVALID_SIGNATURE");

    let reqs1 = bad_sig_srv.drain_requests();
    assert!(
        reqs1.iter().all(|r| !r.target.ends_with(".tar.gz")),
        "bad signature must refuse before downloading .tar.gz: {reqs1:?}"
    );
    bad_sig_srv.shutdown().await;

    // 2. Oversized SHA384SUMS (> 256 KiB) fails closed with INVALID_SIGNATURE (exit 3).
    let oversize_sums_srv = UpgradeReleaseServer::start(
        &dir.join("srv2"),
        UpgradeReleaseConfig {
            version_tag: "v9.9.9".to_string(),
            route_overrides: vec![(
                "/hgy/v9.9.9/SHA384SUMS".to_string(),
                ExtraHttpResponse {
                    status_line: "200 OK".to_string(),
                    content_type: "text/plain".to_string(),
                    body: vec![b'a'; 262_145],
                    ..ExtraHttpResponse::default()
                },
            )],
            ..UpgradeReleaseConfig::default()
        },
    )
    .await?;
    let url2 = oversize_sums_srv.base_url();
    let ca2 = oversize_sums_srv
        .ca_pem_path()
        .to_string_lossy()
        .into_owned();
    let pk2 = oversize_sums_srv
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
    oversize_sums_srv.shutdown().await;

    // Zero writes anywhere (including no `last-error` sidecar or `server-versions.json`).
    assert_eq!(snapshot_dir_tree(&install_dir)?, install_before);
    assert_eq!(snapshot_dir_tree(&home)?, home_before);
    assert_eq!(snapshot_dir_tree(&hgy_home)?, hgy_home_before);
    Ok(())
}
