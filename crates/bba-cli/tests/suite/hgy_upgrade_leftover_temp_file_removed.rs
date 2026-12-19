//! Self-upgrade: leftover temporary cleanup removes ONLY regular `euid`-owned
//! `.hgy-upgrade-<16hex>.tmp` and `.hgy-prev-<16hex>.tmp` entries, leaving unrelated files
//! (`.hgy-upgrade-notes`, non-hex names, symlinks) untouched.
#![cfg(feature = "test-doubles")]

use crate::common::https_test_server::proxy_temp_dir;
use crate::common::upgrade_release_server::{
    UpgradeReleaseConfig, UpgradeReleaseServer, copy_hgy_into_private_dir, run_hgy_binary,
};
use std::fs;

type TestResult = Result<(), Box<dyn std::error::Error>>;

#[tokio::test]
async fn hgy_upgrade_leftover_temp_file_removed() -> TestResult {
    let dir = proxy_temp_dir("upgrade-leftover-tmp")?;
    let install_dir = dir.join("install-bin");
    let home = dir.join("home");
    fs::create_dir_all(&home)?;
    let live_exe = copy_hgy_into_private_dir(&install_dir)?;

    let stale_up = install_dir.join(".hgy-upgrade-0123456789abcdef.tmp");
    let stale_prev = install_dir.join(".hgy-prev-fedcba9876543210.tmp");
    let notes_file = install_dir.join(".hgy-upgrade-notes");
    let bad_hex_file = install_dir.join(".hgy-upgrade-notahexstring0000.tmp");
    let victim_file = install_dir.join("victim.txt");
    let symlink_tmp = install_dir.join(".hgy-upgrade-1111222233334444.tmp");

    fs::write(&stale_up, b"stale-upgrade")?;
    fs::write(&stale_prev, b"stale-prev")?;
    fs::write(&notes_file, b"keep-me-notes")?;
    fs::write(&bad_hex_file, b"keep-me-nonhex")?;
    fs::write(&victim_file, b"keep-victim")?;
    #[cfg(unix)]
    std::os::unix::fs::symlink(&victim_file, &symlink_tmp)?;

    let srv = UpgradeReleaseServer::start(
        &dir.join("server"),
        UpgradeReleaseConfig {
            version_tag: "v9.9.9".to_string(),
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
        ],
    )
    .await?;
    assert!(out.status.success());

    assert!(
        !stale_up.exists(),
        "stale .hgy-upgrade-<16hex>.tmp must be removed"
    );
    assert!(
        !stale_prev.exists(),
        "stale .hgy-prev-<16hex>.tmp must be removed"
    );
    assert!(
        notes_file.exists(),
        "unrelated .hgy-upgrade-notes must survive"
    );
    assert!(bad_hex_file.exists(), "non-16hex .tmp must survive");
    assert_eq!(fs::read(&victim_file)?, b"keep-victim");
    #[cfg(unix)]
    assert!(fs::symlink_metadata(&symlink_tmp)?.file_type().is_symlink());

    srv.shutdown().await;
    Ok(())
}
