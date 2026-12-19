//! Self-upgrade: an already-held `<dir>/.hgy-upgrade.lock` (matching `install.sh`'s lock)
//! refuses concurrent `hgy upgrade` with `CONFLICT`, `retryable: true`, exit `1`, hint
//! `upgrade_in_progress`, and once released allows the upgrade to succeed.
#![cfg(feature = "test-doubles")]

use crate::common::https_test_server::proxy_temp_dir;
use crate::common::upgrade_release_server::{
    UpgradeReleaseConfig, UpgradeReleaseServer, copy_hgy_into_private_dir, run_hgy_binary,
};
use serde_json::Value;
use std::fs::{self, OpenOptions};

type TestResult = Result<(), Box<dyn std::error::Error>>;

#[tokio::test]
async fn hgy_upgrade_concurrent_upgrade_refused() -> TestResult {
    let dir = proxy_temp_dir("upgrade-concurrent-lock")?;
    let install_dir = dir.join("install-bin");
    let home = dir.join("home");
    fs::create_dir_all(&home)?;
    let live_exe = copy_hgy_into_private_dir(&install_dir)?;

    let mut srv = UpgradeReleaseServer::start(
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

    let lock_path = install_dir.join(".hgy-upgrade.lock");
    let mut opts = OpenOptions::new();
    opts.read(true).write(true).create(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        opts.mode(0o600);
    }
    let lock_file = opts.open(&lock_path)?;
    lock_file.try_lock()?;

    let out_blocked = run_hgy_binary(
        &live_exe,
        &home,
        &["upgrade", "--json", "--server", &url],
        &[
            ("HGY_TLS_CA_FILE", &ca),
            ("HGY_TEST_RELEASE_PUBKEY_FILE", &pk),
        ],
    )
    .await?;
    assert_eq!(out_blocked.status.code(), Some(1));
    let err: Value = serde_json::from_slice(&out_blocked.stderr)?;
    assert_eq!(err["code"], "CONFLICT");
    assert_eq!(err["retryable"], true);
    assert_eq!(err["hint"], "upgrade_in_progress");
    assert!(srv.drain_requests().is_empty());

    drop(lock_file);

    let out_ok = run_hgy_binary(
        &live_exe,
        &home,
        &["upgrade", "--json", "--server", &url],
        &[
            ("HGY_TLS_CA_FILE", &ca),
            ("HGY_TEST_RELEASE_PUBKEY_FILE", &pk),
        ],
    )
    .await?;
    assert!(out_ok.status.success());

    srv.shutdown().await;
    Ok(())
}
