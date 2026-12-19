//! Self-upgrade: `hgy upgrade` installs a signed 3-member production-layout archive, replaces
//! `std::env::current_exe()` atomically, writes durable `hgy.previous`, leaves `HGY_HOME` and
//! `HOME` untouched, and does not extract `RELEASE_SIGNING_KEY.pub` or `SKILL.md` beside `hgy`.
#![cfg(feature = "test-doubles")]

use crate::common::https_test_server::proxy_temp_dir;
use crate::common::upgrade_release_server::{
    UpgradeReleaseConfig, UpgradeReleaseServer, copy_hgy_into_private_dir, run_hgy_binary,
    snapshot_dir_tree,
};
use serde_json::Value;
use std::fs;

type TestResult = Result<(), Box<dyn std::error::Error>>;

#[tokio::test]
async fn hgy_upgrade_replaces_binary_and_keeps_previous() -> TestResult {
    let dir = proxy_temp_dir("upgrade-replace")?;
    let install_dir = dir.join("install-bin");
    let home = dir.join("home");
    fs::create_dir_all(&home)?;
    let nonexistent_hgy_home = dir.join("absent-hgy-home");

    let live_exe = copy_hgy_into_private_dir(&install_dir)?;
    let original_bytes = fs::read(&live_exe)?;

    let mut srv = UpgradeReleaseServer::start(
        &dir.join("server"),
        UpgradeReleaseConfig {
            version_tag: "v9.9.9".to_string(),
            ..UpgradeReleaseConfig::default()
        },
    )
    .await?;

    let url = srv.base_url();
    let ca_str = srv.ca_pem_path().to_string_lossy().into_owned();
    let pk_str = srv.pubkey_pem_path().to_string_lossy().into_owned();
    let hgy_home_str = nonexistent_hgy_home.to_string_lossy().into_owned();

    let out = run_hgy_binary(
        &live_exe,
        &home,
        &["upgrade", "--json", "--server", &url],
        &[
            ("HGY_TLS_CA_FILE", &ca_str),
            ("HGY_TEST_RELEASE_PUBKEY_FILE", &pk_str),
            ("HGY_HOME", &hgy_home_str),
        ],
    )
    .await?;
    assert!(
        out.status.success(),
        "upgrade failed ({:?}): stdout={} stderr={}",
        out.status.code(),
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );

    let json: Value = serde_json::from_slice(&out.stdout)?;
    assert_eq!(json["from_version"], env!("CARGO_PKG_VERSION"));
    assert_eq!(json["to_version"], "9.9.9");
    assert_eq!(json["upgraded"], true);
    assert_eq!(json["already_current"], false);
    assert_eq!(json["dry_run"], false);
    assert_eq!(json["signature"], "verified");
    assert_eq!(json["sums_sha384"], srv.sums_sha384);
    assert_eq!(json["archive_sha384"], srv.archive_sha384);
    assert_eq!(json["restart_needed"], true);
    let prev_path = install_dir.join("hgy.previous");
    assert_eq!(
        json["previous_path"].as_str(),
        Some(prev_path.to_string_lossy().as_ref())
    );

    assert_eq!(fs::read(&prev_path)?, original_bytes);
    let post_ver = run_hgy_binary(&live_exe, &home, &["version", "--json"], &[]).await?;
    assert!(post_ver.status.success());
    let ver_json: Value = serde_json::from_slice(&post_ver.stdout)?;
    assert_eq!(ver_json["cli_version"], "9.9.9");

    // Non-binary tarball members and locks must not leak or remain beside `hgy`.
    assert!(!install_dir.join("RELEASE_SIGNING_KEY.pub").exists());
    assert!(!install_dir.join("SKILL.md").exists());
    assert!(!nonexistent_hgy_home.exists());
    assert!(snapshot_dir_tree(&home)?.is_empty());

    // Plain-text output mode emits one line per step.
    let install_text = dir.join("install-text");
    let live_text = copy_hgy_into_private_dir(&install_text)?;
    let out_text = run_hgy_binary(
        &live_text,
        &home,
        &["upgrade", "--server", &url],
        &[
            ("HGY_TLS_CA_FILE", &ca_str),
            ("HGY_TEST_RELEASE_PUBKEY_FILE", &pk_str),
        ],
    )
    .await?;
    assert!(out_text.status.success());
    let stdout_text = String::from_utf8_lossy(&out_text.stdout);
    let lines: Vec<&str> = stdout_text.lines().collect();
    assert!(
        lines.len() >= 4,
        "expected step-per-line text:\n{stdout_text}"
    );

    let _ = srv.drain_requests();
    srv.shutdown().await;
    Ok(())
}
