//! Self-upgrade: when a server advertises `Hgy-Min-Version` above the running `hgy` version and
//! `server-versions.json` is primed as `unsupported`, ordinary commands refuse with `CLI_OUTDATED`
//! (exit `2`), whereas `hgy upgrade` is exempt, downloads a >14 MiB archive (exceeding the normal
//! `4 MiB` `MAX_RESPONSE_BYTES` cap), verifies its signature/hash, and upgrades cleanly.
#![cfg(feature = "test-doubles")]

use crate::common::https_test_server::proxy_temp_dir;
use crate::common::upgrade_release_server::{
    UpgradeReleaseConfig, UpgradeReleaseServer, copy_hgy_into_private_dir, run_hgy_binary,
};
use serde_json::Value;
use std::fs;

type TestResult = Result<(), Box<dyn std::error::Error>>;

#[tokio::test]
async fn hgy_upgrade_outdated_client_downloads_full_size_archive() -> TestResult {
    let dir = proxy_temp_dir("upgrade-outdated-large")?;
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

    // Build >14 MiB incompressible archive (well past MAX_RESPONSE_BYTES = 4 MiB).
    let mut srv = UpgradeReleaseServer::start(
        &dir.join("server"),
        UpgradeReleaseConfig {
            version_tag: "v9.9.9".to_string(),
            hgy_min_compatible_override: Some("9.9.0".to_string()),
            pad_incompressible_bytes: 20 * 1024 * 1024,
            ..UpgradeReleaseConfig::default()
        },
    )
    .await?;
    assert!(
        srv.archive_bytes_len > 14 * 1024 * 1024,
        "archive tarball must exceed 14 MiB, got {} bytes",
        srv.archive_bytes_len
    );

    let url = srv.base_url();
    let ca = srv.ca_pem_path().to_string_lossy().into_owned();
    let pk = srv.pubkey_pem_path().to_string_lossy().into_owned();
    let hgy_home_str = hgy_home.to_string_lossy().into_owned();

    // 1. Prime `server-versions.json` with cached `unsupported` status via `hgy version --check`.
    let probe = run_hgy_binary(
        &live_exe,
        &home,
        &["version", "--check", "--json", "--server", &url],
        &[("HGY_HOME", &hgy_home_str), ("HGY_TLS_CA_FILE", &ca)],
    )
    .await?;
    assert!(probe.status.success());
    let probe_json: Value = serde_json::from_slice(&probe.stdout)?;
    assert_eq!(probe_json["server"]["status"], "unsupported");

    // 2. Confirm ordinary commands are actively refused with `CLI_OUTDATED` (exit 2).
    let blocked = run_hgy_binary(
        &live_exe,
        &home,
        &["rfq", "list", "--json", "--server", &url],
        &[("HGY_HOME", &hgy_home_str), ("HGY_TLS_CA_FILE", &ca)],
    )
    .await?;
    assert_eq!(blocked.status.code(), Some(2));
    let err: Value = serde_json::from_slice(&blocked.stderr)?;
    assert_eq!(err["code"], "CLI_OUTDATED");

    // 3. `hgy upgrade` bypasses `CLI_OUTDATED` and downloads/verifies the >14 MiB tarball.
    let upgraded = run_hgy_binary(
        &live_exe,
        &home,
        &["upgrade", "--json", "--server", &url],
        &[
            ("HGY_HOME", &hgy_home_str),
            ("HGY_TLS_CA_FILE", &ca),
            ("HGY_TEST_RELEASE_PUBKEY_FILE", &pk),
        ],
    )
    .await?;
    assert!(
        upgraded.status.success(),
        "outdated client upgrade failed: {}",
        String::from_utf8_lossy(&upgraded.stderr)
    );
    let json: Value = serde_json::from_slice(&upgraded.stdout)?;
    assert_eq!(json["upgraded"], true);
    assert_eq!(json["to_version"], "9.9.9");
    assert_eq!(json["archive_sha384"], srv.archive_sha384);

    let installed_size = fs::metadata(&live_exe)?.len();
    assert!(
        installed_size > 14 * 1024 * 1024,
        "expected > 14 MiB upgraded binary, got {installed_size} bytes"
    );
    let reqs = srv.drain_requests();
    assert!(
        reqs.iter().any(|r| r.target.ends_with(".tar.gz")),
        "expected tarball download request: {reqs:?}"
    );

    let post_ver = run_hgy_binary(&live_exe, &home, &["version", "--json"], &[]).await?;
    assert!(post_ver.status.success());
    let ver_json: Value = serde_json::from_slice(&post_ver.stdout)?;
    assert_eq!(ver_json["cli_version"], "9.9.9");

    srv.shutdown().await;
    Ok(())
}
