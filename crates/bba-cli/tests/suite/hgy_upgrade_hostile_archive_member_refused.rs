//! Self-upgrade: symlinks, hardlinks, `..` traversal, absolute paths, duplicate `hgy` members,
//! unexpected extra files, and >130 MiB gzip bombs are all refused with `INVALID_SIGNATURE`
//! (exit `3`) even when properly signed and SHA-384 matched.
#![cfg(feature = "test-doubles")]

use crate::common::https_test_server::proxy_temp_dir;
use crate::common::upgrade_release_server::{
    HostileArchiveKind, UpgradeReleaseConfig, UpgradeReleaseServer, build_hostile_tar_gz,
    build_version_echo_script, copy_hgy_into_private_dir, current_release_target, run_hgy_binary,
};
use serde_json::Value;
use std::fs;

type TestResult = Result<(), Box<dyn std::error::Error>>;

#[tokio::test]
async fn hgy_upgrade_hostile_archive_member_refused() -> TestResult {
    let dir = proxy_temp_dir("upgrade-hostile-tar")?;
    let install_dir = dir.join("install-bin");
    let home = dir.join("home");
    fs::create_dir_all(&home)?;

    let live_exe = copy_hgy_into_private_dir(&install_dir)?;
    let original_bytes = fs::read(&live_exe)?;
    let echo_bin = build_version_echo_script("9.9.9", 0);
    let target = current_release_target();

    let cases = [
        ("symlink", HostileArchiveKind::Symlink),
        ("hardlink", HostileArchiveKind::Hardlink),
        ("dotdot", HostileArchiveKind::DotDotTraversal),
        ("abs", HostileArchiveKind::AbsolutePath),
        ("dup", HostileArchiveKind::DuplicateHgy),
        ("extra", HostileArchiveKind::UnexpectedExtraFile),
        ("bomb", HostileArchiveKind::GzipBombOver130Mib),
    ];

    for (label, kind) in cases {
        let hostile_tar = build_hostile_tar_gz(kind, "v9.9.9", target, &echo_bin);
        let srv = UpgradeReleaseServer::start(
            &dir.join(format!("srv-{label}")),
            UpgradeReleaseConfig {
                version_tag: "v9.9.9".to_string(),
                override_archive_bytes: Some(hostile_tar),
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
        assert_eq!(
            out.status.code(),
            Some(3),
            "hostile archive `{label}` should exit 3: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let err: Value = serde_json::from_slice(&out.stderr)?;
        assert_eq!(err["code"], "INVALID_SIGNATURE", "case={label}");
        assert_eq!(fs::read(&live_exe)?, original_bytes, "case={label}");
        srv.shutdown().await;
    }

    Ok(())
}
