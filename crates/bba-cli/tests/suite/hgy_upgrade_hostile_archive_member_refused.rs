//! Self-upgrade: symlinks, hardlinks, `..` traversal, absolute paths, duplicate `hgy` members,
//! unexpected extra files, GNU/PAX extension overrides, non-zero trailing data, and >130 MiB
//! gzip bombs are all refused with `INVALID_SIGNATURE` (exit `3`) even when properly signed and
//! SHA-384 matched, while valid GNU tar release archives pass.
#![cfg(feature = "test-doubles")]

use crate::common::https_test_server::proxy_temp_dir;
use crate::common::upgrade_release_server::{
    HostileArchiveKind, UpgradeReleaseConfig, UpgradeReleaseServer, build_gnu_release_tar_gz,
    build_hostile_tar_gz, build_version_echo_script, copy_hgy_into_private_dir,
    current_release_target, encode_release_pubkey_pem, run_hgy_binary,
};
use bba_crypto::RootIdentity;
use serde_json::Value;
use std::fs;
use std::process::Command;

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
        ("gnu_longname", HostileArchiveKind::GnuLongNameOverride),
        ("pax_path", HostileArchiveKind::PaxPathOverride),
        ("nonzero_tail", HostileArchiveKind::NonZeroTrailingData),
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

    // Confirm valid GNU-format tarballs (and real GNU tar with release-build.sh flags when available)
    // succeed cleanly under raw tar inspection.
    let id = RootIdentity::generate()?;
    let pk_pem = encode_release_pubkey_pem(id.public_key_bytes());
    let skill = b"# Hyperground CLI\n\nMinimal test skill.\n";
    let gnu_tar = build_gnu_release_tar_gz("v9.9.9", target, &echo_bin, pk_pem.as_bytes(), skill);
    let srv_gnu = UpgradeReleaseServer::start(
        &dir.join("srv-gnu-ok"),
        UpgradeReleaseConfig {
            version_tag: "v9.9.9".to_string(),
            override_archive_bytes: Some(gnu_tar),
            ..UpgradeReleaseConfig::default()
        },
    )
    .await?;
    let install_gnu = dir.join("install-gnu");
    let exe_gnu = copy_hgy_into_private_dir(&install_gnu)?;
    let out_gnu = run_hgy_binary(
        &exe_gnu,
        &home,
        &["upgrade", "--json", "--server", &srv_gnu.base_url()],
        &[
            (
                "HGY_TLS_CA_FILE",
                srv_gnu.ca_pem_path().to_string_lossy().as_ref(),
            ),
            (
                "HGY_TEST_RELEASE_PUBKEY_FILE",
                srv_gnu.pubkey_pem_path().to_string_lossy().as_ref(),
            ),
        ],
    )
    .await?;
    assert!(
        out_gnu.status.success(),
        "valid GNU-format tarball must pass raw entry validation: {}",
        String::from_utf8_lossy(&out_gnu.stderr)
    );
    srv_gnu.shutdown().await;

    let gnu_tar_cmd = ["gtar", "tar"].into_iter().find(|bin| {
        Command::new(bin)
            .arg("--version")
            .output()
            .ok()
            .is_some_and(|o| {
                o.status.success() && String::from_utf8_lossy(&o.stdout).contains("GNU tar")
            })
    });
    if let Some(gtar_bin) = gnu_tar_cmd {
        let pkg_root = dir.join("gnu-pkg-root");
        let pkg_dir_name = format!("hgy-v9.9.9-{target}");
        let pkg_dir = pkg_root.join(&pkg_dir_name);
        fs::create_dir_all(&pkg_dir)?;
        fs::write(pkg_dir.join("hgy"), &echo_bin)?;
        fs::write(pkg_dir.join("RELEASE_SIGNING_KEY.pub"), pk_pem.as_bytes())?;
        fs::write(pkg_dir.join("SKILL.md"), skill)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            fs::set_permissions(&pkg_dir, fs::Permissions::from_mode(0o755))?;
            fs::set_permissions(pkg_dir.join("hgy"), fs::Permissions::from_mode(0o755))?;
        }
        let tar_out = Command::new(gtar_bin)
            .args([
                "--format=gnu",
                "--no-xattrs",
                "--no-acls",
                "--no-selinux",
                "--sort=name",
                "--mtime=@1765000000",
                "--owner=0",
                "--group=0",
                "--numeric-owner",
                "-C",
            ])
            .arg(&pkg_root)
            .args(["-cf", "-", &pkg_dir_name])
            .output()?;
        assert!(tar_out.status.success(), "gtar failed");
        let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        std::io::Write::write_all(&mut gz, &tar_out.stdout)?;
        let real_gnu_targz = gz.finish()?;

        let srv_real = UpgradeReleaseServer::start(
            &dir.join("srv-real-gtar"),
            UpgradeReleaseConfig {
                version_tag: "v9.9.9".to_string(),
                override_archive_bytes: Some(real_gnu_targz),
                ..UpgradeReleaseConfig::default()
            },
        )
        .await?;
        let install_real = dir.join("install-real-gtar");
        let exe_real = copy_hgy_into_private_dir(&install_real)?;
        let out_real = run_hgy_binary(
            &exe_real,
            &home,
            &["upgrade", "--json", "--server", &srv_real.base_url()],
            &[
                (
                    "HGY_TLS_CA_FILE",
                    srv_real.ca_pem_path().to_string_lossy().as_ref(),
                ),
                (
                    "HGY_TEST_RELEASE_PUBKEY_FILE",
                    srv_real.pubkey_pem_path().to_string_lossy().as_ref(),
                ),
            ],
        )
        .await?;
        assert!(
            out_real.status.success(),
            "real GNU tar release-build archive must pass: {}",
            String::from_utf8_lossy(&out_real.stderr)
        );
        srv_real.shutdown().await;
    }

    Ok(())
}
