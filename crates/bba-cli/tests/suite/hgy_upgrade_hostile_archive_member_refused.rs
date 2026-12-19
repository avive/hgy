//! Self-upgrade: symlinks, hardlinks, `..` traversal, absolute paths, duplicate `hgy` or extra
//! members, members outside `hgy-<version>-<target>/`, oversize members, GNU/PAX extension
//! overrides, non-zero trailing data, and >130 MiB gzip bombs are all refused with
//! `INVALID_SIGNATURE` (exit `3`) even when properly signed and SHA-384 matched, while valid GNU
//! tar release archives and forward-compatible extra regular-file members under
//! `hgy-<version>-<target>/` succeed without writing extra files to disk.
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
        ("outside_prefix", HostileArchiveKind::OutsidePrefixExtraFile),
        ("dup_extra", HostileArchiveKind::DuplicateExtraFile),
        ("oversize_extra", HostileArchiveKind::OversizeExtraMember),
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

    // Forward-compatibility check: future releases adding safe regular files inside
    // `hgy-<version>-<target>/` (for example `README.md`, `HGY-PROVENANCE.json`, shell
    // completions) must succeed cleanly, extracting ONLY `hgy` and ignoring extra files on disk.
    let future_tar = {
        let encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        let mut builder = tar::Builder::new(encoder);
        let prefix = format!("hgy-v9.9.9-{target}");
        let mut add = |name: &str, etype: tar::EntryType, mode: u32, data: &[u8]| {
            let mut hdr = tar::Header::new_gnu();
            hdr.set_entry_type(etype);
            hdr.set_size(data.len() as u64);
            hdr.set_mode(mode);
            hdr.set_mtime(1_765_000_000);
            builder
                .append_data(&mut hdr, name, data)
                .expect("append future member");
        };
        add(&format!("{prefix}/"), tar::EntryType::Directory, 0o755, &[]);
        add(
            &format!("{prefix}/RELEASE_SIGNING_KEY.pub"),
            tar::EntryType::Regular,
            0o644,
            pk_pem.as_bytes(),
        );
        add(
            &format!("{prefix}/SKILL.md"),
            tar::EntryType::Regular,
            0o644,
            skill,
        );
        add(
            &format!("{prefix}/HGY-PROVENANCE.json"),
            tar::EntryType::Regular,
            0o644,
            br#"{"schema":"hgy-provenance-v1","version":"v9.9.9"}"#,
        );
        add(
            &format!("{prefix}/README.md"),
            tar::EntryType::Regular,
            0o644,
            b"# Future release notes\n",
        );
        add(
            &format!("{prefix}/completions/hgy.bash"),
            tar::EntryType::Regular,
            0o644,
            b"# future completion\n",
        );
        add(
            &format!("{prefix}/hgy"),
            tar::EntryType::Regular,
            0o755,
            &echo_bin,
        );
        builder
            .into_inner()
            .expect("finish tar")
            .finish()
            .expect("finish gz")
    };
    let srv_future = UpgradeReleaseServer::start(
        &dir.join("srv-future-ok"),
        UpgradeReleaseConfig {
            version_tag: "v9.9.9".to_string(),
            override_archive_bytes: Some(future_tar),
            ..UpgradeReleaseConfig::default()
        },
    )
    .await?;
    let install_future = dir.join("install-future");
    let exe_future = copy_hgy_into_private_dir(&install_future)?;
    let out_future = run_hgy_binary(
        &exe_future,
        &home,
        &["upgrade", "--json", "--server", &srv_future.base_url()],
        &[
            (
                "HGY_TLS_CA_FILE",
                srv_future.ca_pem_path().to_string_lossy().as_ref(),
            ),
            (
                "HGY_TEST_RELEASE_PUBKEY_FILE",
                srv_future.pubkey_pem_path().to_string_lossy().as_ref(),
            ),
        ],
    )
    .await?;
    assert!(
        out_future.status.success(),
        "forward-compatible archive with extra safe regular files must succeed: {}",
        String::from_utf8_lossy(&out_future.stderr)
    );
    assert_eq!(fs::read(&exe_future)?, echo_bin);
    assert!(!install_future.join("README.md").exists());
    assert!(!install_future.join("HGY-PROVENANCE.json").exists());
    assert!(!install_future.join("completions").exists());
    assert!(!install_future.join("SKILL.md").exists());
    srv_future.shutdown().await;

    Ok(())
}
