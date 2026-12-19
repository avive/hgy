//! Self-upgrade: executables located under Homebrew or Cargo managed installation prefixes are
//! refused with `FORBIDDEN` (exit `3`), hint `managed_install`, naming `brew upgrade` or
//! `cargo install` cleanly before making network requests.

use crate::common::https_test_server::proxy_temp_dir;
use crate::common::upgrade_release_server::{copy_hgy_into_private_dir, run_hgy_binary};
use serde_json::Value;
use std::fs;

type TestResult = Result<(), Box<dyn std::error::Error>>;

#[tokio::test]
async fn hgy_upgrade_package_manager_path_refused() -> TestResult {
    let dir = proxy_temp_dir("upgrade-managed")?;
    let home = dir.join("home");
    fs::create_dir_all(&home)?;

    let brew_cases = [
        dir.join("opt").join("homebrew").join("bin"),
        dir.join("opt")
            .join("homebrew")
            .join("Cellar")
            .join("hgy")
            .join("0.1.10")
            .join("bin"),
        dir.join("usr")
            .join("local")
            .join("Cellar")
            .join("hgy")
            .join("0.1.10")
            .join("bin"),
        dir.join("home")
            .join("linuxbrew")
            .join(".linuxbrew")
            .join("bin"),
    ];
    for brew_dir in brew_cases {
        let exe = copy_hgy_into_private_dir(&brew_dir)?;
        let out = run_hgy_binary(
            &exe,
            &home,
            &["upgrade", "--json", "--server", "https://127.0.0.1:9"],
            &[],
        )
        .await?;
        assert_eq!(
            out.status.code(),
            Some(3),
            "Homebrew prefix {} should exit 3: {}",
            brew_dir.display(),
            String::from_utf8_lossy(&out.stderr)
        );
        let err: Value = serde_json::from_slice(&out.stderr)?;
        assert_eq!(err["code"], "FORBIDDEN");
        assert_eq!(err["hint"], "managed_install");
        assert!(
            err["message"]
                .as_str()
                .is_some_and(|m| m.contains("brew upgrade avive/tap/hgy")),
            "expected brew upgrade hint: {err}"
        );
    }

    let cargo_bin = home.join(".cargo").join("bin");
    let cargo_exe = copy_hgy_into_private_dir(&cargo_bin)?;
    let out_cargo = run_hgy_binary(
        &cargo_exe,
        &home,
        &["upgrade", "--json", "--server", "https://127.0.0.1:9"],
        &[],
    )
    .await?;
    assert_eq!(out_cargo.status.code(), Some(3));
    let err_cargo: Value = serde_json::from_slice(&out_cargo.stderr)?;
    assert_eq!(err_cargo["code"], "FORBIDDEN");
    assert_eq!(err_cargo["hint"], "managed_install");
    assert!(
        err_cargo["message"]
            .as_str()
            .is_some_and(|m| m.contains("cargo install --locked --git")),
        "expected cargo install hint: {err_cargo}"
    );

    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;

        // Intel macOS Homebrew layout: `/usr/local/bin/hgy` symlink -> `../Cellar/hgy/<ver>/bin/hgy`.
        // Invoking through `/usr/local/bin/hgy` must still return `managed_install`, not
        // `install_dir_untrusted`.
        let intel_root = dir.join("intel-homebrew").join("usr").join("local");
        let intel_bin_dir = intel_root.join("bin");
        let intel_cellar_bin_dir = intel_root
            .join("Cellar")
            .join("hgy")
            .join("0.1.11")
            .join("bin");
        fs::create_dir_all(&intel_bin_dir)?;
        let cellar_exe = copy_hgy_into_private_dir(&intel_cellar_bin_dir)?;
        let intel_symlink = intel_bin_dir.join("hgy");
        symlink("../Cellar/hgy/0.1.11/bin/hgy", &intel_symlink)?;
        assert!(cellar_exe.is_file());

        let out_intel = run_hgy_binary(
            &intel_symlink,
            &home,
            &["upgrade", "--json", "--server", "https://127.0.0.1:9"],
            &[],
        )
        .await?;
        assert_eq!(
            out_intel.status.code(),
            Some(3),
            "Intel Homebrew symlink {} should exit 3: {}",
            intel_symlink.display(),
            String::from_utf8_lossy(&out_intel.stderr)
        );
        let err_intel: Value = serde_json::from_slice(&out_intel.stderr)?;
        assert_eq!(err_intel["code"], "FORBIDDEN");
        assert_eq!(err_intel["hint"], "managed_install");
        assert!(
            err_intel["message"]
                .as_str()
                .is_some_and(|m| m.contains("brew upgrade avive/tap/hgy")),
            "expected brew upgrade hint for Intel Homebrew symlink: {err_intel}"
        );

        // Non-Homebrew symlink still refuses as `install_dir_untrusted`.
        let plain_target_dir = dir.join("plain-target");
        let plain_exe = copy_hgy_into_private_dir(&plain_target_dir)?;
        let plain_link_dir = dir.join("plain-bin");
        fs::create_dir_all(&plain_link_dir)?;
        let plain_link = plain_link_dir.join("hgy");
        symlink(&plain_exe, &plain_link)?;
        let out_plain = run_hgy_binary(
            &plain_link,
            &home,
            &["upgrade", "--json", "--server", "https://127.0.0.1:9"],
            &[],
        )
        .await?;
        assert_eq!(out_plain.status.code(), Some(3));
        let err_plain: Value = serde_json::from_slice(&out_plain.stderr)?;
        assert_eq!(err_plain["hint"], "install_dir_untrusted");
    }

    Ok(())
}
