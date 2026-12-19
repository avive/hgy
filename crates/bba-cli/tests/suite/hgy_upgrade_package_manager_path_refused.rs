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

    Ok(())
}
