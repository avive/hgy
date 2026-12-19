//! Self-upgrade: unwritable directory (`install_dir_not_writable`), shared/writable/symlinked
//! install directory, symlinked binary, unsticky world-writable ancestor, or symlinked
//! `hgy.previous`/`.hgy-upgrade.lock` (`install_dir_untrusted`) refuses with `FORBIDDEN` (exit `3`)
//! without downloading release archives and without suggesting `sudo`.
#![cfg(unix)]

use crate::common::https_test_server::{HttpsTestServer, HttpsTestServerConfig, proxy_temp_dir};
use crate::common::upgrade_release_server::{copy_hgy_into_private_dir, run_hgy_binary};
use serde_json::Value;
use std::fs;
use std::os::unix::fs::{PermissionsExt as _, symlink};

type TestResult = Result<(), Box<dyn std::error::Error>>;

#[tokio::test]
async fn hgy_upgrade_unwritable_or_untrusted_directory_refused_before_download() -> TestResult {
    let dir = proxy_temp_dir("upgrade-untrusted-dir")?;
    let home = dir.join("home");
    fs::create_dir_all(&home)?;

    let mut srv = HttpsTestServer::start(
        &dir.join("server"),
        HttpsTestServerConfig {
            hgy_latest_override: Some("9.9.9".to_string()),
            ..HttpsTestServerConfig::default()
        },
    )
    .await?;
    let url = format!("https://127.0.0.1:{}", srv.addr().port());
    let ca = srv.ca_pem_path().to_string_lossy().into_owned();

    // 1. Read-only directory (0500) -> install_dir_not_writable for normal and --dry-run, naming dir,
    //    never suggesting sudo.
    let ro_dir = dir.join("ro-bin");
    let ro_exe = copy_hgy_into_private_dir(&ro_dir)?;
    fs::set_permissions(&ro_dir, fs::Permissions::from_mode(0o500))?;
    let out_ro = run_hgy_binary(
        &ro_exe,
        &home,
        &["upgrade", "--json", "--server", &url],
        &[("HGY_TLS_CA_FILE", &ca)],
    )
    .await;
    let out_ro_dry = run_hgy_binary(
        &ro_exe,
        &home,
        &["upgrade", "--dry-run", "--json", "--server", &url],
        &[("HGY_TLS_CA_FILE", &ca)],
    )
    .await;
    fs::set_permissions(&ro_dir, fs::Permissions::from_mode(0o700))?;
    let out_ro = out_ro?;
    let out_ro_dry = out_ro_dry?;
    assert_eq!(out_ro.status.code(), Some(3));
    assert_eq!(out_ro_dry.status.code(), Some(3));
    let err_ro: Value = serde_json::from_slice(&out_ro.stderr)?;
    assert_eq!(err_ro["code"], "FORBIDDEN");
    assert_eq!(err_ro["hint"], "install_dir_not_writable");
    let ro_dry_err: Value = serde_json::from_slice(&out_ro_dry.stderr)?;
    assert_eq!(ro_dry_err["hint"], "install_dir_not_writable");
    let ro_msg = err_ro["message"].as_str().unwrap_or("");
    assert!(ro_msg.contains(&ro_dir.to_string_lossy().into_owned()));
    assert!(!ro_msg.to_ascii_lowercase().contains("sudo"));

    // 1b. Owned 0755 directory whose effective write access is denied by ACL/flags ->
    //     install_dir_not_writable BEFORE download for both normal and --dry-run.
    #[cfg(target_os = "macos")]
    {
        use std::process::Command;
        let acl_dir = dir.join("acl-bin");
        let acl_exe = copy_hgy_into_private_dir(&acl_dir)?;
        fs::set_permissions(&acl_dir, fs::Permissions::from_mode(0o755))?;
        let me_out = Command::new("/usr/bin/id").arg("-un").output()?;
        assert!(me_out.status.success());
        let me = String::from_utf8_lossy(&me_out.stdout).trim().to_string();
        let deny_rule = format!("{me} deny add_file,add_subdirectory,delete,delete_child");
        let chmod_acl = Command::new("/bin/chmod")
            .args(["+a", &deny_rule])
            .arg(&acl_dir)
            .status()?;
        assert!(chmod_acl.success(), "chmod +a failed on macOS");

        let out_acl = run_hgy_binary(
            &acl_exe,
            &home,
            &["upgrade", "--json", "--server", &url],
            &[("HGY_TLS_CA_FILE", &ca)],
        )
        .await;
        let out_acl_dry = run_hgy_binary(
            &acl_exe,
            &home,
            &["upgrade", "--dry-run", "--json", "--server", &url],
            &[("HGY_TLS_CA_FILE", &ca)],
        )
        .await;
        let _ = Command::new("/bin/chmod").arg("-N").arg(&acl_dir).status();

        let out_acl = out_acl?;
        let out_acl_dry = out_acl_dry?;
        assert_eq!(out_acl.status.code(), Some(3));
        assert_eq!(out_acl_dry.status.code(), Some(3));
        let err_acl: Value = serde_json::from_slice(&out_acl.stderr)?;
        assert_eq!(err_acl["code"], "FORBIDDEN");
        assert_eq!(err_acl["hint"], "install_dir_not_writable");
        let err_acl_dry: Value = serde_json::from_slice(&out_acl_dry.stderr)?;
        assert_eq!(err_acl_dry["code"], "FORBIDDEN");
        assert_eq!(err_acl_dry["hint"], "install_dir_not_writable");
    }

    // Also test non-mode writability block using user-immutable flag where available on Unix.
    #[cfg(target_os = "macos")]
    {
        use std::process::Command;
        let imm_dir = dir.join("uchg-bin");
        let imm_exe = copy_hgy_into_private_dir(&imm_dir)?;
        fs::set_permissions(&imm_dir, fs::Permissions::from_mode(0o755))?;
        let set_imm = Command::new("/usr/bin/chflags")
            .arg("uchg")
            .arg(&imm_dir)
            .status()?;
        assert!(set_imm.success());
        let out_imm_dry = run_hgy_binary(
            &imm_exe,
            &home,
            &["upgrade", "--dry-run", "--json", "--server", &url],
            &[("HGY_TLS_CA_FILE", &ca)],
        )
        .await;
        let _ = Command::new("/usr/bin/chflags")
            .arg("nouchg")
            .arg(&imm_dir)
            .status();
        let out_imm_dry = out_imm_dry?;
        assert_eq!(out_imm_dry.status.code(), Some(3));
        let err_imm: Value = serde_json::from_slice(&out_imm_dry.stderr)?;
        assert_eq!(err_imm["hint"], "install_dir_not_writable");
    }

    // 2. Group/world-writable directory -> install_dir_untrusted.
    let gw_dir = dir.join("gw-bin");
    let gw_exe = copy_hgy_into_private_dir(&gw_dir)?;
    fs::set_permissions(&gw_dir, fs::Permissions::from_mode(0o770))?;
    let out_gw = run_hgy_binary(
        &gw_exe,
        &home,
        &["upgrade", "--json", "--server", &url],
        &[("HGY_TLS_CA_FILE", &ca)],
    )
    .await;
    fs::set_permissions(&gw_dir, fs::Permissions::from_mode(0o700))?;
    let out_gw = out_gw?;
    assert_eq!(out_gw.status.code(), Some(3));
    let err_gw: Value = serde_json::from_slice(&out_gw.stderr)?;
    assert_eq!(err_gw["code"], "FORBIDDEN");
    assert_eq!(err_gw["hint"], "install_dir_untrusted");

    // 3. Symlinked executable -> install_dir_untrusted.
    let real_dir = dir.join("real-bin");
    let real_exe = copy_hgy_into_private_dir(&real_dir)?;
    let link_exe = real_dir.join("hgy-link");
    symlink(&real_exe, &link_exe)?;
    let out_sym_exe = run_hgy_binary(
        &link_exe,
        &home,
        &["upgrade", "--json", "--server", &url],
        &[("HGY_TLS_CA_FILE", &ca)],
    )
    .await?;
    assert_eq!(out_sym_exe.status.code(), Some(3));
    let err_sym_exe: Value = serde_json::from_slice(&out_sym_exe.stderr)?;
    assert_eq!(err_sym_exe["hint"], "install_dir_untrusted");

    // 4. Symlinked install directory -> install_dir_untrusted.
    let link_dir = dir.join("link-bin");
    symlink(&real_dir, &link_dir)?;
    let out_sym_dir = run_hgy_binary(
        &link_dir.join("hgy"),
        &home,
        &["upgrade", "--json", "--server", &url],
        &[("HGY_TLS_CA_FILE", &ca)],
    )
    .await?;
    assert_eq!(out_sym_dir.status.code(), Some(3));
    let err_sym_dir: Value = serde_json::from_slice(&out_sym_dir.stderr)?;
    assert_eq!(err_sym_dir["hint"], "install_dir_untrusted");

    // 5. Unsticky world-writable ancestor -> install_dir_untrusted.
    let anc_dir = dir.join("unsticky-anc");
    let sub_dir = anc_dir.join("priv-sub");
    fs::create_dir_all(&sub_dir)?;
    let anc_exe = copy_hgy_into_private_dir(&sub_dir)?;
    fs::set_permissions(&anc_dir, fs::Permissions::from_mode(0o777))?;
    let out_anc = run_hgy_binary(
        &anc_exe,
        &home,
        &["upgrade", "--json", "--server", &url],
        &[("HGY_TLS_CA_FILE", &ca)],
    )
    .await;
    fs::set_permissions(&anc_dir, fs::Permissions::from_mode(0o700))?;
    let out_anc = out_anc?;
    assert_eq!(out_anc.status.code(), Some(3));
    let err_anc: Value = serde_json::from_slice(&out_anc.stderr)?;
    assert_eq!(err_anc["hint"], "install_dir_untrusted");

    // 6. Symlinked hgy.previous -> install_dir_untrusted.
    let prev_dir = dir.join("sym-prev-bin");
    let prev_exe = copy_hgy_into_private_dir(&prev_dir)?;
    symlink("/etc/passwd", prev_dir.join("hgy.previous"))?;
    let out_prev = run_hgy_binary(
        &prev_exe,
        &home,
        &["upgrade", "--json", "--server", &url],
        &[("HGY_TLS_CA_FILE", &ca)],
    )
    .await?;
    assert_eq!(out_prev.status.code(), Some(3));
    let err_prev: Value = serde_json::from_slice(&out_prev.stderr)?;
    assert_eq!(err_prev["hint"], "install_dir_untrusted");

    // 7. Symlinked .hgy-upgrade.lock -> install_dir_untrusted.
    let lock_dir = dir.join("sym-lock-bin");
    let lock_exe = copy_hgy_into_private_dir(&lock_dir)?;
    symlink("/etc/passwd", lock_dir.join(".hgy-upgrade.lock"))?;
    let out_lock = run_hgy_binary(
        &lock_exe,
        &home,
        &["upgrade", "--json", "--server", &url],
        &[("HGY_TLS_CA_FILE", &ca)],
    )
    .await?;
    assert_eq!(out_lock.status.code(), Some(3));
    let err_lock: Value = serde_json::from_slice(&out_lock.stderr)?;
    assert_eq!(err_lock["hint"], "install_dir_untrusted");

    // Zero release artifact requests hit the server across any refused case.
    let reqs = srv.drain_requests();
    assert!(reqs.is_empty(), "expected zero HTTP calls: {reqs:?}");
    srv.shutdown().await;
    Ok(())
}
