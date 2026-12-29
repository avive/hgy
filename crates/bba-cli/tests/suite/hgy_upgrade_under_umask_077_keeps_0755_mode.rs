//! Self-upgrade under `umask 077`: `hgy upgrade` sets mode `0o755` via `fchmod` on both the
//! staged replacement binary and the copy-fallback `hgy.previous` backup instead of letting
//! `umask 077` mask `open(2)` down to `0o700`, while keeping `.hgy-upgrade.lock` at `0o600`.
#![cfg(all(feature = "test-doubles", unix))]

use crate::common::https_test_server::proxy_temp_dir;
use crate::common::upgrade_release_server::{
    UpgradeReleaseConfig, UpgradeReleaseServer, copy_hgy_into_private_dir, run_hgy_binary,
};
use serde_json::Value;
use std::fs;
use std::os::unix::fs::PermissionsExt as _;
use std::path::Path;
use std::process::{Output, Stdio};
use tokio::process::Command;

type TestResult = Result<(), Box<dyn std::error::Error>>;

async fn run_upgrade_under_umask_077(
    bin_path: &Path,
    home: &Path,
    server_url: &str,
    ca_pem: &str,
    pubkey_pem: &str,
    extra_envs: &[(&str, &str)],
) -> std::io::Result<Output> {
    let mut cmd = Command::new("/bin/sh");
    cmd.env_clear()
        .env("HOME", home)
        .env("PATH", std::env::var("PATH").unwrap_or_default())
        .env("HGY_TLS_CA_FILE", ca_pem)
        .env("HGY_TEST_RELEASE_PUBKEY_FILE", pubkey_pem)
        .stdin(Stdio::null());
    for (k, v) in extra_envs {
        cmd.env(k, v);
    }
    cmd.arg("-c")
        .arg("umask 077 && exec \"$@\"")
        .arg("--")
        .arg(bin_path)
        .args(["upgrade", "--json", "--server", server_url])
        .output()
        .await
}

#[tokio::test]
async fn hgy_upgrade_under_umask_077_keeps_0755_on_binary_and_copied_backup() -> TestResult {
    let dir = proxy_temp_dir("upgrade-umask-077")?;
    let home = dir.join("home");
    fs::create_dir_all(&home)?;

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

    // 1. Default hard-link backup path under `umask 077`.
    let install_default = dir.join("install-default");
    let live_default = copy_hgy_into_private_dir(&install_default)?;
    let out_default =
        run_upgrade_under_umask_077(&live_default, &home, &url, &ca_str, &pk_str, &[]).await?;
    assert!(
        out_default.status.success(),
        "default upgrade under umask 077 failed ({:?}): stdout={} stderr={}",
        out_default.status.code(),
        String::from_utf8_lossy(&out_default.stdout),
        String::from_utf8_lossy(&out_default.stderr)
    );
    let default_live_mode = fs::symlink_metadata(&live_default)?.permissions().mode() & 0o777;
    assert_eq!(
        default_live_mode, 0o755,
        "upgraded hgy must stay 0755 under umask 077, got {default_live_mode:04o}"
    );
    let default_prev_mode = fs::symlink_metadata(install_default.join("hgy.previous"))?
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(
        default_prev_mode, 0o755,
        "hard-linked hgy.previous must stay 0755 under umask 077, got {default_prev_mode:04o}"
    );
    let default_lock_mode = fs::symlink_metadata(install_default.join(".hgy-upgrade.lock"))?
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(
        default_lock_mode, 0o600,
        ".hgy-upgrade.lock must stay 0600, got {default_lock_mode:04o}"
    );

    let ver_out = run_hgy_binary(&live_default, &home, &["version", "--json"], &[]).await?;
    assert!(ver_out.status.success());
    let ver_json: Value = serde_json::from_slice(&ver_out.stdout)?;
    assert_eq!(ver_json["cli_version"], "9.9.9");

    // 2. Copy-fallback backup path (`copy_live_to_backup_temp`) under `umask 077`.
    let install_copy = dir.join("install-copy");
    let live_copy = copy_hgy_into_private_dir(&install_copy)?;
    let out_copy = run_upgrade_under_umask_077(
        &live_copy,
        &home,
        &url,
        &ca_str,
        &pk_str,
        &[("HGY_TEST_UPGRADE_FAULT", "copy_fallback_succeed")],
    )
    .await?;
    assert!(
        out_copy.status.success(),
        "copy-fallback upgrade under umask 077 failed ({:?}): stdout={} stderr={}",
        out_copy.status.code(),
        String::from_utf8_lossy(&out_copy.stdout),
        String::from_utf8_lossy(&out_copy.stderr)
    );
    let copy_live_mode = fs::symlink_metadata(&live_copy)?.permissions().mode() & 0o777;
    assert_eq!(
        copy_live_mode, 0o755,
        "upgraded hgy (copy fallback) must stay 0755 under umask 077, got {copy_live_mode:04o}"
    );
    let copy_prev_mode = fs::symlink_metadata(install_copy.join("hgy.previous"))?
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(
        copy_prev_mode, 0o755,
        "copied hgy.previous must stay 0755 under umask 077, got {copy_prev_mode:04o}"
    );
    let copy_lock_mode = fs::symlink_metadata(install_copy.join(".hgy-upgrade.lock"))?
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(
        copy_lock_mode, 0o600,
        ".hgy-upgrade.lock must stay 0600, got {copy_lock_mode:04o}"
    );

    let _ = srv.drain_requests();
    srv.shutdown().await;
    Ok(())
}
