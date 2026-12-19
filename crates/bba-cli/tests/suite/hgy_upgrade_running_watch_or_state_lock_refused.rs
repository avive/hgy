//! Self-upgrade: active continuous `hgy watch`, overlapping `hgy watch --once`, held
//! `.bba-keystore.lock`, and held `.bba-mls-state.lock` (including overridden `HGY_MLS_STATE` /
//! `--mls-state`) each refuse `hgy upgrade` with `CONFLICT`, `retryable: true`, exit `1`, hint
//! `hgy_running`, and once released the upgrade runs cleanly.
#![cfg(feature = "test-doubles")]

use crate::common::https_test_server::{proxy_temp_dir, seed_enrolled_keystore_with_session};
use crate::common::upgrade_release_server::{
    UpgradeReleaseConfig, UpgradeReleaseServer, copy_hgy_into_private_dir, run_hgy_binary,
};
use serde_json::Value;
use std::fs::{self, OpenOptions};
use std::process::Stdio;
use tokio::process::Command;

type TestResult = Result<(), Box<dyn std::error::Error>>;

#[tokio::test]
async fn hgy_upgrade_running_watch_or_state_lock_refused() -> TestResult {
    let dir = proxy_temp_dir("upgrade-quiescence")?;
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

    let bearer = format!("bba_sess_{}", "w".repeat(64));
    let install_cont = dir.join("inst-cont");
    let exe_cont = copy_hgy_into_private_dir(&install_cont)?;

    // 1. Continuous `hgy watch` holding shared `.hgy-watch.lock` blocks `upgrade`, then stop -> ok.
    let srv_cont = UpgradeReleaseServer::start(
        &dir.join("srv-cont"),
        UpgradeReleaseConfig {
            version_tag: "v9.9.9".to_string(),
            expected_bearer: Some(bearer.clone()),
            sse_delay_before_close_ms: Some(15_000),
            ..UpgradeReleaseConfig::default()
        },
    )
    .await?;
    let url_cont = srv_cont.base_url();
    let ca_cont = srv_cont.ca_pem_path().to_string_lossy().into_owned();
    let pk_cont = srv_cont.pubkey_pem_path().to_string_lossy().into_owned();
    let hgy_home_str = hgy_home.to_string_lossy().into_owned();
    let (_ks_p, pass_p, _) =
        seed_enrolled_keystore_with_session(&hgy_home, &url_cont, "watch-lock-pass", &bearer)?;

    let mut watch_child = Command::new(&exe_cont)
        .env_clear()
        .env("HOME", &home)
        .env("PATH", std::env::var("PATH").unwrap_or_default())
        .env("HGY_HOME", &hgy_home_str)
        .env("HGY_TLS_CA_FILE", &ca_cont)
        .env("HGY_PASSPHRASE_FILE", pass_p.to_string_lossy().as_ref())
        .args([
            "--server",
            &url_cont,
            "--non-interactive",
            "watch",
            "--no-filter",
            "--stdout",
            "--lane",
            "admin",
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()?;

    tokio::time::timeout(
        std::time::Duration::from_secs(10),
        srv_cont.https.wait_for_sse_connect(),
    )
    .await?;

    let out_blocked = run_hgy_binary(
        &exe_cont,
        &home,
        &["upgrade", "--json", "--server", &url_cont],
        &[
            ("HGY_HOME", &hgy_home_str),
            ("HGY_TLS_CA_FILE", &ca_cont),
            ("HGY_TEST_RELEASE_PUBKEY_FILE", &pk_cont),
        ],
    )
    .await?;
    assert_eq!(out_blocked.status.code(), Some(1));
    let err_blocked: Value = serde_json::from_slice(&out_blocked.stderr)?;
    assert_eq!(err_blocked["code"], "CONFLICT");
    assert_eq!(err_blocked["retryable"], true);
    assert_eq!(err_blocked["hint"], "hgy_running");

    let _ = watch_child.kill().await;
    let _ = watch_child.wait().await;

    let out_unblocked = run_hgy_binary(
        &exe_cont,
        &home,
        &["upgrade", "--json", "--server", &url_cont],
        &[
            ("HGY_HOME", &hgy_home_str),
            ("HGY_TLS_CA_FILE", &ca_cont),
            ("HGY_TEST_RELEASE_PUBKEY_FILE", &pk_cont),
        ],
    )
    .await?;
    assert!(
        out_unblocked.status.success(),
        "upgrade should succeed after continuous watch exits: {}",
        String::from_utf8_lossy(&out_unblocked.stderr)
    );
    srv_cont.shutdown().await;

    // 2. Overlapping `hgy watch --once` blocks `upgrade`, then completes -> upgrade succeeds.
    let hgy_home_once = dir.join("hgy-home-once");
    fs::create_dir_all(&hgy_home_once)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(&hgy_home_once, fs::Permissions::from_mode(0o700))?;
    }
    let install_once = dir.join("inst-once");
    let exe_once = copy_hgy_into_private_dir(&install_once)?;
    let srv_once = UpgradeReleaseServer::start(
        &dir.join("srv-once"),
        UpgradeReleaseConfig {
            version_tag: "v9.9.9".to_string(),
            expected_bearer: Some(bearer.clone()),
            sse_delay_before_close_ms: Some(1_500),
            ..UpgradeReleaseConfig::default()
        },
    )
    .await?;
    let url_once = srv_once.base_url();
    let ca_once = srv_once.ca_pem_path().to_string_lossy().into_owned();
    let pk_once = srv_once.pubkey_pem_path().to_string_lossy().into_owned();
    let hgy_once_str = hgy_home_once.to_string_lossy().into_owned();
    let (_ks_o, pass_o, _) =
        seed_enrolled_keystore_with_session(&hgy_home_once, &url_once, "watch-once-pass", &bearer)?;

    let mut once_child = Command::new(&exe_once)
        .env_clear()
        .env("HOME", &home)
        .env("PATH", std::env::var("PATH").unwrap_or_default())
        .env("HGY_HOME", &hgy_once_str)
        .env("HGY_TLS_CA_FILE", &ca_once)
        .env("HGY_PASSPHRASE_FILE", pass_o.to_string_lossy().as_ref())
        .args([
            "--server",
            &url_once,
            "--non-interactive",
            "watch",
            "--once",
            "--no-filter",
            "--stdout",
            "--lane",
            "admin",
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()?;

    tokio::time::timeout(
        std::time::Duration::from_secs(10),
        srv_once.https.wait_for_sse_connect(),
    )
    .await?;

    let out_once_blocked = run_hgy_binary(
        &exe_once,
        &home,
        &["upgrade", "--json", "--server", &url_once],
        &[
            ("HGY_HOME", &hgy_once_str),
            ("HGY_TLS_CA_FILE", &ca_once),
            ("HGY_TEST_RELEASE_PUBKEY_FILE", &pk_once),
        ],
    )
    .await?;
    assert_eq!(out_once_blocked.status.code(), Some(1));
    let err_once: Value = serde_json::from_slice(&out_once_blocked.stderr)?;
    assert_eq!(err_once["code"], "CONFLICT");
    assert_eq!(err_once["hint"], "hgy_running");

    let once_status = once_child.wait().await?;
    assert!(once_status.success());

    let out_once_ok = run_hgy_binary(
        &exe_once,
        &home,
        &["upgrade", "--json", "--server", &url_once],
        &[
            ("HGY_HOME", &hgy_once_str),
            ("HGY_TLS_CA_FILE", &ca_once),
            ("HGY_TEST_RELEASE_PUBKEY_FILE", &pk_once),
        ],
    )
    .await?;
    assert!(out_once_ok.status.success());
    srv_once.shutdown().await;

    // 3. Held `.bba-keystore.lock` and overridden `.bba-mls-state.lock` block upgrade until free.
    let srv_locks = UpgradeReleaseServer::start(
        &dir.join("srv-locks"),
        UpgradeReleaseConfig {
            version_tag: "v9.9.9".to_string(),
            ..UpgradeReleaseConfig::default()
        },
    )
    .await?;
    let url_l = srv_locks.base_url();
    let ca_l = srv_locks.ca_pem_path().to_string_lossy().into_owned();
    let pk_l = srv_locks.pubkey_pem_path().to_string_lossy().into_owned();

    let lock_hgy_home = dir.join("hgy-home-locks");
    let custom_mls_dir = dir.join("custom-mls");
    fs::create_dir_all(&lock_hgy_home)?;
    fs::create_dir_all(&custom_mls_dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(&lock_hgy_home, fs::Permissions::from_mode(0o700))?;
        fs::set_permissions(&custom_mls_dir, fs::Permissions::from_mode(0o700))?;
    }
    let lock_hgy_str = lock_hgy_home.to_string_lossy().into_owned();
    let custom_mls_path = custom_mls_dir.join("mls-state.enc");
    let custom_mls_str = custom_mls_path.to_string_lossy().into_owned();

    let ks_lock_file = open_lock_file(&lock_hgy_home.join(".bba-keystore.lock"))?;
    ks_lock_file.try_lock()?;
    let install_ks = dir.join("inst-ks");
    let exe_ks = copy_hgy_into_private_dir(&install_ks)?;
    let out_ks = run_hgy_binary(
        &exe_ks,
        &home,
        &["upgrade", "--json", "--server", &url_l],
        &[
            ("HGY_HOME", &lock_hgy_str),
            ("HGY_TLS_CA_FILE", &ca_l),
            ("HGY_TEST_RELEASE_PUBKEY_FILE", &pk_l),
        ],
    )
    .await?;
    assert_eq!(out_ks.status.code(), Some(1));
    let err_ks: Value = serde_json::from_slice(&out_ks.stderr)?;
    assert_eq!(err_ks["hint"], "hgy_running");
    drop(ks_lock_file);

    let mls_lock_file = open_lock_file(&custom_mls_dir.join(".bba-mls-state.lock"))?;
    mls_lock_file.try_lock()?;
    let out_mls = run_hgy_binary(
        &exe_ks,
        &home,
        &[
            "upgrade",
            "--mls-state",
            &custom_mls_str,
            "--json",
            "--server",
            &url_l,
        ],
        &[
            ("HGY_HOME", &lock_hgy_str),
            ("HGY_TLS_CA_FILE", &ca_l),
            ("HGY_TEST_RELEASE_PUBKEY_FILE", &pk_l),
        ],
    )
    .await?;
    assert_eq!(out_mls.status.code(), Some(1));
    let err_mls: Value = serde_json::from_slice(&out_mls.stderr)?;
    assert_eq!(err_mls["hint"], "hgy_running");
    drop(mls_lock_file);

    let out_ok = run_hgy_binary(
        &exe_ks,
        &home,
        &[
            "upgrade",
            "--mls-state",
            &custom_mls_str,
            "--json",
            "--server",
            &url_l,
        ],
        &[
            ("HGY_HOME", &lock_hgy_str),
            ("HGY_TLS_CA_FILE", &ca_l),
            ("HGY_TEST_RELEASE_PUBKEY_FILE", &pk_l),
        ],
    )
    .await?;
    assert!(out_ok.status.success());

    srv_locks.shutdown().await;
    Ok(())
}

fn open_lock_file(path: &std::path::Path) -> std::io::Result<fs::File> {
    let mut opts = OpenOptions::new();
    opts.read(true).write(true).create(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        opts.mode(0o600);
    }
    opts.open(path)
}
