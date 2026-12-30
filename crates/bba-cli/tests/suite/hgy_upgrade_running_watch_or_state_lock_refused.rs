//! Self-upgrade: active continuous `hgy watch`, overlapping `hgy watch --once`, held
//! `.bba-keystore.lock`, and held `.bba-mls-state.lock` (including overridden `HGY_MLS_STATE` /
//! `--mls-state`) each refuse real `hgy upgrade` with `CONFLICT`, `retryable: true`, exit `1`,
//! hint `hgy_running`, while read-only `hgy upgrade --dry-run` and no-op already-current
//! `hgy upgrade` run cleanly beside them without touching the binary, and once released the real
//! upgrade runs cleanly.
#![cfg(feature = "test-doubles")]

use crate::common::https_test_server::{proxy_temp_dir, seed_enrolled_keystore_with_session};
use crate::common::upgrade_release_server::{
    UpgradeReleaseConfig, UpgradeReleaseServer, copy_hgy_into_private_dir, run_hgy_binary,
    snapshot_dir_tree,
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

    let install_cont_before = snapshot_dir_tree(&install_cont)?;
    let out_dry_watch = run_hgy_binary(
        &exe_cont,
        &home,
        &["upgrade", "--dry-run", "--json", "--server", &url_cont],
        &[
            ("HGY_HOME", &hgy_home_str),
            ("HGY_TLS_CA_FILE", &ca_cont),
            ("HGY_TEST_RELEASE_PUBKEY_FILE", &pk_cont),
        ],
    )
    .await?;
    assert!(
        out_dry_watch.status.success(),
        "dry-run should succeed beside running continuous watch: {}",
        String::from_utf8_lossy(&out_dry_watch.stderr)
    );
    let dry_watch_json: Value = serde_json::from_slice(&out_dry_watch.stdout)?;
    assert_eq!(dry_watch_json["dry_run"], true);
    assert_eq!(dry_watch_json["upgraded"], false);
    assert_eq!(dry_watch_json["already_current"], false);
    assert_eq!(dry_watch_json["signature"], "verified");
    assert_eq!(snapshot_dir_tree(&install_cont)?, install_cont_before);
    assert!(
        watch_child.try_wait()?.is_none(),
        "continuous watch must remain running after upgrade --dry-run"
    );

    let out_dry_current = run_hgy_binary(
        &exe_cont,
        &home,
        &[
            "upgrade",
            "--dry-run",
            "--version",
            env!("CARGO_PKG_VERSION"),
            "--json",
            "--server",
            &url_cont,
        ],
        &[
            ("HGY_HOME", &hgy_home_str),
            ("HGY_TLS_CA_FILE", &ca_cont),
            ("HGY_TEST_RELEASE_PUBKEY_FILE", &pk_cont),
        ],
    )
    .await?;
    assert!(
        out_dry_current.status.success(),
        "already-current dry-run should succeed beside running watch: {}",
        String::from_utf8_lossy(&out_dry_current.stderr)
    );
    let dry_current_json: Value = serde_json::from_slice(&out_dry_current.stdout)?;
    assert_eq!(dry_current_json["dry_run"], true);
    assert_eq!(dry_current_json["already_current"], true);
    assert_eq!(dry_current_json["signature"], "not_checked");

    // Non-dry-run `hgy upgrade` when the target already equals the running version also succeeds
    // beside continuous `hgy watch`, both with `--version <current>` and via live discovery.
    let out_real_current_explicit = run_hgy_binary(
        &exe_cont,
        &home,
        &[
            "upgrade",
            "--version",
            env!("CARGO_PKG_VERSION"),
            "--json",
            "--server",
            &url_cont,
        ],
        &[
            ("HGY_HOME", &hgy_home_str),
            ("HGY_TLS_CA_FILE", &ca_cont),
            ("HGY_TEST_RELEASE_PUBKEY_FILE", &pk_cont),
        ],
    )
    .await?;
    assert!(
        out_real_current_explicit.status.success(),
        "already-current explicit upgrade should succeed beside running watch: {}",
        String::from_utf8_lossy(&out_real_current_explicit.stderr)
    );
    let real_current_explicit_json: Value =
        serde_json::from_slice(&out_real_current_explicit.stdout)?;
    assert_eq!(real_current_explicit_json["dry_run"], false);
    assert_eq!(real_current_explicit_json["upgraded"], false);
    assert_eq!(real_current_explicit_json["already_current"], true);
    assert_eq!(real_current_explicit_json["signature"], "not_checked");

    let srv_same = UpgradeReleaseServer::start(
        &dir.join("srv-same"),
        UpgradeReleaseConfig {
            version_tag: format!("v{}", env!("CARGO_PKG_VERSION")),
            ..UpgradeReleaseConfig::default()
        },
    )
    .await?;
    let url_same = srv_same.base_url();
    let ca_same = srv_same.ca_pem_path().to_string_lossy().into_owned();
    let pk_same = srv_same.pubkey_pem_path().to_string_lossy().into_owned();
    let out_real_current_live = run_hgy_binary(
        &exe_cont,
        &home,
        &["upgrade", "--json", "--server", &url_same],
        &[
            ("HGY_HOME", &hgy_home_str),
            ("HGY_TLS_CA_FILE", &ca_same),
            ("HGY_TEST_RELEASE_PUBKEY_FILE", &pk_same),
        ],
    )
    .await?;
    assert!(
        out_real_current_live.status.success(),
        "already-current discovered upgrade should succeed beside running watch: {}",
        String::from_utf8_lossy(&out_real_current_live.stderr)
    );
    let real_current_live_json: Value = serde_json::from_slice(&out_real_current_live.stdout)?;
    assert_eq!(real_current_live_json["dry_run"], false);
    assert_eq!(real_current_live_json["upgraded"], false);
    assert_eq!(real_current_live_json["already_current"], true);
    assert_eq!(real_current_live_json["signature"], "not_checked");
    assert_eq!(snapshot_dir_tree(&install_cont)?, install_cont_before);
    assert!(
        watch_child.try_wait()?.is_none(),
        "continuous watch must remain running after already-current upgrade"
    );
    srv_same.shutdown().await;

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
    let out_ks_dry = run_hgy_binary(
        &exe_ks,
        &home,
        &["upgrade", "--dry-run", "--json", "--server", &url_l],
        &[
            ("HGY_HOME", &lock_hgy_str),
            ("HGY_TLS_CA_FILE", &ca_l),
            ("HGY_TEST_RELEASE_PUBKEY_FILE", &pk_l),
        ],
    )
    .await?;
    assert!(
        out_ks_dry.status.success(),
        "dry-run should succeed while .bba-keystore.lock is held: {}",
        String::from_utf8_lossy(&out_ks_dry.stderr)
    );
    let ks_dry_json: Value = serde_json::from_slice(&out_ks_dry.stdout)?;
    assert_eq!(ks_dry_json["dry_run"], true);
    assert_eq!(ks_dry_json["upgraded"], false);
    assert_eq!(ks_dry_json["signature"], "verified");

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

    // `hgy -- upgrade` must still check locks under `HGY_HOME` (never fall back to `~/.hgy`).
    let out_ks_dashdash = run_hgy_binary(
        &exe_ks,
        &home,
        &["--json", "--server", &url_l, "--", "upgrade"],
        &[
            ("HGY_HOME", &lock_hgy_str),
            ("HGY_TLS_CA_FILE", &ca_l),
            ("HGY_TEST_RELEASE_PUBKEY_FILE", &pk_l),
        ],
    )
    .await?;
    assert_eq!(out_ks_dashdash.status.code(), Some(1));
    let err_ks_dashdash: Value = serde_json::from_slice(&out_ks_dashdash.stderr)?;
    assert_eq!(err_ks_dashdash["code"], "CONFLICT");
    assert_eq!(err_ks_dashdash["hint"], "hgy_running");
    drop(ks_lock_file);

    let mls_lock_file = open_lock_file(&custom_mls_dir.join(".bba-mls-state.lock"))?;
    mls_lock_file.try_lock()?;
    let out_mls_dry = run_hgy_binary(
        &exe_ks,
        &home,
        &[
            "upgrade",
            "--dry-run",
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
    assert!(
        out_mls_dry.status.success(),
        "dry-run should succeed while .bba-mls-state.lock is held: {}",
        String::from_utf8_lossy(&out_mls_dry.stderr)
    );
    let mls_dry_json: Value = serde_json::from_slice(&out_mls_dry.stdout)?;
    assert_eq!(mls_dry_json["dry_run"], true);
    assert_eq!(mls_dry_json["upgraded"], false);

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

    // 4. Exclusive watch/keystore/mls-state locks remain continuously held across staged pre-replace
    //    self-check through completion, and initially absent locks + missing HGY_HOME stay absent.
    let hold_hgy_home = dir.join("hgy-home-hold");
    fs::create_dir_all(&hold_hgy_home)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(&hold_hgy_home, fs::Permissions::from_mode(0o700))?;
    }
    let watch_l = open_lock_file(&hold_hgy_home.join(".hgy-watch.lock"))?;
    let ks_l = open_lock_file(&hold_hgy_home.join(".bba-keystore.lock"))?;
    let mls_l = open_lock_file(&hold_hgy_home.join(".bba-mls-state.lock"))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(
            hold_hgy_home.join(".hgy-watch.lock"),
            fs::Permissions::from_mode(0o600),
        )?;
        fs::set_permissions(
            hold_hgy_home.join(".bba-keystore.lock"),
            fs::Permissions::from_mode(0o600),
        )?;
        fs::set_permissions(
            hold_hgy_home.join(".bba-mls-state.lock"),
            fs::Permissions::from_mode(0o600),
        )?;
    }
    drop((watch_l, ks_l, mls_l));

    let ready_marker = dir.join("selfcheck-ready");
    let release_marker = dir.join("selfcheck-release");
    let hold_script = format!(
        "#!/bin/sh\nif [ \"$1\" = \"version\" ] && [ \"$2\" = \"--json\" ]; then\n  : > '{}'\n  i=0\n  while [ ! -f '{}' ] && [ \"$i\" -lt 80 ]; do\n    sleep 0.1\n    i=$((i + 1))\n  done\n  printf '{{\"cli_version\":\"9.9.9\",\"api_version\":\"v1\"}}\\n'\n  exit 0\nfi\nexit 0\n",
        ready_marker.display(),
        release_marker.display()
    );
    let srv_hold = UpgradeReleaseServer::start(
        &dir.join("srv-hold"),
        UpgradeReleaseConfig {
            version_tag: "v9.9.9".to_string(),
            custom_hgy_bytes: Some(hold_script.into_bytes()),
            ..UpgradeReleaseConfig::default()
        },
    )
    .await?;
    let url_h = srv_hold.base_url();
    let ca_h = srv_hold.ca_pem_path().to_string_lossy().into_owned();
    let pk_h = srv_hold.pubkey_pem_path().to_string_lossy().into_owned();
    let hold_hgy_str = hold_hgy_home.to_string_lossy().into_owned();
    let install_hold = dir.join("inst-hold");
    let exe_hold = copy_hgy_into_private_dir(&install_hold)?;

    let upgrade_child = Command::new(&exe_hold)
        .env_clear()
        .env("HOME", &home)
        .env("PATH", std::env::var("PATH").unwrap_or_default())
        .env("HGY_HOME", &hold_hgy_str)
        .env("HGY_TLS_CA_FILE", &ca_h)
        .env("HGY_TEST_RELEASE_PUBKEY_FILE", &pk_h)
        .args(["upgrade", "--json", "--server", &url_h])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()?;

    let wait_deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(10);
    while !ready_marker.exists() {
        assert!(
            tokio::time::Instant::now() < wait_deadline,
            "timed out waiting for staged pre-replace self-check to start"
        );
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }

    // While pre-replace self-check is running inside `execute_atomic_upgrade`, `.hgy-upgrade.lock`
    // AND all three quiescence locks must still be exclusively held (never dropped early).
    let probe_u = open_lock_file(&install_hold.join(".hgy-upgrade.lock"))?;
    assert!(matches!(
        probe_u.try_lock(),
        Err(fs::TryLockError::WouldBlock)
    ));
    let probe_w = open_lock_file(&hold_hgy_home.join(".hgy-watch.lock"))?;
    assert!(matches!(
        probe_w.try_lock_shared(),
        Err(fs::TryLockError::WouldBlock)
    ));
    let probe_k = open_lock_file(&hold_hgy_home.join(".bba-keystore.lock"))?;
    assert!(matches!(
        probe_k.try_lock(),
        Err(fs::TryLockError::WouldBlock)
    ));
    let probe_m = open_lock_file(&hold_hgy_home.join(".bba-mls-state.lock"))?;
    assert!(matches!(
        probe_m.try_lock(),
        Err(fs::TryLockError::WouldBlock)
    ));
    drop((probe_u, probe_w, probe_k, probe_m));

    fs::write(&release_marker, b"go\n")?;
    let upgrade_out = upgrade_child.wait_with_output().await?;
    assert!(
        upgrade_out.status.success(),
        "held-quiescence upgrade failed: {}",
        String::from_utf8_lossy(&upgrade_out.stderr)
    );

    // After upgrade finishes, all four locks are released cleanly.
    let rel_u = open_lock_file(&install_hold.join(".hgy-upgrade.lock"))?;
    rel_u.try_lock()?;
    let rel_w = open_lock_file(&hold_hgy_home.join(".hgy-watch.lock"))?;
    rel_w.try_lock()?;
    let rel_k = open_lock_file(&hold_hgy_home.join(".bba-keystore.lock"))?;
    rel_k.try_lock()?;
    let rel_m = open_lock_file(&hold_hgy_home.join(".bba-mls-state.lock"))?;
    rel_m.try_lock()?;
    drop((rel_u, rel_w, rel_k, rel_m));

    // When HGY_HOME and state/watch locks are initially absent, upgrade succeeds without creating
    // HGY_HOME or any lock file under it.
    let absent_hgy_home = dir.join("absent-hgy-home-locks");
    let absent_hgy_str = absent_hgy_home.to_string_lossy().into_owned();
    let install_absent = dir.join("inst-absent");
    let exe_absent = copy_hgy_into_private_dir(&install_absent)?;
    let out_absent = run_hgy_binary(
        &exe_absent,
        &home,
        &["upgrade", "--json", "--server", &url_h],
        &[
            ("HGY_HOME", &absent_hgy_str),
            ("HGY_TLS_CA_FILE", &ca_h),
            ("HGY_TEST_RELEASE_PUBKEY_FILE", &pk_h),
        ],
    )
    .await?;
    assert!(out_absent.status.success());
    assert!(!absent_hgy_home.exists());

    srv_hold.shutdown().await;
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
