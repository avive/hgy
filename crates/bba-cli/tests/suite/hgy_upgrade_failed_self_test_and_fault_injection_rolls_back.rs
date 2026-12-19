//! Self-upgrade: staged self-check failures (wrong version or >10 s hang), post-rename self-check
//! rollback (`upgrade_rolled_back`), and fault injection across copy fallback, backup rename,
//! parent-dir `fsync`, live rename, and rollback restore (`upgrade_rollback_failed`).
#![cfg(feature = "test-doubles")]

use crate::common::https_test_server::proxy_temp_dir;
use crate::common::upgrade_release_server::{
    UpgradeReleaseConfig, UpgradeReleaseServer, build_version_echo_script,
    copy_hgy_into_private_dir, run_hgy_binary,
};
use serde_json::Value;
use std::fs;

type TestResult = Result<(), Box<dyn std::error::Error>>;

#[tokio::test]
async fn hgy_upgrade_failed_self_test_and_fault_injection_rolls_back() -> TestResult {
    let dir = proxy_temp_dir("upgrade-self-check-rollback")?;
    let home = dir.join("home");
    fs::create_dir_all(&home)?;

    // 1. Pre-replace self-check reporting wrong version fails cleanly without touching live exe.
    let install1 = dir.join("inst1");
    let live1 = copy_hgy_into_private_dir(&install1)?;
    let orig1 = fs::read(&live1)?;
    let srv_wrong_ver = UpgradeReleaseServer::start(
        &dir.join("srv1"),
        UpgradeReleaseConfig {
            version_tag: "v9.9.9".to_string(),
            custom_hgy_bytes: Some(build_version_echo_script("0.0.1", 0)),
            ..UpgradeReleaseConfig::default()
        },
    )
    .await?;
    let url1 = srv_wrong_ver.base_url();
    let ca1 = srv_wrong_ver.ca_pem_path().to_string_lossy().into_owned();
    let pk1 = srv_wrong_ver
        .pubkey_pem_path()
        .to_string_lossy()
        .into_owned();

    let out1 = run_hgy_binary(
        &live1,
        &home,
        &["upgrade", "--json", "--server", &url1],
        &[
            ("HGY_TLS_CA_FILE", &ca1),
            ("HGY_TEST_RELEASE_PUBKEY_FILE", &pk1),
        ],
    )
    .await?;
    assert_eq!(out1.status.code(), Some(1));
    assert_eq!(fs::read(&live1)?, orig1);
    assert!(!install1.join("hgy.previous").exists());
    srv_wrong_ver.shutdown().await;

    // 2. Pre-replace self-check hanging past 10 s timeout kills child and never installs.
    let hang_script = b"#!/bin/sh\nsleep 25\n";
    let srv_hang = UpgradeReleaseServer::start(
        &dir.join("srv-hang"),
        UpgradeReleaseConfig {
            version_tag: "v9.9.9".to_string(),
            custom_hgy_bytes: Some(hang_script.to_vec()),
            ..UpgradeReleaseConfig::default()
        },
    )
    .await?;
    let url_h = srv_hang.base_url();
    let ca_h = srv_hang.ca_pem_path().to_string_lossy().into_owned();
    let pk_h = srv_hang.pubkey_pem_path().to_string_lossy().into_owned();
    let out_hang = run_hgy_binary(
        &live1,
        &home,
        &["upgrade", "--json", "--server", &url_h],
        &[
            ("HGY_TLS_CA_FILE", &ca_h),
            ("HGY_TEST_RELEASE_PUBKEY_FILE", &pk_h),
        ],
    )
    .await?;
    assert_eq!(out_hang.status.code(), Some(1));
    let err_h: Value = serde_json::from_slice(&out_hang.stderr)?;
    assert!(
        err_h["message"]
            .as_str()
            .is_some_and(|m| m.contains("timed out")),
        "expected 10s self-check timeout message: {err_h}"
    );
    assert_eq!(fs::read(&live1)?, orig1);
    srv_hang.shutdown().await;

    // 3. Post-rename self-check failure (`$0` passes `.tmp`, fails live) rolls back automatically.
    let post_fail_script = br#"#!/bin/sh
case "$0" in
  *.tmp)
    if [ "$1" = "version" ] && [ "$2" = "--json" ]; then
      printf '{"cli_version":"9.9.9","api_version":"v1"}\n'
      exit 0
    fi
    ;;
  *)
    exit 42
    ;;
esac
"#;
    let srv_post_fail = UpgradeReleaseServer::start(
        &dir.join("srv-post"),
        UpgradeReleaseConfig {
            version_tag: "v9.9.9".to_string(),
            custom_hgy_bytes: Some(post_fail_script.to_vec()),
            ..UpgradeReleaseConfig::default()
        },
    )
    .await?;
    let url_p = srv_post_fail.base_url();
    let ca_p = srv_post_fail.ca_pem_path().to_string_lossy().into_owned();
    let pk_p = srv_post_fail
        .pubkey_pem_path()
        .to_string_lossy()
        .into_owned();

    let out_post = run_hgy_binary(
        &live1,
        &home,
        &["upgrade", "--json", "--server", &url_p],
        &[
            ("HGY_TLS_CA_FILE", &ca_p),
            ("HGY_TEST_RELEASE_PUBKEY_FILE", &pk_p),
        ],
    )
    .await?;
    assert_eq!(out_post.status.code(), Some(1));
    let err_post: Value = serde_json::from_slice(&out_post.stderr)?;
    assert_eq!(err_post["hint"], "upgrade_rolled_back");
    assert_eq!(fs::read(&live1)?, orig1);

    // 4. Simulated rollback failure (`upgrade_rollback_failed`) names both live_exe and hgy.previous.
    let out_rb_fail = run_hgy_binary(
        &live1,
        &home,
        &["upgrade", "--json", "--server", &url_p],
        &[
            ("HGY_TLS_CA_FILE", &ca_p),
            ("HGY_TEST_RELEASE_PUBKEY_FILE", &pk_p),
            ("HGY_TEST_UPGRADE_FAIL_AT", "rollback_restore"),
        ],
    )
    .await?;
    assert_eq!(out_rb_fail.status.code(), Some(1));
    let err_rb: Value = serde_json::from_slice(&out_rb_fail.stderr)?;
    assert_eq!(err_rb["code"], "INTERNAL_ERROR");
    assert_eq!(err_rb["hint"], "upgrade_rollback_failed");
    let rb_msg = err_rb["message"].as_str().unwrap_or("");
    let prev1 = install1.join("hgy.previous");
    assert!(
        rb_msg.contains(&live1.to_string_lossy().into_owned())
            && rb_msg.contains(&prev1.to_string_lossy().into_owned()),
        "rollback failure must name both live and previous paths: {rb_msg}"
    );
    srv_post_fail.shutdown().await;

    // 5. Fault injection at copy fallback, backup rename, backup fsync, live rename, live fsync.
    let srv_good = UpgradeReleaseServer::start(
        &dir.join("srv-good"),
        UpgradeReleaseConfig {
            version_tag: "v9.9.9".to_string(),
            ..UpgradeReleaseConfig::default()
        },
    )
    .await?;
    let url_g = srv_good.base_url();
    let ca_g = srv_good.ca_pem_path().to_string_lossy().into_owned();
    let pk_g = srv_good.pubkey_pem_path().to_string_lossy().into_owned();

    for (fault, expected_hint) in [
        ("copy_fallback", None),
        ("backup_rename", None),
        ("backup_fsync", None),
        ("live_rename", None),
        ("live_fsync", Some("upgrade_rolled_back")),
    ] {
        let inst = dir.join(format!("inst-{fault}"));
        let exe = copy_hgy_into_private_dir(&inst)?;
        let orig = fs::read(&exe)?;
        let out = run_hgy_binary(
            &exe,
            &home,
            &["upgrade", "--json", "--server", &url_g],
            &[
                ("HGY_TLS_CA_FILE", &ca_g),
                ("HGY_TEST_RELEASE_PUBKEY_FILE", &pk_g),
                ("HGY_TEST_UPGRADE_FAIL_AT", fault),
            ],
        )
        .await?;
        assert_eq!(out.status.code(), Some(1), "fault={fault}");
        let err: Value = serde_json::from_slice(&out.stderr)?;
        assert_eq!(err["code"], "INTERNAL_ERROR", "fault={fault}");
        if let Some(h) = expected_hint {
            assert_eq!(err["hint"], h, "fault={fault}");
        }
        assert_eq!(
            fs::read(&exe)?,
            orig,
            "original must remain intact for fault={fault}"
        );
    }

    // Also verify copy-fallback completion produces valid hgy.previous and new hgy.
    let inst_cf_ok = dir.join("inst-cf-ok");
    let exe_cf_ok = copy_hgy_into_private_dir(&inst_cf_ok)?;
    let orig_cf_ok = fs::read(&exe_cf_ok)?;
    let out_cf_ok = run_hgy_binary(
        &exe_cf_ok,
        &home,
        &["upgrade", "--json", "--server", &url_g],
        &[
            ("HGY_TLS_CA_FILE", &ca_g),
            ("HGY_TEST_RELEASE_PUBKEY_FILE", &pk_g),
            ("HGY_TEST_UPGRADE_FAIL_AT", "copy_fallback_succeed"),
        ],
    )
    .await?;
    assert!(out_cf_ok.status.success());
    assert_eq!(fs::read(inst_cf_ok.join("hgy.previous"))?, orig_cf_ok);

    srv_good.shutdown().await;
    Ok(())
}
