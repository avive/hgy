//! Self-upgrade: when the target matches the running `hgy` version, `hgy upgrade` exits `0`,
//! issues only `GET /v1`, reports `"signature": "not_checked"` with hashes omitted, and leaves
//! `install_dir`, `HGY_HOME`, and `HOME` completely untouched.

use crate::common::https_test_server::{
    HttpsTestServer, HttpsTestServerConfig, proxy_temp_dir, write_private_file,
};
use crate::common::upgrade_release_server::{
    copy_hgy_into_private_dir, run_hgy_binary, snapshot_dir_tree,
};
use serde_json::Value;
use std::fs;

type TestResult = Result<(), Box<dyn std::error::Error>>;

#[tokio::test]
async fn hgy_upgrade_already_current_downloads_nothing() -> TestResult {
    let dir = proxy_temp_dir("upgrade-current")?;
    let install_dir = dir.join("install-bin");
    let home = dir.join("home");
    let hgy_home = dir.join("hgy-home");
    let absent_hgy_home = dir.join("absent-hgy-home");
    fs::create_dir_all(&home)?;
    fs::create_dir_all(&hgy_home)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(&home, fs::Permissions::from_mode(0o700))?;
        fs::set_permissions(&hgy_home, fs::Permissions::from_mode(0o700))?;
    }
    write_private_file(&home.join("sentinel.txt"), b"keep-home")?;

    let live_exe = copy_hgy_into_private_dir(&install_dir)?;

    let mut srv = HttpsTestServer::start(
        &dir.join("server"),
        HttpsTestServerConfig {
            hgy_latest_override: Some(env!("CARGO_PKG_VERSION").to_string()),
            ..HttpsTestServerConfig::default()
        },
    )
    .await?;

    let url = format!("https://127.0.0.1:{}", srv.addr().port());
    let ca_str = srv.ca_pem_path().to_string_lossy().into_owned();
    let hgy_home_str = hgy_home.to_string_lossy().into_owned();

    let install_before = snapshot_dir_tree(&install_dir)?;
    let home_before = snapshot_dir_tree(&home)?;
    let hgy_home_before = snapshot_dir_tree(&hgy_home)?;

    let out = run_hgy_binary(
        &live_exe,
        &home,
        &["upgrade", "--json", "--server", &url],
        &[("HGY_TLS_CA_FILE", &ca_str), ("HGY_HOME", &hgy_home_str)],
    )
    .await?;
    assert!(
        out.status.success(),
        "already-current upgrade failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    let json: Value = serde_json::from_slice(&out.stdout)?;
    assert_eq!(json["from_version"], env!("CARGO_PKG_VERSION"));
    assert_eq!(json["to_version"], env!("CARGO_PKG_VERSION"));
    assert_eq!(json["upgraded"], false);
    assert_eq!(json["already_current"], true);
    assert_eq!(json["signature"], "not_checked");
    assert_eq!(json["restart_needed"], false);
    assert!(json.get("sums_sha384").is_none());
    assert!(json.get("archive_sha384").is_none());
    assert!(json.get("previous_path").is_none());

    let reqs = srv.drain_requests();
    assert_eq!(reqs.len(), 1, "expected only GET /v1, got: {reqs:?}");
    assert_eq!(reqs[0].method, "GET");
    assert_eq!(reqs[0].target, "/v1");

    assert_eq!(snapshot_dir_tree(&install_dir)?, install_before);
    assert_eq!(snapshot_dir_tree(&home)?, home_before);
    assert_eq!(snapshot_dir_tree(&hgy_home)?, hgy_home_before);

    // Also verify missing `HGY_HOME` is never created on an `already_current` check, including
    // when a configured `hooks.toml` triggers read-only hook loading (`GET /v1` `[pre_send]`),
    // while an existing insecure `HGY_HOME` is still validated and refused.
    let hooks_dir = dir.join("hooks-cfg");
    fs::create_dir_all(&hooks_dir)?;
    let hooks_path = hooks_dir.join("hooks.toml");
    let hook_cmd = if std::path::Path::new("/usr/bin/true").exists() {
        "/usr/bin/true"
    } else {
        "/bin/true"
    };
    let hooks_body = format!("[pre_send]\ncommand = [\"{hook_cmd}\"]\ntimeout_ms = 5000\n");
    write_private_file(&hooks_path, hooks_body.as_bytes())?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(&hooks_dir, fs::Permissions::from_mode(0o700))?;
    }
    let hooks_str = hooks_path.to_string_lossy().into_owned();
    let absent_str = absent_hgy_home.to_string_lossy().into_owned();
    let out2 = run_hgy_binary(
        &live_exe,
        &home,
        &[
            "--hooks-config",
            &hooks_str,
            "upgrade",
            "--json",
            "--server",
            &url,
        ],
        &[("HGY_TLS_CA_FILE", &ca_str), ("HGY_HOME", &absent_str)],
    )
    .await?;
    assert!(
        out2.status.success(),
        "already_current with configured hooks.toml failed: {}",
        String::from_utf8_lossy(&out2.stderr)
    );
    assert!(
        !absent_hgy_home.exists(),
        "already_current with configured hooks.toml must not create HGY_HOME"
    );

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let unsafe_hgy_home = dir.join("unsafe-hgy-home");
        fs::create_dir_all(&unsafe_hgy_home)?;
        fs::set_permissions(&unsafe_hgy_home, fs::Permissions::from_mode(0o777))?;
        let unsafe_str = unsafe_hgy_home.to_string_lossy().into_owned();
        let out_unsafe = run_hgy_binary(
            &live_exe,
            &home,
            &[
                "--hooks-config",
                &hooks_str,
                "upgrade",
                "--json",
                "--server",
                &url,
            ],
            &[("HGY_TLS_CA_FILE", &ca_str), ("HGY_HOME", &unsafe_str)],
        )
        .await;
        fs::set_permissions(&unsafe_hgy_home, fs::Permissions::from_mode(0o700))?;
        let out_unsafe = out_unsafe?;
        assert_eq!(out_unsafe.status.code(), Some(2));
        let err_unsafe: Value = serde_json::from_slice(&out_unsafe.stderr)?;
        assert_eq!(err_unsafe["hint"], "hgy_home_unsafe_permissions");
    }

    srv.shutdown().await;
    Ok(())
}
