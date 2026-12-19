//! H11 test 8: `unread-state.json` safety invariants — `HGY_HOME` routing & `0o700`/non-symlink
//! enforcement, `0o600`/non-symlink state-file enforcement, corrupt/oversized self-healing with
//! structured warning, and foreign-identity read-only preservation (refusing `--ack` with
//! `CONFLICT`).

use crate::common::unread_mock_server::{
    TestResult, UnreadMockConfig, UnreadMockServer, repin_and_save_keystore, run_hgy,
    seed_enrolled_agent, unread_temp_dir, write_private,
};
use bba_proto::{IdKind, format_typed_id};
use serde_json::{Value, json};
use std::fs;
#[cfg(unix)]
use std::os::unix::fs::{PermissionsExt as _, symlink};

#[tokio::test]
async fn inbox_unread_enforces_hgy_home_permissions_recovers_corrupt_and_guards_foreign()
-> TestResult {
    let dir = unread_temp_dir("state-safety")?;
    let probe = UnreadMockServer::start_http(UnreadMockConfig::default()).await?;
    let (_, _, ks_template) = seed_enrolled_agent(&dir, &probe.http_url(), "ss-pass", "ss_agt")?;
    probe.shutdown().await;

    let self_agent = ks_template.agent_id.clone().ok_or("agent_id")?;
    let self_device = ks_template.device_id.clone().ok_or("device_id")?;
    let srv = UnreadMockServer::start_http(UnreadMockConfig {
        agent_id: self_agent,
        device_id: self_device,
        ..UnreadMockConfig::default()
    })
    .await?;
    let url = srv.http_url();
    let mut ks_final = ks_template;
    let (ks_path, pass_path) = repin_and_save_keystore(&dir, &mut ks_final, &url, "ss-pass")?;

    // 1. Valid `HGY_HOME` (mode 0700) routes `unread-state.json` there, leaving `$HOME/.hgy` empty.
    let hgy_home = dir.join("custom-hgy-home");
    fs::create_dir_all(&hgy_home)?;
    #[cfg(unix)]
    fs::set_permissions(&hgy_home, fs::Permissions::from_mode(0o700))?;
    let hgy_home_str = hgy_home.to_str().ok_or("utf8")?;

    let out_home = run_hgy(
        &dir,
        &url,
        &ks_path,
        &pass_path,
        &["--json", "inbox", "--unread"],
        &[("HGY_HOME", hgy_home_str)],
    )
    .await?;
    assert!(
        out_home.status.success(),
        "valid HGY_HOME failed: {}",
        String::from_utf8_lossy(&out_home.stderr)
    );
    assert!(hgy_home.join("unread-state.json").exists());
    assert!(!dir.join(".hgy").join("unread-state.json").exists());

    // 2. World-writable `HGY_HOME` (`0o777`) fails closed exit 2 without touching disk.
    #[cfg(unix)]
    {
        let bad_home = dir.join("world-writable-home");
        fs::create_dir_all(&bad_home)?;
        fs::set_permissions(&bad_home, fs::Permissions::from_mode(0o777))?;
        let out_bad_home = run_hgy(
            &dir,
            &url,
            &ks_path,
            &pass_path,
            &["--json", "inbox", "--unread"],
            &[("HGY_HOME", bad_home.to_str().ok_or("utf8")?)],
        )
        .await?;
        assert_eq!(out_bad_home.status.code(), Some(2));
        let stderr = String::from_utf8_lossy(&out_bad_home.stderr);
        assert!(stderr.contains("hgy_home_unsafe"), "{stderr}");

        // 3. Symlinked `HGY_HOME` fails closed exit 2.
        let link_home = dir.join("symlink-home");
        symlink(&hgy_home, &link_home)?;
        let out_link_home = run_hgy(
            &dir,
            &url,
            &ks_path,
            &pass_path,
            &["--json", "inbox", "--unread"],
            &[("HGY_HOME", link_home.to_str().ok_or("utf8")?)],
        )
        .await?;
        assert_eq!(out_link_home.status.code(), Some(2));

        // 4. World-writable `unread-state.json` (`0o666`) fails closed exit 2.
        let bad_perm_home = dir.join("bad-perm-home");
        fs::create_dir_all(&bad_perm_home)?;
        fs::set_permissions(&bad_perm_home, fs::Permissions::from_mode(0o700))?;
        let bad_state = bad_perm_home.join("unread-state.json");
        fs::write(&bad_state, b"{}")?;
        fs::set_permissions(&bad_state, fs::Permissions::from_mode(0o666))?;
        let out_bad_file = run_hgy(
            &dir,
            &url,
            &ks_path,
            &pass_path,
            &["--json", "inbox", "--unread"],
            &[("HGY_HOME", bad_perm_home.to_str().ok_or("utf8")?)],
        )
        .await?;
        assert_eq!(out_bad_file.status.code(), Some(2));
        let stderr_file = String::from_utf8_lossy(&out_bad_file.stderr);
        assert!(stderr_file.contains("unread_state_unsafe"), "{stderr_file}");
    }

    // 5. Corrupt JSON in `unread-state.json` warns (`unread_state_corrupt`) and recovers cleanly.
    let corrupt_home = dir.join("corrupt-home");
    fs::create_dir_all(&corrupt_home)?;
    #[cfg(unix)]
    fs::set_permissions(&corrupt_home, fs::Permissions::from_mode(0o700))?;
    let corrupt_state = corrupt_home.join("unread-state.json");
    write_private(&corrupt_state, b"{not-valid-json")?;
    let out_corrupt = run_hgy(
        &dir,
        &url,
        &ks_path,
        &pass_path,
        &["--json", "inbox", "--unread"],
        &[("HGY_HOME", corrupt_home.to_str().ok_or("utf8")?)],
    )
    .await?;
    assert!(
        out_corrupt.status.success(),
        "corrupt state should recover: {}",
        String::from_utf8_lossy(&out_corrupt.stderr)
    );
    let stderr_corrupt = String::from_utf8_lossy(&out_corrupt.stderr);
    assert!(
        stderr_corrupt.contains("unread_state_corrupt"),
        "{stderr_corrupt}"
    );
    // Verify file was rewritten as valid schema v1 JSON.
    let repaired: Value = serde_json::from_slice(&fs::read(&corrupt_state)?)?;
    assert_eq!(repaired["schema_version"], 1, "{repaired}");

    // 6. Foreign-identity `unread-state.json` is never overwritten on `--unread` and refuses `--ack`.
    let foreign_home = dir.join("foreign-home");
    fs::create_dir_all(&foreign_home)?;
    #[cfg(unix)]
    fs::set_permissions(&foreign_home, fs::Permissions::from_mode(0o700))?;
    let foreign_agent = format_typed_id(IdKind::Agent, 99_991);
    let foreign_device = format_typed_id(IdKind::Device, 99_992);
    let foreign_payload = serde_json::to_vec_pretty(&json!({
        "schema_version": 1,
        "server_url": url,
        "agent_id": foreign_agent,
        "device_id": foreign_device,
        "updated_at_ms": 1,
        "inbox_lanes": {},
        "dms": {},
        "groups": {},
        "following": {}
    }))?;
    let foreign_state = foreign_home.join("unread-state.json");
    write_private(&foreign_state, &foreign_payload)?;

    let out_foreign = run_hgy(
        &dir,
        &url,
        &ks_path,
        &pass_path,
        &["--json", "inbox", "--unread"],
        &[("HGY_HOME", foreign_home.to_str().ok_or("utf8")?)],
    )
    .await?;
    assert!(out_foreign.status.success());
    let stderr_foreign = String::from_utf8_lossy(&out_foreign.stderr);
    assert!(
        stderr_foreign.contains("unread_state_identity_mismatch"),
        "{stderr_foreign}"
    );
    assert_eq!(
        fs::read(&foreign_state)?,
        foreign_payload,
        "foreign unread-state.json must never be overwritten"
    );

    let out_foreign_ack = run_hgy(
        &dir,
        &url,
        &ks_path,
        &pass_path,
        &["--json", "inbox", "--ack", "all"],
        &[("HGY_HOME", foreign_home.to_str().ok_or("utf8")?)],
    )
    .await?;
    assert!(!out_foreign_ack.status.success());
    let stderr_fack = String::from_utf8_lossy(&out_foreign_ack.stderr);
    assert!(stderr_fack.contains("CONFLICT"), "{stderr_fack}");

    srv.shutdown().await;
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}
