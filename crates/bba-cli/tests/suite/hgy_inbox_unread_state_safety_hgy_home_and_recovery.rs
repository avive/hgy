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
use std::path::Path;
use std::process::Output;
use tokio::process::Command;

async fn run_hgy_via_home_env(
    home: &Path,
    server_url: &str,
    pass_file: &Path,
    args: &[&str],
    extra_env: &[(&str, &str)],
) -> std::io::Result<Output> {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_hgy"));
    cmd.args(args)
        .env_clear()
        .env("HOME", home)
        .env("PATH", std::env::var("PATH").unwrap_or_default())
        .env("HGY_SERVER", server_url)
        .env("HGY_PASSPHRASE_FILE", pass_file)
        .env("HGY_CONNECT_RETRIES", "0")
        .current_dir(home);
    for (k, v) in extra_env {
        cmd.env(k, v);
    }
    cmd.output().await
}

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

    // 1a. Valid `HGY_HOME` (mode 0700) WITHOUT `HGY_KEYSTORE` routes `unread-state.json` into
    //     `HGY_HOME`, leaving `$HOME/.hgy` empty.
    let hgy_home = dir.join("custom-hgy-home");
    fs::create_dir_all(&hgy_home)?;
    #[cfg(unix)]
    fs::set_permissions(&hgy_home, fs::Permissions::from_mode(0o700))?;
    let _ = repin_and_save_keystore(&hgy_home, &mut ks_final, &url, "ss-pass")?;
    let hgy_home_str = hgy_home.to_str().ok_or("utf8")?;

    let out_home = run_hgy_via_home_env(
        &dir,
        &url,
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

    // 1b. Item 6: Explicit `--keystore` / `HGY_KEYSTORE` places `unread-state.json` beside the
    //     keystore rather than in `$HGY_HOME` or `$HOME/.hgy`, while still checking `HGY_HOME`!
    let alt_ks_dir = dir.join("explicit-ks-dir");
    fs::create_dir_all(&alt_ks_dir)?;
    #[cfg(unix)]
    fs::set_permissions(&alt_ks_dir, fs::Permissions::from_mode(0o700))?;
    let (alt_ks_path, alt_pass_path) =
        repin_and_save_keystore(&alt_ks_dir, &mut ks_final, &url, "ss-pass")?;
    let out_ks = run_hgy(
        &dir,
        &url,
        &alt_ks_path,
        &alt_pass_path,
        &["--json", "inbox", "--unread"],
        &[("HGY_HOME", hgy_home_str)],
    )
    .await?;
    assert!(
        out_ks.status.success(),
        "explicit HGY_KEYSTORE failed: {}",
        String::from_utf8_lossy(&out_ks.stderr)
    );
    assert!(
        alt_ks_dir.join("unread-state.json").exists(),
        "expected unread-state.json beside explicit keystore"
    );

    // 1c. Item 5: Container-style mismatched passwd home (`BBA_TEST_PASSWD_HOME` pointing at a
    //     non-existent path) still succeeds because UID validation uses `current_effective_uid()`.
    let out_container = run_hgy(
        &dir,
        &url,
        &alt_ks_path,
        &alt_pass_path,
        &["--json", "inbox", "--unread"],
        &[("BBA_TEST_PASSWD_HOME", "/nonexistent-container-home-path")],
    )
    .await?;
    assert!(
        out_container.status.success(),
        "container-style mismatched passwd home must still succeed: {}",
        String::from_utf8_lossy(&out_container.stderr)
    );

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
        let (bad_perm_ks, bad_perm_pass) =
            repin_and_save_keystore(&bad_perm_home, &mut ks_final, &url, "ss-pass")?;
        let bad_state = bad_perm_home.join("unread-state.json");
        fs::write(&bad_state, b"{}")?;
        fs::set_permissions(&bad_state, fs::Permissions::from_mode(0o666))?;
        let out_bad_file = run_hgy(
            &dir,
            &url,
            &bad_perm_ks,
            &bad_perm_pass,
            &["--json", "inbox", "--unread"],
            &[],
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
    let (corrupt_ks, corrupt_pass) =
        repin_and_save_keystore(&corrupt_home, &mut ks_final, &url, "ss-pass")?;
    let corrupt_state = corrupt_home.join("unread-state.json");
    write_private(&corrupt_state, b"{not-valid-json")?;
    let out_corrupt = run_hgy(
        &dir,
        &url,
        &corrupt_ks,
        &corrupt_pass,
        &["--json", "inbox", "--unread"],
        &[],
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

    // 5b. An `unread-state.json` over the 2 MiB limit, with safe permissions, is not an unsafe
    //     file: `--unread` warns, starts from a fresh state and writes it back.
    let oversized_home = dir.join("oversized-home");
    fs::create_dir_all(&oversized_home)?;
    #[cfg(unix)]
    fs::set_permissions(&oversized_home, fs::Permissions::from_mode(0o700))?;
    let (oversized_ks, oversized_pass) =
        repin_and_save_keystore(&oversized_home, &mut ks_final, &url, "ss-pass")?;
    let oversized_state = oversized_home.join("unread-state.json");
    write_private(&oversized_state, &vec![b' '; 2 * 1024 * 1024 + 1])?;
    let out_oversized = run_hgy(
        &dir,
        &url,
        &oversized_ks,
        &oversized_pass,
        &["--json", "inbox", "--unread"],
        &[],
    )
    .await?;
    let stderr_oversized = String::from_utf8_lossy(&out_oversized.stderr);
    assert!(
        out_oversized.status.success(),
        "an oversized state should start fresh: {stderr_oversized}"
    );
    assert!(
        stderr_oversized.contains("unread_state_corrupt")
            && !stderr_oversized.contains("unread_state_unsafe"),
        "{stderr_oversized}"
    );
    let fresh: Value = serde_json::from_slice(&fs::read(&oversized_state)?)?;
    assert_eq!(fresh["schema_version"], 1, "{fresh}");

    // 6. Foreign-identity `unread-state.json` is never overwritten on `--unread` and refuses BOTH
    //    standalone `--ack all` AND inline `--unread --ack` with `CONFLICT` (Item 6).
    let foreign_home = dir.join("foreign-home");
    fs::create_dir_all(&foreign_home)?;
    #[cfg(unix)]
    fs::set_permissions(&foreign_home, fs::Permissions::from_mode(0o700))?;
    let (foreign_ks, foreign_pass) =
        repin_and_save_keystore(&foreign_home, &mut ks_final, &url, "ss-pass")?;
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
        &foreign_ks,
        &foreign_pass,
        &["--json", "inbox", "--unread"],
        &[],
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
        &foreign_ks,
        &foreign_pass,
        &["--json", "inbox", "--ack", "all"],
        &[],
    )
    .await?;
    assert!(!out_foreign_ack.status.success());
    let stderr_fack = String::from_utf8_lossy(&out_foreign_ack.stderr);
    assert!(stderr_fack.contains("CONFLICT"), "{stderr_fack}");

    let out_foreign_inline_ack = run_hgy(
        &dir,
        &url,
        &foreign_ks,
        &foreign_pass,
        &["--json", "inbox", "--unread", "--ack"],
        &[],
    )
    .await?;
    assert!(
        !out_foreign_inline_ack.status.success(),
        "inline --unread --ack must refuse with CONFLICT on foreign unread-state.json"
    );
    let stderr_inline = String::from_utf8_lossy(&out_foreign_inline_ack.stderr);
    assert!(stderr_inline.contains("CONFLICT"), "{stderr_inline}");
    assert_eq!(
        fs::read(&foreign_state)?,
        foreign_payload,
        "foreign unread-state.json must stay untouched after refused --unread --ack"
    );

    srv.shutdown().await;
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}
