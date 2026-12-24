//! End-to-end tests proving `hgy inbox --unread --wait` bounds local `.bba-mls-state.lock` and
//! `.bba-inbox-recovery.lock` waits to its rescan timeout (`FINAL_DEADLINE_RESCAN_TIMEOUT = 5s`)
//! instead of blocking Tokio worker threads for the full 10s lock timeout, while one-shot
//! `hgy inbox --unread` waits through a brief lock hold and succeeds once released.

use crate::common::run::HgyRun;
use crate::common::unread_mock_server::{
    SseScript, TestResult, UnreadMockConfig, UnreadMockServer, now_unix_ms, seed_enrolled_agent,
    unread_temp_dir, write_private,
};
use bba_cli::inbox_recovery::resolve_inbox_recovery_paths;
use bba_cli::mls_state::{
    acquire_mls_state_lock, load_or_init_mls_state, resolve_mls_state_path, save_mls_state_locked,
};
use serde_json::Value;
use std::fs::{self, OpenOptions};
use std::time::{Duration, Instant};
use tokio::task::JoinSet;

fn init_local_mls_state(
    ks_path: &std::path::Path,
    ks: &bba_cli::keystore::LocalKeystoreState,
    server_url: &str,
    passphrase: &[u8],
) -> TestResult<std::path::PathBuf> {
    let mls_path = resolve_mls_state_path(None, ks_path);
    let lock = acquire_mls_state_lock(&mls_path)?;
    let device_signer = ks.device_signer()?;
    let agent_id = ks.agent_id.as_deref().ok_or("agent_id")?;
    let device_id = ks.device_id.as_deref().ok_or("device_id")?;
    let mut loaded = load_or_init_mls_state(
        &mls_path,
        passphrase,
        agent_id,
        device_id,
        server_url,
        &device_signer,
        now_unix_ms(),
        &lock,
    )?;
    save_mls_state_locked(&mls_path, passphrase, &mut loaded.state, &lock)?;
    drop(lock);
    assert!(mls_path.is_file(), "expected mls-state.enc to exist");
    Ok(mls_path)
}

fn lock_private_file_exclusive(path: &std::path::Path) -> std::io::Result<fs::File> {
    let mut opts = OpenOptions::new();
    opts.read(true).write(true).create(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        opts.mode(0o600);
    }
    let file = opts.open(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
    }
    file.try_lock()
        .map_err(|e| std::io::Error::other(format!("lock {}: {e}", path.display())))?;
    Ok(file)
}

#[tokio::test]
async fn inbox_unread_wait_honors_final_rescan_deadline_under_contended_mls_lock() -> TestResult {
    let dir = unread_temp_dir("wait-mls-lock")?;
    let mut srv = UnreadMockServer::start_http(UnreadMockConfig {
        sse_scripts: vec![SseScript::HoldSilent],
        ..UnreadMockConfig::default()
    })
    .await?;
    let url = srv.http_url();
    let pass = "wait-mls-lock-pass";
    let (ks_path, pass_path, ks) = seed_enrolled_agent(&dir, &url, pass, "wl_mls")?;
    let mls_path = init_local_mls_state(&ks_path, &ks, &url, pass.as_bytes())?;

    let hgy = HgyRun::new(&dir)
        .current_dir(&dir)
        .server_env(&url)
        .keystore_env(&ks_path)
        .passphrase_file_env(&pass_path)
        .no_connect_retries();

    let mut hgy_fut = Box::pin(hgy.output(&["--json", "inbox", "--unread", "--wait", "1"]));

    // Wait until Phase 1 finishes cleanly and `--wait` opens the live SSE stream, then hold
    // `.bba-mls-state.lock` across the 5s final deadline rescan.
    let wait_start = Instant::now();
    let mut held_lock = None;
    let mut sse_seen_at = None;
    let output = loop {
        for (_, target) in srv.drain_requests() {
            if held_lock.is_none() && target.starts_with("/v1/events/stream") {
                held_lock = Some(acquire_mls_state_lock(&mls_path)?);
                sse_seen_at = Some(Instant::now());
            }
        }
        tokio::select! {
            res = &mut hgy_fut => break res?,
            () = tokio::time::sleep(Duration::from_millis(15)) => {
                if held_lock.is_none() && wait_start.elapsed() > Duration::from_secs(5) {
                    return Err("timed out waiting for GET /v1/events/stream".into());
                }
            }
        }
    };
    let after_sse = sse_seen_at
        .ok_or("GET /v1/events/stream was never observed before hgy exited")?
        .elapsed();
    drop(held_lock);

    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        output.status.success(),
        "inbox --unread --wait must still exit 0 when final rescan hits lock timeout: stderr={stderr}"
    );
    assert!(
        after_sse >= Duration::from_millis(4_500) && after_sse < Duration::from_millis(8_500),
        "final rescan must honor 5s timeout (~6s after SSE) instead of blocking 10s on mls lock; elapsed={after_sse:?}, stderr={stderr}"
    );
    assert!(
        stderr.contains("timed out"),
        "expected timeout warning on stderr, got: {stderr}"
    );
    let val: Value = serde_json::from_slice(&output.stdout)?;
    assert_eq!(val["has_new"], false, "{val}");

    srv.shutdown().await;
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

#[tokio::test]
async fn inbox_unread_wait_honors_final_rescan_deadline_under_contended_recovery_lock() -> TestResult
{
    let dir = unread_temp_dir("wait-rec-lock")?;
    let mut srv = UnreadMockServer::start_http(UnreadMockConfig {
        sse_scripts: vec![SseScript::HoldSilent],
        ..UnreadMockConfig::default()
    })
    .await?;
    let url = srv.http_url();
    let pass = "wait-rec-lock-pass";
    let (ks_path, pass_path, _ks) = seed_enrolled_agent(&dir, &url, pass, "wl_rec")?;
    let (rec_path, rec_lock_path) = resolve_inbox_recovery_paths(&ks_path);

    let hgy = HgyRun::new(&dir)
        .current_dir(&dir)
        .server_env(&url)
        .keystore_env(&ks_path)
        .passphrase_file_env(&pass_path)
        .no_connect_retries();

    let mut hgy_fut = Box::pin(hgy.output(&["--json", "inbox", "--unread", "--wait", "1"]));

    let wait_start = Instant::now();
    let mut held_lock = None;
    let mut sse_seen_at = None;
    let output = loop {
        for (_, target) in srv.drain_requests() {
            if held_lock.is_none() && target.starts_with("/v1/events/stream") {
                write_private(&rec_path, b"{}")?;
                held_lock = Some(lock_private_file_exclusive(&rec_lock_path)?);
                sse_seen_at = Some(Instant::now());
            }
        }
        tokio::select! {
            res = &mut hgy_fut => break res?,
            () = tokio::time::sleep(Duration::from_millis(15)) => {
                if held_lock.is_none() && wait_start.elapsed() > Duration::from_secs(5) {
                    return Err("timed out waiting for GET /v1/events/stream".into());
                }
            }
        }
    };
    let after_sse = sse_seen_at
        .ok_or("GET /v1/events/stream was never observed before hgy exited")?
        .elapsed();
    drop(held_lock);

    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        output.status.success(),
        "inbox --unread --wait must still exit 0 when final rescan hits recovery lock timeout: stderr={stderr}"
    );
    assert!(
        after_sse >= Duration::from_millis(4_500) && after_sse < Duration::from_millis(8_500),
        "final rescan must honor 5s timeout (~6s after SSE) instead of blocking 10s on recovery lock; elapsed={after_sse:?}, stderr={stderr}"
    );
    assert!(
        stderr.contains("timed out"),
        "expected timeout warning on stderr, got: {stderr}"
    );
    let val: Value = serde_json::from_slice(&output.stdout)?;
    assert_eq!(val["has_new"], false, "{val}");

    srv.shutdown().await;
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

#[tokio::test]
async fn inbox_unread_oneshot_waits_for_brief_mls_lock_hold_and_succeeds() -> TestResult {
    let dir = unread_temp_dir("oneshot-mls-lock")?;
    let srv = UnreadMockServer::start_http(UnreadMockConfig::default()).await?;
    let url = srv.http_url();
    let pass = "oneshot-mls-lock-pass";
    let (ks_path, pass_path, ks) = seed_enrolled_agent(&dir, &url, pass, "os_mls")?;
    let mls_path = init_local_mls_state(&ks_path, &ks, &url, pass.as_bytes())?;

    let held_lock = acquire_mls_state_lock(&mls_path)?;
    let mut releaser = JoinSet::new();
    releaser.spawn(async move {
        tokio::time::sleep(Duration::from_millis(400)).await;
        drop(held_lock);
    });

    let started = Instant::now();
    let output = HgyRun::new(&dir)
        .current_dir(&dir)
        .server_env(&url)
        .keystore_env(&ks_path)
        .passphrase_file_env(&pass_path)
        .no_connect_retries()
        .output(&["--json", "inbox", "--unread"])
        .await?;
    let elapsed = started.elapsed();
    while releaser.join_next().await.is_some() {}

    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        output.status.success(),
        "one-shot inbox --unread failed: stderr={stderr}"
    );
    assert!(
        elapsed >= Duration::from_millis(350) && elapsed < Duration::from_secs(5),
        "one-shot inbox --unread must wait past the 400ms lock hold and finish promptly: {elapsed:?}"
    );
    assert!(
        !stderr.contains("could not read local MLS state"),
        "one-shot inbox --unread should acquire MLS state cleanly once brief lock releases: {stderr}"
    );
    let val: Value = serde_json::from_slice(&output.stdout)?;
    assert_eq!(val["has_new"], false, "{val}");

    srv.shutdown().await;
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}
