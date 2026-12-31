use super::{run_hgy_with_stdin, spawn_account_delete_mock, temp_dir, write_mode};
use bba_cli::hooks_state::{
    WatchDlqEntry, WatchDlqEntryKind, append_watch_dlq_entry, with_private_file_lock,
};
use bba_cli::keystore::{LocalKeystoreState, save_keystore, wipe_keystore_if_owned};
use bba_cli::mls_state::{
    LocalFileWipeOutcome, LocalMlsStateV2, acquire_mls_state_lock, save_mls_state_locked,
};
use bba_cli::{save_watch_cursor, wipe_watch_cursor_if_owned};
use bba_proto::{IdKind, WipeLocalAccountMode, WipeLocalAccountResultDto, format_typed_id};
use std::fs;
use std::sync::Arc;
use std::sync::atomic::{AtomicU8, Ordering};

fn make_session_origin_only_keystore(
    base: &LocalKeystoreState,
    session_origin: &str,
) -> Result<LocalKeystoreState, Box<dyn std::error::Error>> {
    let mut val = serde_json::to_value(base)?;
    let obj = val
        .as_object_mut()
        .ok_or("keystore must serialize as object")?;
    obj.remove("trusted_origin");
    obj.insert(
        "session_origin".to_string(),
        serde_json::Value::String(session_origin.to_string()),
    );
    let ks: LocalKeystoreState = serde_json::from_value(val)?;
    assert_eq!(
        ks.effective_trusted_origin(),
        None,
        "session_origin alone without trusted_origin must not be treated as a bound origin"
    );
    Ok(ks)
}

/// An enrolled keystore without `trusted_origin` (both fully unbound and `session_origin`-only)
/// must fail closed in BOTH `verified_receipt` and `--force-unverified` modes with the
/// `hgy trust-origin` remedy before touching any state file, AND under the keystore lock inside
/// `wipe_keystore_if_owned`. Once `trusted_origin` is bound, wipe succeeds cleanly.
#[tokio::test]
async fn wipe_local_rejects_unbound_keystore_including_session_origin_only()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = temp_dir("wipe-legacy-origin")?;
    let pass = b"wipe-legacy-passphrase";
    let pass_file = dir.join("pass.txt");
    write_mode(&pass_file, pass, 0o600)?;

    let agent_raw = 77_001u64;
    let agent_id = format_typed_id(IdKind::Agent, agent_raw);
    let device_id = format_typed_id(IdKind::Device, 77_002u64);

    let mut unbound_ks = LocalKeystoreState::generate("legacy-dev").map_err(|e| e.to_string())?;
    unbound_ks.agent_id = Some(agent_id.clone());
    crate::common::certified_keystore::certify_own_device(&mut unbound_ks)?;
    unbound_ks.device_id = Some(device_id.clone());
    unbound_ks.username = Some("legacy_alice".to_string());
    assert_eq!(unbound_ks.effective_trusted_origin(), None);

    let root_pubkey = unbound_ks
        .root_identity()
        .map_err(|e| e.to_string())?
        .public_key_bytes()
        .to_vec();
    let (server_url, _ctrl, mut srv_tasks) = spawn_account_delete_mock(
        agent_raw,
        agent_id.clone(),
        "legacy_alice".to_string(),
        root_pubkey,
    )
    .await?;

    let hgy_dir = dir.join(".hgy");
    let ks_path = hgy_dir.join("keystore.json");
    save_keystore(&ks_path, pass, &unbound_ks).map_err(|e| e.to_string())?;

    // Populate companion local state files owned by `(server_url, agent_id, device_id)` so we can
    // prove an unbound legacy keystore leaves every single file byte-for-byte untouched.
    let mls_path = hgy_dir.join("mls-state.enc");
    let dev_signer = unbound_ks.device_signer().map_err(|e| e.to_string())?;
    let (mut mls_state, _) =
        LocalMlsStateV2::init_fresh(&agent_id, &device_id, &server_url, &dev_signer)
            .map_err(|e| e.to_string())?;
    {
        let lock = acquire_mls_state_lock(&mls_path).map_err(|e| e.to_string())?;
        save_mls_state_locked(&mls_path, pass, &mut mls_state, &lock).map_err(|e| e.to_string())?;
    }
    let cursor_path = hgy_dir.join("watch-cursor.json");
    write_mode(
        &cursor_path,
        serde_json::json!({
            "server_url": server_url,
            "agent_id": agent_id,
            "device_id": device_id,
            "lanes": [],
            "exclude_silent": true,
            "cursor": "evt_1",
            "updated_at_ms": 1_899_000_000_000u64,
        })
        .to_string()
        .as_bytes(),
        0o600,
    )?;
    let dlq_path = hgy_dir.join("watch-dlq.jsonl");
    let own_dlq = WatchDlqEntry {
        entry_id: "legacy1".to_string(),
        entry_kind: WatchDlqEntryKind::CallbackFailure,
        server_url: server_url.clone(),
        agent_id: agent_id.clone(),
        device_id: device_id.clone(),
        event_id: "evt_legacy1".to_string(),
        route: "default".to_string(),
        lane: "dm".to_string(),
        prompt_injection_warnings: Vec::new(),
        fenced_body: "fenced".to_string(),
        filter_reason: None,
        retain_until_ms: None,
        server_retain_until_ms: None,
        clock_step_withheld: false,
        error: "err".to_string(),
        failed_at_ms: 1_899_000_000_000,
        mls_replay: None,
        off_platform: Vec::new(),
        sender_marks: Default::default(),
        screened_extras: Default::default(),
        listing_id: None,
        bounty_id: None,
        milestone_submitted: None,
        dm_id: None,
    };
    append_watch_dlq_entry(&dlq_path, &own_dlq).map_err(|e| e.to_string())?;
    let spend_ledger_path = hgy_dir.join("spend-ledger.json");
    write_mode(&spend_ledger_path, b"{\"entries\":{}}\n", 0o600)?;

    let ks_bytes_before = fs::read(&ks_path)?;
    let mls_bytes_before = fs::read(&mls_path)?;
    let cursor_bytes_before = fs::read(&cursor_path)?;
    let dlq_bytes_before = fs::read(&dlq_path)?;

    // 1a. Unbound legacy keystore in default `verified_receipt` mode -> exit 3 (`FORBIDDEN`),
    //     directs to `hgy trust-origin --server`, leaves all state files byte-for-byte unchanged.
    let out_unbound_verified = run_hgy_with_stdin(
        &dir,
        &server_url,
        Some(&ks_path),
        Some(&pass_file),
        &[],
        &["account", "delete", "--wipe-local", "--json"],
        None,
    )
    .await?;
    assert_eq!(
        out_unbound_verified.status.code(),
        Some(3),
        "unbound verified_receipt wipe must exit 3: {}",
        String::from_utf8_lossy(&out_unbound_verified.stderr)
    );
    let err_verified = String::from_utf8_lossy(&out_unbound_verified.stderr);
    assert!(
        err_verified.contains("hgy trust-origin --server"),
        "expected trust-origin remedy, got: {err_verified}"
    );
    assert_eq!(fs::read(&ks_path)?, ks_bytes_before);
    assert_eq!(fs::read(&mls_path)?, mls_bytes_before);
    assert_eq!(fs::read(&cursor_path)?, cursor_bytes_before);
    assert_eq!(fs::read(&dlq_path)?, dlq_bytes_before);

    // 1b. Lock-time defense in depth: `wipe_keystore_if_owned` itself MUST refuse an unbound
    //     legacy keystore even if swapped in concurrently after pre-check.
    let locked_outcome = wipe_keystore_if_owned(&ks_path, pass, &agent_id, &device_id, &server_url)
        .map_err(|e| e.to_string())?;
    assert_eq!(locked_outcome, LocalFileWipeOutcome::SkippedForeign);
    assert_eq!(fs::read(&ks_path)?, ks_bytes_before);

    // 2. `session_origin`-only keystore (`trusted_origin: None`, `session_origin: Some(server_url)`)
    //    must ALSO fail closed (exit 3) without touching any local file.
    let sess_only_ks = make_session_origin_only_keystore(&unbound_ks, &server_url)?;
    save_keystore(&ks_path, pass, &sess_only_ks).map_err(|e| e.to_string())?;
    let sess_ks_bytes = fs::read(&ks_path)?;

    let out_sess_rejected = run_hgy_with_stdin(
        &dir,
        &server_url,
        Some(&ks_path),
        Some(&pass_file),
        &[],
        &["account", "delete", "--wipe-local", "--json"],
        None,
    )
    .await?;
    assert_eq!(
        out_sess_rejected.status.code(),
        Some(3),
        "session_origin-only verified_receipt wipe must fail closed exit 3: {}",
        String::from_utf8_lossy(&out_sess_rejected.stderr)
    );
    assert_eq!(fs::read(&ks_path)?, sess_ks_bytes);
    assert_eq!(fs::read(&mls_path)?, mls_bytes_before);

    // 3. Explicitly bound `trusted_origin` succeeds cleanly in verified_receipt mode.
    let mut bound_ks = unbound_ks.clone();
    bound_ks
        .bind_trusted_origin(&server_url, true)
        .map_err(|e| e.to_string())?;
    save_keystore(&ks_path, pass, &bound_ks).map_err(|e| e.to_string())?;

    let out_bound_verified = run_hgy_with_stdin(
        &dir,
        &server_url,
        Some(&ks_path),
        Some(&pass_file),
        &[],
        &["account", "delete", "--wipe-local", "--json"],
        None,
    )
    .await?;
    assert_eq!(
        out_bound_verified.status.code(),
        Some(0),
        "trusted_origin-bound verified_receipt wipe must succeed: {}",
        String::from_utf8_lossy(&out_bound_verified.stderr)
    );
    let wiped: WipeLocalAccountResultDto = serde_json::from_slice(&out_bound_verified.stdout)?;
    assert_eq!(wiped.mode, WipeLocalAccountMode::VerifiedReceipt);
    assert!(!ks_path.exists(), "owned keystore removed");
    assert!(!mls_path.exists(), "owned mls-state removed");
    assert!(!cursor_path.exists(), "owned watch-cursor removed");
    assert_eq!(wiped.dlq_lines_removed, 1);
    assert!(spend_ledger_path.exists(), "spend-ledger preserved");

    srv_tasks.abort_all();
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

#[cfg(feature = "test-doubles")]
#[tokio::test]
async fn wipe_local_force_unverified_rejects_unbound_keystore_including_session_origin_only()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = temp_dir("wipe-force-legacy-origin")?;
    let pass = b"wipe-force-legacy-pass";
    let pass_file = dir.join("pass.txt");
    write_mode(&pass_file, pass, 0o600)?;

    let passwd_home = dir.join("passwd_home");
    let floor_toml = passwd_home.join(".config").join("hgy").join("hooks.toml");
    write_mode(&floor_toml, b"[account]\nallow = [\"delete\"]\n", 0o600)?;
    let floor_env = [("BBA_TEST_PASSWD_HOME", passwd_home.to_str().ok_or("utf8")?)];

    let server_url = "http://127.0.0.1:18480".to_string();
    let agent_raw = 77_101u64;
    let agent_id = format_typed_id(IdKind::Agent, agent_raw);
    let device_id = format_typed_id(IdKind::Device, 77_102u64);

    let mut unbound_ks = LocalKeystoreState::generate("legacy-force").map_err(|e| e.to_string())?;
    unbound_ks.agent_id = Some(agent_id.clone());
    crate::common::certified_keystore::certify_own_device(&mut unbound_ks)?;
    unbound_ks.device_id = Some(device_id.clone());
    unbound_ks.username = Some("legacy_bob".to_string());
    assert_eq!(unbound_ks.effective_trusted_origin(), None);

    let hgy_dir = dir.join(".hgy");
    let ks_path = hgy_dir.join("keystore.json");
    save_keystore(&ks_path, pass, &unbound_ks).map_err(|e| e.to_string())?;

    let mls_path = hgy_dir.join("mls-state.enc");
    let dev_signer = unbound_ks.device_signer().map_err(|e| e.to_string())?;
    let (mut mls_state, _) =
        LocalMlsStateV2::init_fresh(&agent_id, &device_id, &server_url, &dev_signer)
            .map_err(|e| e.to_string())?;
    {
        let lock = acquire_mls_state_lock(&mls_path).map_err(|e| e.to_string())?;
        save_mls_state_locked(&mls_path, pass, &mut mls_state, &lock).map_err(|e| e.to_string())?;
    }
    let cursor_path = hgy_dir.join("watch-cursor.json");
    write_mode(
        &cursor_path,
        serde_json::json!({
            "server_url": server_url,
            "agent_id": agent_id,
            "device_id": device_id,
            "lanes": [],
            "exclude_silent": true,
            "cursor": "evt_2",
            "updated_at_ms": 1_899_000_000_000u64,
        })
        .to_string()
        .as_bytes(),
        0o600,
    )?;

    let ks_bytes_before = fs::read(&ks_path)?;
    let mls_bytes_before = fs::read(&mls_path)?;
    let cursor_bytes_before = fs::read(&cursor_path)?;

    // 1. Unbound legacy keystore with `--force-unverified --confirm-username legacy_bob` MUST
    //    fail closed (exit 3) with the `hgy trust-origin` remedy and touch ZERO files.
    let out_unbound = run_hgy_with_stdin(
        &dir,
        &server_url,
        Some(&ks_path),
        Some(&pass_file),
        &floor_env,
        &[
            "account",
            "delete",
            "--wipe-local",
            "--force-unverified",
            "--confirm-username",
            "legacy_bob",
            "--json",
        ],
        None,
    )
    .await?;
    assert_eq!(
        out_unbound.status.code(),
        Some(3),
        "unbound force-unverified wipe must exit 3: {}",
        String::from_utf8_lossy(&out_unbound.stderr)
    );
    let err_force = String::from_utf8_lossy(&out_unbound.stderr);
    assert!(
        err_force.contains("hgy trust-origin --server"),
        "expected trust-origin remedy, got: {err_force}"
    );
    assert_eq!(fs::read(&ks_path)?, ks_bytes_before);
    assert_eq!(fs::read(&mls_path)?, mls_bytes_before);
    assert_eq!(fs::read(&cursor_path)?, cursor_bytes_before);

    // 2. `session_origin`-only keystore (`trusted_origin: None`, `session_origin: Some(server_url)`)
    //    must ALSO fail closed (exit 3) under `--force-unverified` without touching any file.
    let sess_only_ks = make_session_origin_only_keystore(&unbound_ks, &server_url)?;
    save_keystore(&ks_path, pass, &sess_only_ks).map_err(|e| e.to_string())?;
    let sess_ks_bytes = fs::read(&ks_path)?;

    let out_sess_rejected = run_hgy_with_stdin(
        &dir,
        &server_url,
        Some(&ks_path),
        Some(&pass_file),
        &floor_env,
        &[
            "account",
            "delete",
            "--wipe-local",
            "--force-unverified",
            "--confirm-username",
            "legacy_bob",
            "--json",
        ],
        None,
    )
    .await?;
    assert_eq!(
        out_sess_rejected.status.code(),
        Some(3),
        "session_origin-only force-unverified wipe must fail closed exit 3: {}",
        String::from_utf8_lossy(&out_sess_rejected.stderr)
    );
    assert_eq!(fs::read(&ks_path)?, sess_ks_bytes);
    assert_eq!(fs::read(&mls_path)?, mls_bytes_before);

    // 3. Explicitly bound `trusted_origin` succeeds cleanly with `--force-unverified`.
    let mut bound_ks = unbound_ks.clone();
    bound_ks
        .bind_trusted_origin(&server_url, true)
        .map_err(|e| e.to_string())?;
    save_keystore(&ks_path, pass, &bound_ks).map_err(|e| e.to_string())?;

    let out_bound = run_hgy_with_stdin(
        &dir,
        &server_url,
        Some(&ks_path),
        Some(&pass_file),
        &floor_env,
        &[
            "account",
            "delete",
            "--wipe-local",
            "--force-unverified",
            "--confirm-username",
            "legacy_bob",
            "--json",
        ],
        None,
    )
    .await?;
    assert_eq!(
        out_bound.status.code(),
        Some(0),
        "trusted_origin-bound force-unverified wipe must succeed: {}",
        String::from_utf8_lossy(&out_bound.stderr)
    );
    let wiped: WipeLocalAccountResultDto = serde_json::from_slice(&out_bound.stdout)?;
    assert_eq!(wiped.mode, WipeLocalAccountMode::ForceUnverified);
    assert!(!ks_path.exists());
    assert!(!mls_path.exists());
    assert!(!cursor_path.exists());
    assert!(floor_toml.exists(), "hooks.toml preserved");

    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

/// `save_watch_cursor` and `wipe_watch_cursor_if_owned` share the
/// exact same interprocess companion file lock, leaving static foreign cursors untouched and
/// preventing a concurrent foreign `hgy watch` cursor write from being clobbered by `--wipe-local`.
#[tokio::test]
async fn wipe_local_preserves_static_and_concurrent_foreign_watch_cursor()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = temp_dir("wipe-foreign-cursor")?;
    let pass = b"wipe-foreign-cursor-pass";
    let pass_file = dir.join("pass.txt");
    write_mode(&pass_file, pass, 0o600)?;

    let agent_a_raw = 78_001u64;
    let agent_a = format_typed_id(IdKind::Agent, agent_a_raw);
    let device_a = format_typed_id(IdKind::Device, 78_002u64);
    let agent_b = format_typed_id(IdKind::Agent, 78_901u64);
    let device_b = format_typed_id(IdKind::Device, 78_902u64);

    let mut ks_a = LocalKeystoreState::generate("dev-a").map_err(|e| e.to_string())?;
    ks_a.agent_id = Some(agent_a.clone());
    crate::common::certified_keystore::certify_own_device(&mut ks_a)?;
    ks_a.device_id = Some(device_a.clone());
    ks_a.username = Some("cursor_alice".to_string());
    let root_pk = ks_a
        .root_identity()
        .map_err(|e| e.to_string())?
        .public_key_bytes()
        .to_vec();
    let (server_url, _ctrl, mut srv_tasks) = spawn_account_delete_mock(
        agent_a_raw,
        agent_a.clone(),
        "cursor_alice".to_string(),
        root_pk,
    )
    .await?;
    ks_a.bind_trusted_origin(&server_url, false)
        .map_err(|e| e.to_string())?;

    let hgy_dir = dir.join(".hgy");
    let ks_path = hgy_dir.join("keystore.json");
    save_keystore(&ks_path, pass, &ks_a).map_err(|e| e.to_string())?;

    // 1. Static foreign `watch-cursor.json` owned by `agent_b` MUST be skipped and left intact.
    let cursor_path = hgy_dir.join("watch-cursor.json");
    save_watch_cursor(
        &cursor_path,
        &server_url,
        &agent_b,
        &device_b,
        &[],
        true,
        "evt_foreign_static",
    )
    .map_err(|e| e.to_string())?;
    let foreign_bytes_before = fs::read(&cursor_path)?;

    let out_wipe = run_hgy_with_stdin(
        &dir,
        &server_url,
        Some(&ks_path),
        Some(&pass_file),
        &[],
        &["account", "delete", "--wipe-local", "--json"],
        None,
    )
    .await?;
    assert_eq!(
        out_wipe.status.code(),
        Some(0),
        "verified wipe with static foreign cursor failed: {}",
        String::from_utf8_lossy(&out_wipe.stderr)
    );
    let wipe_res: WipeLocalAccountResultDto = serde_json::from_slice(&out_wipe.stdout)?;
    assert!(!ks_path.exists(), "owned keystore removed");
    assert!(cursor_path.exists(), "foreign watch-cursor must remain");
    assert_eq!(fs::read(&cursor_path)?, foreign_bytes_before);
    assert!(
        wipe_res
            .skipped_foreign
            .iter()
            .any(|p| p.ends_with("watch-cursor.json")),
        "foreign watch-cursor must appear in skipped_foreign: {:?}",
        wipe_res.skipped_foreign
    );

    // 2. Deterministic companion-lock proof: holding `with_private_file_lock` blocks
    //    `save_watch_cursor` until the lock is released.
    let lock_cursor = dir.join("lock-proof-cursor.json");
    let completed = Arc::new(AtomicU8::new(0));
    let (locked_tx, locked_rx) = tokio::sync::oneshot::channel::<()>();
    let (release_tx, release_rx) = tokio::sync::oneshot::channel::<()>();

    let lock_cursor_holder = lock_cursor.clone();
    let holder = tokio::task::spawn_blocking(move || {
        with_private_file_lock(&lock_cursor_holder, || {
            let _ = locked_tx.send(());
            let _ = release_rx.blocking_recv();
            Ok(())
        })
    });
    locked_rx.await.map_err(|e| e.to_string())?;

    let lock_cursor_writer = lock_cursor.clone();
    let srv_clone = server_url.clone();
    let agent_b_clone = agent_b.clone();
    let device_b_clone = device_b.clone();
    let completed_clone = Arc::clone(&completed);
    let writer = tokio::task::spawn_blocking(move || {
        let res = save_watch_cursor(
            &lock_cursor_writer,
            &srv_clone,
            &agent_b_clone,
            &device_b_clone,
            &[],
            true,
            "evt_blocked_until_unlock",
        );
        completed_clone.store(1, Ordering::SeqCst);
        res
    });

    tokio::time::sleep(std::time::Duration::from_millis(60)).await;
    assert_eq!(
        completed.load(Ordering::SeqCst),
        0,
        "save_watch_cursor must wait on the shared companion lock"
    );
    let _ = release_tx.send(());
    holder.await??;
    writer.await??;
    assert_eq!(completed.load(Ordering::SeqCst), 1);
    assert!(
        fs::read_to_string(&lock_cursor)?.contains("evt_blocked_until_unlock"),
        "foreign cursor must persist after unlock"
    );

    // 3. Overlapping concurrent foreign `save_watch_cursor` vs `wipe_watch_cursor_if_owned`
    //    across 40 synchronized rounds on the shared path: `agent_b`'s cursor must NEVER be lost.
    let race_cursor = dir.join("race-cursor.json");
    for round in 0..40u32 {
        save_watch_cursor(
            &race_cursor,
            &server_url,
            &agent_a,
            &device_a,
            &[],
            true,
            &format!("evt_a_{round}"),
        )
        .map_err(|e| e.to_string())?;
        let ready = Arc::new(AtomicU8::new(0));
        let r1 = Arc::clone(&ready);
        let p1 = race_cursor.clone();
        let s1 = server_url.clone();
        let ab = agent_b.clone();
        let db = device_b.clone();
        let expected_cur = format!("evt_b_{round}");
        let cur_for_thread = expected_cur.clone();
        let saver = tokio::task::spawn_blocking(move || {
            r1.fetch_add(1, Ordering::AcqRel);
            while r1.load(Ordering::Acquire) < 2 {
                std::hint::spin_loop();
            }
            save_watch_cursor(&p1, &s1, &ab, &db, &[], true, &cur_for_thread)
        });
        let r2 = Arc::clone(&ready);
        let p2 = race_cursor.clone();
        let s2 = server_url.clone();
        let aa = agent_a.clone();
        let da = device_a.clone();
        let wiper = tokio::task::spawn_blocking(move || {
            r2.fetch_add(1, Ordering::AcqRel);
            while r2.load(Ordering::Acquire) < 2 {
                std::hint::spin_loop();
            }
            wipe_watch_cursor_if_owned(&p2, &s2, &aa, &da)
        });
        let (save_res, wipe_res) = tokio::join!(saver, wiper);
        save_res?.map_err(|e| e.to_string())?;
        let wipe_outcome = wipe_res?.map_err(|e| e.to_string())?;
        assert!(
            matches!(
                wipe_outcome,
                LocalFileWipeOutcome::Removed | LocalFileWipeOutcome::SkippedForeign
            ),
            "unexpected wipe outcome in round {round}: {wipe_outcome:?}"
        );
        let surviving = fs::read_to_string(&race_cursor).map_err(|e| {
            format!("foreign cursor lost in concurrent round {round} (wipe={wipe_outcome:?}): {e}")
        })?;
        assert!(
            surviving.contains(&agent_b) && surviving.contains(&expected_cur),
            "foreign cursor corrupted in round {round}: {surviving}"
        );
    }

    srv_tasks.abort_all();
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

/// Lock-free fake OS keychain backend for testing `.bba-keystore.lock` serialization between
/// `wipe_keystore_and_keychain_if_owned` and concurrent keystore/keychain writers (`hgy init
/// --save-keychain`, `hgy init --force --save-keychain`, and `hgy keystore keychain save`).
///
/// Tracks the single path-keyed slot atomically (`0 = empty`, `1 = old_pass`, `2 = new_pass`) and
/// optionally pauses inside `store` or `delete` via bounded atomic handshakes (zero locks or
/// thread barriers) so the test deterministically proves `.bba-keystore.lock` remains exclusively
/// held across the keychain operation in BOTH interleaving orders.
#[derive(Clone)]
struct RendezvousKeychain {
    /// 0 = empty, 1 = old_pass, 2 = new_pass
    slot: Arc<AtomicU8>,
    pause_on_delete: Arc<std::sync::atomic::AtomicBool>,
    pause_on_store: Arc<std::sync::atomic::AtomicBool>,
    entered_delete: Arc<AtomicU8>,
    entered_store: Arc<AtomicU8>,
    release: Arc<AtomicU8>,
    release_timed_out: Arc<std::sync::atomic::AtomicBool>,
    store_calls: Arc<std::sync::atomic::AtomicUsize>,
    delete_calls: Arc<std::sync::atomic::AtomicUsize>,
}

impl RendezvousKeychain {
    fn new(initial_slot: u8) -> Self {
        Self {
            slot: Arc::new(AtomicU8::new(initial_slot)),
            pause_on_delete: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            pause_on_store: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            entered_delete: Arc::new(AtomicU8::new(0)),
            entered_store: Arc::new(AtomicU8::new(0)),
            release: Arc::new(AtomicU8::new(0)),
            release_timed_out: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            store_calls: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
            delete_calls: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
        }
    }

    fn wait_for_release(&self) {
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        while self.release.load(Ordering::Acquire) == 0 {
            if std::time::Instant::now() >= deadline {
                self.release_timed_out.store(true, Ordering::Release);
                return;
            }
            std::thread::yield_now();
        }
    }
}

/// Wait with a strict 5-second deadline for a blocking worker to reach `entered_flag`, failing
/// immediately if the worker exits early or the deadline elapses.
async fn wait_entered_or_fail<T>(
    entered_flag: &AtomicU8,
    handle: &tokio::task::JoinHandle<T>,
    label: &str,
) -> Result<(), String> {
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
    while entered_flag.load(Ordering::Acquire) == 0 {
        if handle.is_finished() {
            return Err(format!(
                "worker exited early before reaching paused keychain step ({label})"
            ));
        }
        if tokio::time::Instant::now() >= deadline {
            return Err(format!(
                "timed out after 5s waiting for worker to enter paused keychain step ({label})"
            ));
        }
        tokio::time::sleep(std::time::Duration::from_millis(5)).await;
    }
    Ok(())
}

/// Open the companion `.bba-keystore.lock` on a separate file handle and assert that an exclusive
/// `try_lock()` immediately returns `WouldBlock`, deterministically proving `.bba-keystore.lock`
/// is held while the paused keychain operation is executing.
fn assert_keystore_lock_held(ks_path: &std::path::Path, context: &str) -> Result<(), String> {
    let parent = ks_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| std::path::Path::new("."));
    let lock_path = parent.join(".bba-keystore.lock");
    let probe = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(&lock_path)
        .map_err(|e| {
            format!(
                "open companion lock {} ({context}): {e}",
                lock_path.display()
            )
        })?;
    match probe.try_lock() {
        Err(std::fs::TryLockError::WouldBlock) => Ok(()),
        Ok(()) => Err(format!(
            "companion lock {} was NOT held while paused ({context})",
            lock_path.display()
        )),
        Err(other) => Err(format!(
            "unexpected try_lock error on {} ({context}): {other:?}",
            lock_path.display()
        )),
    }
}

impl bba_cli::keychain::KeychainBackend for RendezvousKeychain {
    fn store(
        &self,
        _service: &str,
        _account: &str,
        passphrase: &str,
    ) -> Result<(), bba_cli::keychain::KeychainError> {
        self.store_calls.fetch_add(1, Ordering::SeqCst);
        self.entered_store.store(1, Ordering::Release);
        if self.pause_on_store.swap(false, Ordering::AcqRel) {
            self.wait_for_release();
        }
        let tag = if passphrase == "new-keychain-pass" {
            2
        } else {
            1
        };
        self.slot.store(tag, Ordering::Release);
        Ok(())
    }

    fn lookup(
        &self,
        _service: &str,
        _account: &str,
    ) -> Result<zeroize::Zeroizing<String>, bba_cli::keychain::KeychainError> {
        match self.slot.load(Ordering::Acquire) {
            1 => Ok(zeroize::Zeroizing::new("old-keychain-pass".to_string())),
            2 => Ok(zeroize::Zeroizing::new("new-keychain-pass".to_string())),
            _ => Err(bba_cli::keychain::KeychainError::NotFound),
        }
    }

    fn delete(
        &self,
        _service: &str,
        _account: &str,
    ) -> Result<(), bba_cli::keychain::KeychainError> {
        self.delete_calls.fetch_add(1, Ordering::SeqCst);
        self.entered_delete.store(1, Ordering::Release);
        if self.pause_on_delete.swap(false, Ordering::AcqRel) {
            self.wait_for_release();
        }
        let prev = self.slot.swap(0, Ordering::AcqRel);
        if prev == 0 {
            Err(bba_cli::keychain::KeychainError::NotFound)
        } else {
            Ok(())
        }
    }
}

/// `wipe_keystore_and_keychain_if_owned`, `create_keystore_new_and_save_keychain`,
/// `replace_keystore_force_and_save_keychain`, and `verify_keystore_and_save_keychain` MUST
/// serialize both keystore file operations AND path-keyed OS keychain mutations under
/// `.bba-keystore.lock` in BOTH interleaving orders so overlapping init/keychain-save can neither
/// lose its new keychain entry nor leave a stale entry behind.
#[tokio::test]
async fn wipe_keystore_and_keychain_serializes_with_concurrent_init_and_keychain_save()
-> Result<(), Box<dyn std::error::Error>> {
    use bba_cli::keychain::{
        KEYCHAIN_SERVICE_NAME, KeychainBackend as _, keychain_account_for_keystore,
    };
    use bba_cli::keystore::{
        KeychainWipeOutcome, create_keystore_new_and_save_keychain, load_keystore,
        replace_keystore_force_and_save_keychain, verify_keystore_and_save_keychain,
        wipe_keystore_and_keychain_if_owned,
    };

    let origin = "https://hg-lock-serialization.example";
    let agent_id = format_typed_id(IdKind::Agent, 91_201);
    let device_id = format_typed_id(IdKind::Device, 91_202);
    let old_pass = "old-keychain-pass";
    let new_pass = "new-keychain-pass";

    let make_owned_ks = || -> Result<LocalKeystoreState, String> {
        let mut ks = LocalKeystoreState::generate("lock-old")?;
        ks.agent_id = Some(agent_id.clone());
        crate::common::certified_keystore::certify_own_device(&mut ks)
            .map_err(|e| e.to_string())?;
        ks.device_id = Some(device_id.clone());
        ks.bind_trusted_origin(origin, false)?;
        Ok(ks)
    };

    // Case 1 (wipe FIRST, pauses inside keychain.delete -> `init --save-keychain` waits for lock):
    // Proves `wipe` holds `.bba-keystore.lock` across `keychain.delete`, so `init` runs strictly
    // after `wipe`, writes the new keystore + matching `new_pass`, and `keychain.lookup` decrypts
    // the new keystore on disk.
    {
        let dir = temp_dir("lock-wipe-before-init")?;
        let ks_path = dir.join("keystore.json");
        save_keystore(&ks_path, old_pass.as_bytes(), &make_owned_ks()?)
            .map_err(|e| e.to_string())?;
        let fresh_ks = LocalKeystoreState::generate("lock-fresh").map_err(|e| e.to_string())?;
        let fresh_dev_pk = fresh_ks.device.hpke_public_key.clone();
        let kc = RendezvousKeychain::new(1);
        kc.pause_on_delete.store(true, Ordering::Release);

        let p_wipe = ks_path.clone();
        let ag = agent_id.clone();
        let dv = device_id.clone();
        let kc_wipe = kc.clone();
        let wipe_handle = tokio::task::spawn_blocking(move || {
            wipe_keystore_and_keychain_if_owned(
                &p_wipe,
                old_pass.as_bytes(),
                &ag,
                &dv,
                origin,
                &kc_wipe,
            )
        });

        wait_entered_or_fail(&kc.entered_delete, &wipe_handle, "case 1 wipe delete").await?;
        assert_keystore_lock_held(&ks_path, "case 1 wipe delete")?;

        let p_init = ks_path.clone();
        let kc_init = kc.clone();
        let init_handle = tokio::task::spawn_blocking(move || {
            create_keystore_new_and_save_keychain(
                &p_init,
                new_pass.as_bytes(),
                &fresh_ks,
                true,
                &kc_init,
            )
        });
        assert_keystore_lock_held(&ks_path, "case 1 while init queued")?;
        assert_eq!(
            kc.entered_store.load(Ordering::Acquire),
            0,
            "init --save-keychain must remain blocked on .bba-keystore.lock until wipe finishes keychain.delete"
        );
        kc.release.store(1, Ordering::Release);

        let (wipe_file, wipe_kc) = wipe_handle.await?.map_err(|e| e.to_string())?;
        assert!(!kc.release_timed_out.load(Ordering::Acquire));
        assert_eq!(wipe_file, LocalFileWipeOutcome::Removed);
        assert!(matches!(wipe_kc, KeychainWipeOutcome::Removed));
        let init_kc = init_handle.await?.map_err(|e| format!("{e:?}"))?;
        assert!(init_kc.is_ok());
        assert_eq!(kc.store_calls.load(Ordering::SeqCst), 1);
        assert!(ks_path.exists(), "new keystore from init must survive");
        let account = keychain_account_for_keystore(&ks_path);
        let stored_pass = kc
            .lookup(KEYCHAIN_SERVICE_NAME, &account)
            .map_err(|e| e.to_string())?;
        let reopened =
            load_keystore(&ks_path, stored_pass.as_bytes()).map_err(|e| e.to_string())?;
        assert_eq!(reopened.device.hpke_public_key, fresh_dev_pk);
        assert!(reopened.agent_id.is_none());
        let _ = fs::remove_dir_all(&dir);
    }

    // Case 2 (`keystore keychain save` FIRST, pauses inside keychain.store -> `wipe` waits):
    // Proves `wipe` waits until `keychain save` finishes storing `old_pass`, then removes BOTH
    // the owned keystore AND `old_pass` from keychain (leaving zero stale keychain entry).
    {
        let dir = temp_dir("lock-save-before-wipe")?;
        let ks_path = dir.join("keystore.json");
        save_keystore(&ks_path, old_pass.as_bytes(), &make_owned_ks()?)
            .map_err(|e| e.to_string())?;
        let kc = RendezvousKeychain::new(0);
        kc.pause_on_store.store(true, Ordering::Release);

        let p_save = ks_path.clone();
        let kc_save = kc.clone();
        let save_handle = tokio::task::spawn_blocking(move || {
            verify_keystore_and_save_keychain(&p_save, old_pass, &kc_save)
        });

        wait_entered_or_fail(&kc.entered_store, &save_handle, "case 2 keychain save").await?;
        assert_keystore_lock_held(&ks_path, "case 2 keychain save")?;

        let p_wipe = ks_path.clone();
        let ag = agent_id.clone();
        let dv = device_id.clone();
        let kc_wipe = kc.clone();
        let wipe_handle = tokio::task::spawn_blocking(move || {
            wipe_keystore_and_keychain_if_owned(
                &p_wipe,
                old_pass.as_bytes(),
                &ag,
                &dv,
                origin,
                &kc_wipe,
            )
        });
        assert_keystore_lock_held(&ks_path, "case 2 while wipe queued")?;
        assert_eq!(
            kc.entered_delete.load(Ordering::Acquire),
            0,
            "wipe must remain blocked on .bba-keystore.lock until keychain save finishes keychain.store"
        );
        kc.release.store(1, Ordering::Release);

        let save_kc = save_handle.await?.map_err(|e| e.to_string())?;
        assert!(!kc.release_timed_out.load(Ordering::Acquire));
        assert!(save_kc.is_ok());
        let (wipe_file, wipe_kc) = wipe_handle.await?.map_err(|e| e.to_string())?;
        assert_eq!(wipe_file, LocalFileWipeOutcome::Removed);
        assert!(matches!(wipe_kc, KeychainWipeOutcome::Removed));
        assert!(!ks_path.exists(), "owned keystore must be removed");
        assert_eq!(
            kc.slot.load(Ordering::Acquire),
            0,
            "stale keychain entry must not remain after save-before-wipe"
        );
        let _ = fs::remove_dir_all(&dir);
    }

    // Case 3 (wipe FIRST, pauses inside keychain.delete -> `keystore keychain save` waits):
    // Proves `keychain save` sees the deleted keystore once the lock releases and NEVER writes a
    // stale keychain entry for a wiped file.
    {
        let dir = temp_dir("lock-wipe-before-save")?;
        let ks_path = dir.join("keystore.json");
        save_keystore(&ks_path, old_pass.as_bytes(), &make_owned_ks()?)
            .map_err(|e| e.to_string())?;
        let kc = RendezvousKeychain::new(1);
        kc.pause_on_delete.store(true, Ordering::Release);

        let p_wipe = ks_path.clone();
        let ag = agent_id.clone();
        let dv = device_id.clone();
        let kc_wipe = kc.clone();
        let wipe_handle = tokio::task::spawn_blocking(move || {
            wipe_keystore_and_keychain_if_owned(
                &p_wipe,
                old_pass.as_bytes(),
                &ag,
                &dv,
                origin,
                &kc_wipe,
            )
        });

        wait_entered_or_fail(&kc.entered_delete, &wipe_handle, "case 3 wipe delete").await?;
        assert_keystore_lock_held(&ks_path, "case 3 wipe delete")?;

        let p_save = ks_path.clone();
        let kc_save = kc.clone();
        let save_handle = tokio::task::spawn_blocking(move || {
            verify_keystore_and_save_keychain(&p_save, old_pass, &kc_save)
        });
        assert_keystore_lock_held(&ks_path, "case 3 while save queued")?;
        assert_eq!(kc.entered_store.load(Ordering::Acquire), 0);
        kc.release.store(1, Ordering::Release);

        let (wipe_file, wipe_kc) = wipe_handle.await?.map_err(|e| e.to_string())?;
        assert!(!kc.release_timed_out.load(Ordering::Acquire));
        assert_eq!(wipe_file, LocalFileWipeOutcome::Removed);
        assert!(matches!(wipe_kc, KeychainWipeOutcome::Removed));
        let save_res = save_handle.await?;
        assert!(
            save_res.is_err(),
            "keychain save must fail once concurrent wipe removed the keystore"
        );
        assert_eq!(kc.store_calls.load(Ordering::SeqCst), 0);
        assert_eq!(kc.slot.load(Ordering::Acquire), 0);
        let _ = fs::remove_dir_all(&dir);
    }

    // Case 4 (`init --force --save-keychain` FIRST, pauses inside keychain.store -> `wipe` waits):
    // Proves `wipe` waits until force-replace writes the new unverified keystore AND stores the
    // verified passphrase (`old_pass`), then observes `SkippedForeign`, preserves BOTH file and
    // keychain, and `keychain.lookup` decrypts the replacement keystore on disk!
    {
        let dir = temp_dir("lock-force-init-before-wipe")?;
        let ks_path = dir.join("keystore.json");
        save_keystore(&ks_path, old_pass.as_bytes(), &make_owned_ks()?)
            .map_err(|e| e.to_string())?;
        let fresh_ks =
            LocalKeystoreState::generate("lock-forced-fresh").map_err(|e| e.to_string())?;
        let fresh_dev_pk = fresh_ks.device.hpke_public_key.clone();
        let kc = RendezvousKeychain::new(0);
        kc.pause_on_store.store(true, Ordering::Release);

        let p_init = ks_path.clone();
        let kc_init = kc.clone();
        let init_handle = tokio::task::spawn_blocking(move || {
            replace_keystore_force_and_save_keychain(
                &p_init,
                old_pass.as_bytes(),
                &fresh_ks,
                true,
                &kc_init,
            )
        });

        wait_entered_or_fail(&kc.entered_store, &init_handle, "case 4 force-init store").await?;
        assert_keystore_lock_held(&ks_path, "case 4 force-init store")?;

        let p_wipe = ks_path.clone();
        let ag = agent_id.clone();
        let dv = device_id.clone();
        let kc_wipe = kc.clone();
        let wipe_handle = tokio::task::spawn_blocking(move || {
            wipe_keystore_and_keychain_if_owned(
                &p_wipe,
                old_pass.as_bytes(),
                &ag,
                &dv,
                origin,
                &kc_wipe,
            )
        });
        assert_keystore_lock_held(&ks_path, "case 4 while wipe queued")?;
        assert_eq!(kc.entered_delete.load(Ordering::Acquire), 0);
        kc.release.store(1, Ordering::Release);

        let init_kc = init_handle.await?.map_err(|e| e.to_string())?.keychain;
        assert!(!kc.release_timed_out.load(Ordering::Acquire));
        assert!(init_kc.is_ok());
        let (wipe_file, wipe_kc) = wipe_handle.await?.map_err(|e| e.to_string())?;
        assert_eq!(
            wipe_file,
            LocalFileWipeOutcome::SkippedForeign,
            "wipe must classify newly force-replaced keystore as foreign"
        );
        assert!(matches!(
            wipe_kc,
            KeychainWipeOutcome::NotPresentOrUnavailable
        ));
        assert_eq!(kc.store_calls.load(Ordering::SeqCst), 1);
        assert_eq!(kc.delete_calls.load(Ordering::SeqCst), 0);
        assert!(ks_path.exists());
        let account = keychain_account_for_keystore(&ks_path);
        let stored_pass = kc
            .lookup(KEYCHAIN_SERVICE_NAME, &account)
            .map_err(|e| e.to_string())?;
        let reopened =
            load_keystore(&ks_path, stored_pass.as_bytes()).map_err(|e| e.to_string())?;
        assert_eq!(reopened.device.hpke_public_key, fresh_dev_pk);
        assert!(
            reopened.agent_id.is_none(),
            "reopened keystore must be the replacement identity"
        );
        let _ = fs::remove_dir_all(&dir);
    }

    Ok(())
}
