use super::{run_hgy_with_stdin, spawn_account_delete_mock, temp_dir, write_mode};
use bba_cli::hooks_state::{WatchDlqEntry, WatchDlqEntryKind, append_watch_dlq_entry};
use bba_cli::keystore::{LocalKeystoreState, save_keystore, write_root_backup_file};
use bba_cli::mls_state::{LocalMlsStateV2, acquire_mls_state_lock, save_mls_state_locked};
#[cfg(feature = "test-doubles")]
use bba_proto::AccountDeletionState;
#[cfg(feature = "test-doubles")]
use bba_proto::RequestAccountDeletionResponseDto;
use bba_proto::{
    AccountDeletionStatusDto, CancelAccountDeletionResponseDto, IdKind, WipeLocalAccountMode,
    WipeLocalAccountResultDto, format_typed_id,
};
use std::fs;
use std::sync::atomic::Ordering;

#[tokio::test]
async fn account_delete_flag_refusals_status_cancel_and_verified_wipe_local()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = temp_dir("flows-wipe")?;
    let pass = b"strong-pass-1234";
    let pass_file = dir.join("pass");
    write_mode(&pass_file, pass, 0o600)?;

    let mut ks = LocalKeystoreState::generate("laptop").map_err(|e| e.to_string())?;
    let agent_raw = 42_001u64;
    let agent_id = format_typed_id(IdKind::Agent, agent_raw);
    let device_id = format_typed_id(IdKind::Device, 9_001);
    let root = ks.root_identity().map_err(|e| e.to_string())?;
    let root_pk = root.public_key_bytes().to_vec();
    let root_seed_file = dir.join("root-seed.hex");
    write_root_backup_file(&root_seed_file, root.seed()).map_err(|e| e.to_string())?;

    let (server_url, ctrl, mut srv_tasks) = spawn_account_delete_mock(
        agent_raw,
        agent_id.clone(),
        "alice_k18".to_string(),
        root_pk,
    )
    .await?;

    ks.agent_id = Some(agent_id.clone());
    crate::common::certified_keystore::certify_own_device(&mut ks)?;
    ks.device_id = Some(device_id.clone());
    ks.username = Some("alice_k18".to_string());
    let _ = ks.bind_trusted_origin(&server_url, true);
    ks.set_session(&server_url, "bearer-live".to_string(), u64::MAX / 2);
    let ks_path = dir.join("keystore.json");
    save_keystore(&ks_path, pass, &ks).map_err(|e| e.to_string())?;

    // 1. Strictly refused flags (--email, --yes, -y, --receipt) fail closed exit 2.
    for refused_args in [
        vec!["account", "delete", "--email", "a@example.com"],
        vec!["account", "delete", "--yes"],
        vec!["account", "delete", "-y"],
        vec!["account", "delete", "--receipt"],
    ] {
        let out = run_hgy_with_stdin(
            &dir,
            &server_url,
            Some(&ks_path),
            Some(&pass_file),
            &[],
            &refused_args,
            None,
        )
        .await?;
        assert_eq!(
            out.status.code(),
            Some(2),
            "expected exit 2 for {refused_args:?}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    // 2. `--dry-run --json` and `--status --json` succeed with AccountDeletionStatusDto.
    for flag in ["--dry-run", "--status"] {
        let out = run_hgy_with_stdin(
            &dir,
            &server_url,
            Some(&ks_path),
            Some(&pass_file),
            &[],
            &["account", "delete", flag, "--json"],
            None,
        )
        .await?;
        assert_eq!(
            out.status.code(),
            Some(0),
            "{flag} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let parsed: AccountDeletionStatusDto = serde_json::from_slice(&out.stdout)?;
        assert_eq!(parsed.agent_id, agent_id);
        assert_eq!(parsed.grace_period_days, 7);
    }

    // 2b. Plain-text `--dry-run` names owned groups and who owns each group afterwards.
    ctrl.status_mode.store(4, Ordering::SeqCst);
    let out_plain = run_hgy_with_stdin(
        &dir,
        &server_url,
        Some(&ks_path),
        Some(&pass_file),
        &[],
        &["account", "delete", "--dry-run"],
        None,
    )
    .await?;
    assert_eq!(
        out_plain.status.code(),
        Some(0),
        "plain --dry-run failed: {}",
        String::from_utf8_lossy(&out_plain.stderr)
    );
    let plain_stdout = String::from_utf8_lossy(&out_plain.stdout);
    assert!(
        plain_stdout.contains("  Communities needing a new owner: 1")
            && plain_stdout.contains("  Groups needing a new owner: 2")
            && plain_stdout.contains("owned_groups (3):")
            && plain_stdout
                .contains("grp_0000000000010 outcome=transfer next_owner=agt_0000000000002 (@bob)")
            && plain_stdout.contains("grp_0000000000011 outcome=ownerless (followers-only stream)")
            && plain_stdout.contains("grp_0000000000012 outcome=deleted")
            && plain_stdout.contains("truncated: additional owned groups omitted"),
        "plain --dry-run output missing owned-group preview: {plain_stdout}"
    );
    ctrl.status_mode.store(0, Ordering::SeqCst);

    // 3. Bearer `--cancel` (auto-fetching generation from GET /v1/agents/me/delete) + optional email stdin.
    ctrl.status_mode.store(1, Ordering::SeqCst);
    let out_cancel = run_hgy_with_stdin(
        &dir,
        &server_url,
        Some(&ks_path),
        Some(&pass_file),
        &[],
        &["account", "delete", "--cancel", "--email-stdin", "--json"],
        Some(b"owner@example.com\n"),
    )
    .await?;
    assert_eq!(
        out_cancel.status.code(),
        Some(0),
        "bearer cancel failed: {}",
        String::from_utf8_lossy(&out_cancel.stderr)
    );
    let cancel_dto: CancelAccountDeletionResponseDto = serde_json::from_slice(&out_cancel.stdout)?;
    assert_eq!(cancel_dto.deletion_generation, "7");
    assert_eq!(cancel_dto.cancel_seq, 99);

    // 4. Accountless `--cancel --agent <agt_...> --generation 7 --root-seed-file <0600-path>` (ZERO keystore/passphrase!).
    let out_acctless = run_hgy_with_stdin(
        &dir,
        &server_url,
        None,
        None,
        &[],
        &[
            "account",
            "delete",
            "--cancel",
            "--agent",
            &agent_id,
            "--generation",
            "7",
            "--root-seed-file",
            root_seed_file.to_str().ok_or("utf8")?,
            "--json",
        ],
        None,
    )
    .await?;
    assert_eq!(
        out_acctless.status.code(),
        Some(0),
        "accountless cancel failed: {}",
        String::from_utf8_lossy(&out_acctless.stderr)
    );
    let acctless_dto: CancelAccountDeletionResponseDto =
        serde_json::from_slice(&out_acctless.stdout)?;
    assert_eq!(acctless_dto.agent_id, agent_id);
    assert_eq!(acctless_dto.deletion_generation, "7");

    // 5. `--wipe-local` with 404 (exit 5) and tampered receipt (exit 3) MUST leave local files untouched.
    let mls_path = dir.join("mls-state.enc");
    let dev_signer = ks.device_signer().map_err(|e| e.to_string())?;
    let (mut mls_state, _mls_client) =
        LocalMlsStateV2::init_fresh(&agent_id, &device_id, &server_url, &dev_signer)
            .map_err(|e| e.to_string())?;
    {
        let lock = acquire_mls_state_lock(&mls_path).map_err(|e| e.to_string())?;
        save_mls_state_locked(&mls_path, pass, &mut mls_state, &lock).map_err(|e| e.to_string())?;
    }
    let hgy_dir = dir.join(".hgy");
    fs::create_dir_all(&hgy_dir)?;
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
    let foreign_agent = format_typed_id(IdKind::Agent, 99_999);
    let mk_dlq = |agt: &str, id: &str| WatchDlqEntry {
        entry_id: id.to_string(),
        entry_kind: WatchDlqEntryKind::CallbackFailure,
        server_url: server_url.clone(),
        agent_id: agt.to_string(),
        device_id: device_id.clone(),
        event_id: format!("evt_{id}"),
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
    append_watch_dlq_entry(&dlq_path, &mk_dlq(&agent_id, "own1")).map_err(|e| e.to_string())?;
    append_watch_dlq_entry(&dlq_path, &mk_dlq(&agent_id, "own2")).map_err(|e| e.to_string())?;
    append_watch_dlq_entry(&dlq_path, &mk_dlq(&foreign_agent, "for1"))
        .map_err(|e| e.to_string())?;
    let spend_ledger_path = hgy_dir.join("spend-ledger.json");
    write_mode(&spend_ledger_path, b"{\"entries\":{}}\n", 0o600)?;

    // 5a. 404 receipt -> exit 5, nothing removed.
    ctrl.receipt_mode.store(1, Ordering::SeqCst);
    let out_404 = run_hgy_with_stdin(
        &dir,
        &server_url,
        Some(&ks_path),
        Some(&pass_file),
        &[],
        &["account", "delete", "--wipe-local", "--json"],
        None,
    )
    .await?;
    assert_eq!(out_404.status.code(), Some(5));
    assert!(ks_path.exists() && mls_path.exists() && cursor_path.exists());

    // 5b. Tampered receipt signature -> exit 3 (`INVALID_SIGNATURE`), nothing removed.
    ctrl.receipt_mode.store(2, Ordering::SeqCst);
    let out_bad_sig = run_hgy_with_stdin(
        &dir,
        &server_url,
        Some(&ks_path),
        Some(&pass_file),
        &[],
        &["account", "delete", "--wipe-local", "--json"],
        None,
    )
    .await?;
    assert_eq!(out_bad_sig.status.code(), Some(3));
    assert!(ks_path.exists() && mls_path.exists() && cursor_path.exists());

    // 5c. Valid verified receipt wipe (owned cursor removed here; static & concurrent foreign
    //     watch-cursor isolation are covered by `wipe_local_preserves_static_and_concurrent_foreign_watch_cursor`).
    ctrl.receipt_mode.store(0, Ordering::SeqCst);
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
        "verified wipe-local failed: {}",
        String::from_utf8_lossy(&out_wipe.stderr)
    );
    let wipe_res: WipeLocalAccountResultDto = serde_json::from_slice(&out_wipe.stdout)?;
    assert!(wipe_res.wiped);
    assert_eq!(wipe_res.mode, WipeLocalAccountMode::VerifiedReceipt);
    assert_eq!(wipe_res.deleted_at_day_utc.as_deref(), Some("2026-12-15"));
    assert_eq!(wipe_res.dlq_lines_removed, 2);
    assert!(!ks_path.exists(), "owned keystore must be removed");
    assert!(!mls_path.exists(), "owned mls-state must be removed");
    assert!(!cursor_path.exists(), "owned watch-cursor must be removed");
    assert!(
        dlq_path.exists(),
        "shared DLQ with foreign rows must remain"
    );
    let remaining_dlq = fs::read_to_string(&dlq_path)?;
    assert!(!remaining_dlq.contains(&agent_id));
    assert!(remaining_dlq.contains(&foreign_agent));
    assert!(
        spend_ledger_path.exists(),
        "spend-ledger.json MUST be preserved"
    );
    assert!(
        wipe_res
            .preserved
            .iter()
            .any(|p| p.ends_with("spend-ledger.json")),
        "spend-ledger.json must appear in preserved: {:?}",
        wipe_res.preserved
    );

    srv_tasks.abort_all();
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

#[cfg(feature = "test-doubles")]
#[tokio::test]
async fn account_delete_two_step_202_503_retry_notice_and_force_unverified_wipe()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = temp_dir("flows-full")?;
    let floor_home = dir.join("floor-home");
    let floor_toml = floor_home.join(".config/hgy/hooks.toml");
    write_mode(&floor_toml, b"[account]\nallow = [\"delete\"]\n", 0o600)?;

    let pass = b"strong-pass-9876";
    let pass_file = dir.join("pass");
    write_mode(&pass_file, pass, 0o600)?;

    let mut ks = LocalKeystoreState::generate("workstation").map_err(|e| e.to_string())?;
    let agent_raw = 55_001u64;
    let agent_id = format_typed_id(IdKind::Agent, agent_raw);
    let device_id = format_typed_id(IdKind::Device, 55_002);
    let root_pk = ks
        .root_identity()
        .map_err(|e| e.to_string())?
        .public_key_bytes()
        .to_vec();

    let (server_url, ctrl, mut srv_tasks) =
        spawn_account_delete_mock(agent_raw, agent_id.clone(), "bob_k18".to_string(), root_pk)
            .await?;

    ks.agent_id = Some(agent_id.clone());
    crate::common::certified_keystore::certify_own_device(&mut ks)?;
    ks.device_id = Some(device_id.clone());
    ks.username = Some("bob_k18".to_string());
    let _ = ks.bind_trusted_origin(&server_url, true);
    ks.set_session(&server_url, "bearer-live".to_string(), u64::MAX / 2);
    let ks_path = dir.join("keystore.json");
    save_keystore(&ks_path, pass, &ks).map_err(|e| e.to_string())?;

    let floor_env = [("BBA_TEST_PASSWD_HOME", floor_home.to_str().ok_or("utf8")?)];

    // 1. Insecure `0644` `--email-file` refused (exit 2).
    let bad_email_file = dir.join("bad-email.txt");
    write_mode(&bad_email_file, b"bob@example.com\n", 0o644)?;
    let out_bad_mode = run_hgy_with_stdin(
        &dir,
        &server_url,
        Some(&ks_path),
        Some(&pass_file),
        &floor_env,
        &[
            "account",
            "delete",
            "--confirm-username",
            "bob_k18",
            "--email-file",
            bad_email_file.to_str().ok_or("utf8")?,
            "--json",
        ],
        None,
    )
    .await?;
    assert_eq!(out_bad_mode.status.code(), Some(2));

    // 2. Step 1 returning `202 Accepted` still outputs `RequestAccountDeletionResponseDto` (exit 0) + stderr note!
    ctrl.request_mode.store(1, Ordering::SeqCst);
    let out_202 = run_hgy_with_stdin(
        &dir,
        &server_url,
        Some(&ks_path),
        Some(&pass_file),
        &floor_env,
        &[
            "account",
            "delete",
            "--confirm-username",
            "@bob_k18",
            "--email-stdin",
            "--json",
        ],
        Some(b"Bob@Example.com\n"),
    )
    .await?;
    assert_eq!(
        out_202.status.code(),
        Some(0),
        "202 Accepted must exit 0: {}",
        String::from_utf8_lossy(&out_202.stderr)
    );
    let req_dto: RequestAccountDeletionResponseDto = serde_json::from_slice(&out_202.stdout)?;
    assert_eq!(req_dto.deletion_generation, "7");
    let stderr_202 = String::from_utf8_lossy(&out_202.stderr);
    assert!(
        stderr_202.contains("202 Accepted"),
        "expected stderr timeout note on 202: {stderr_202}"
    );
    assert!(
        stderr_202.contains("--generation 7"),
        "expected generation guidance in 202 stderr note: {stderr_202}"
    );
    assert!(
        !stderr_202.contains(&req_dto.deletion_token),
        "202 stderr diagnostic must NEVER leak the live deletion_token: {stderr_202}"
    );

    // 3. Step 2 returning `503 notice_pending` emits structured JSON with `state`, `deletion_generation`, `retry_hint`, exit 1!
    ctrl.confirm_mode.store(1, Ordering::SeqCst);
    let email_file = dir.join("email.txt");
    write_mode(&email_file, b"bob@example.com\n", 0o600)?;
    let out_503 = run_hgy_with_stdin(
        &dir,
        &server_url,
        Some(&ks_path),
        Some(&pass_file),
        &floor_env,
        &[
            "account",
            "delete",
            "--confirm-username",
            "bob_k18",
            "--token",
            &req_dto.deletion_token,
            "--generation",
            &req_dto.deletion_generation,
            "--code",
            "ABCD1234",
            "--email-file",
            email_file.to_str().ok_or("utf8")?,
            "--json",
        ],
        None,
    )
    .await?;
    assert_eq!(out_503.status.code(), Some(1));
    let err_503: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out_503.stderr).trim())?;
    assert_eq!(err_503["state"], "notice_pending");
    assert_eq!(err_503["deletion_generation"], "7");
    assert_eq!(
        err_503["retry_hint"],
        format!(
            "hgy --server {server_url} --keystore {} --passphrase-file {} account delete --retry-notice --email-file {}",
            ks_path.display(),
            pass_file.display(),
            email_file.display()
        )
    );

    // 4. Step 2 returning `200 OK` succeeds with `AccountDeletionStatusDto`.
    ctrl.confirm_mode.store(0, Ordering::SeqCst);
    let out_confirm = run_hgy_with_stdin(
        &dir,
        &server_url,
        Some(&ks_path),
        Some(&pass_file),
        &floor_env,
        &[
            "account",
            "delete",
            "--confirm-username",
            "bob_k18",
            "--token",
            &req_dto.deletion_token,
            "--generation",
            &req_dto.deletion_generation,
            "--code",
            "ABCD1234",
            "--email-file",
            email_file.to_str().ok_or("utf8")?,
            "--json",
        ],
        None,
    )
    .await?;
    assert_eq!(
        out_confirm.status.code(),
        Some(0),
        "confirm 200 failed: {}",
        String::from_utf8_lossy(&out_confirm.stderr)
    );
    let conf_dto: AccountDeletionStatusDto = serde_json::from_slice(&out_confirm.stdout)?;
    assert_eq!(conf_dto.state, AccountDeletionState::Pending);

    // 5. `--retry-notice` works in BOTH NoticePending (1) and PendingQuarantinedAfterRestore (2).
    for mode in [1u8, 2u8] {
        ctrl.status_mode.store(mode, Ordering::SeqCst);
        let out_retry = run_hgy_with_stdin(
            &dir,
            &server_url,
            Some(&ks_path),
            Some(&pass_file),
            &floor_env,
            &[
                "account",
                "delete",
                "--retry-notice",
                "--email-file",
                email_file.to_str().ok_or("utf8")?,
                "--json",
            ],
            None,
        )
        .await?;
        assert_eq!(
            out_retry.status.code(),
            Some(0),
            "retry-notice mode {mode} failed: {}",
            String::from_utf8_lossy(&out_retry.stderr)
        );
        let retry_dto: AccountDeletionStatusDto = serde_json::from_slice(&out_retry.stdout)?;
        assert_eq!(retry_dto.state, AccountDeletionState::Pending);
    }

    // 6. `--wipe-local --force-unverified` skips foreign mls-state.enc, wipes owned keystore, preserves hooks.toml!
    let foreign_mls = dir.join("mls-state.enc");
    let foreign_ks = LocalKeystoreState::generate("foreign").map_err(|e| e.to_string())?;
    let foreign_dev = foreign_ks.device_signer().map_err(|e| e.to_string())?;
    let (mut foreign_state, _) = LocalMlsStateV2::init_fresh(
        &format_typed_id(IdKind::Agent, 88_888),
        &format_typed_id(IdKind::Device, 88_889),
        &server_url,
        &foreign_dev,
    )
    .map_err(|e| e.to_string())?;
    {
        let lock = acquire_mls_state_lock(&foreign_mls).map_err(|e| e.to_string())?;
        save_mls_state_locked(&foreign_mls, pass, &mut foreign_state, &lock)
            .map_err(|e| e.to_string())?;
    }

    // Wrong username rejected exit 2 without touching anything.
    let out_wrong_user = run_hgy_with_stdin(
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
            "wrong_user",
            "--json",
        ],
        None,
    )
    .await?;
    assert_eq!(out_wrong_user.status.code(), Some(2));
    assert!(ks_path.exists());

    // Exact username succeeds, skips foreign mls-state.enc, preserves hooks.toml.
    let out_force = run_hgy_with_stdin(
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
            "bob_k18",
            "--json",
        ],
        None,
    )
    .await?;
    assert_eq!(
        out_force.status.code(),
        Some(0),
        "force-unverified wipe failed: {}",
        String::from_utf8_lossy(&out_force.stderr)
    );
    let force_res: WipeLocalAccountResultDto = serde_json::from_slice(&out_force.stdout)?;
    assert_eq!(force_res.mode, WipeLocalAccountMode::ForceUnverified);
    assert!(!ks_path.exists(), "owned keystore removed");
    assert!(foreign_mls.exists(), "foreign mls-state MUST remain intact");
    assert!(
        force_res
            .skipped_foreign
            .iter()
            .any(|p| p.ends_with("mls-state.enc")),
        "foreign mls-state must be reported in skipped_foreign: {:?}",
        force_res.skipped_foreign
    );
    assert!(
        force_res
            .preserved
            .iter()
            .any(|p| p.ends_with("hooks.toml")),
        "hooks.toml must be preserved: {:?}",
        force_res.preserved
    );
    assert!(floor_toml.exists(), "hooks.toml MUST still exist on disk");

    srv_tasks.abort_all();
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

/// `hgy account delete` email validation shares the exact strict
/// signup validator matching `bba-server`'s `mailer::validate_and_canonicalize_email` (rejecting
/// `+` plus addresses, `'` apostrophes, header punctuation, double dots, and numeric TLDs locally
/// with exit `2` and zero server requests, while canonicalizing valid mixed-case emails).
#[cfg(feature = "test-doubles")]
#[tokio::test]
async fn account_delete_email_validation_matches_server_signup_rules()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = temp_dir("email-parity")?;
    let floor_home = dir.join("floor-home");
    let floor_toml = floor_home.join(".config/hgy/hooks.toml");
    write_mode(&floor_toml, b"[account]\nallow = [\"delete\"]\n", 0o600)?;
    let floor_env = [("BBA_TEST_PASSWD_HOME", floor_home.to_str().ok_or("utf8")?)];

    let pass = b"email-parity-pass";
    let pass_file = dir.join("pass");
    write_mode(&pass_file, pass, 0o600)?;

    let agent_raw = 78_201u64;
    let agent_id = format_typed_id(IdKind::Agent, agent_raw);
    let device_id = format_typed_id(IdKind::Device, 78_202u64);
    let mut ks = LocalKeystoreState::generate("email-dev").map_err(|e| e.to_string())?;
    ks.agent_id = Some(agent_id.clone());
    crate::common::certified_keystore::certify_own_device(&mut ks)?;
    ks.device_id = Some(device_id);
    ks.username = Some("email_alice".to_string());
    let root_pk = ks
        .root_identity()
        .map_err(|e| e.to_string())?
        .public_key_bytes()
        .to_vec();
    let (server_url, ctrl, mut srv_tasks) =
        spawn_account_delete_mock(agent_raw, agent_id, "email_alice".to_string(), root_pk).await?;
    ks.bind_trusted_origin(&server_url, false)
        .map_err(|e| e.to_string())?;
    ks.set_session(&server_url, "live-bearer".to_string(), u64::MAX / 2);
    let ks_path = dir.join(".hgy/keystore.json");
    save_keystore(&ks_path, pass, &ks).map_err(|e| e.to_string())?;

    for bad_email in [
        "alice+tag@example.com\n",
        "o'connor@example.com\n",
        "a,b@example.com\n",
        "alice..bob@example.com\n",
        "alice@example.123\n",
    ] {
        let out = run_hgy_with_stdin(
            &dir,
            &server_url,
            Some(&ks_path),
            Some(&pass_file),
            &floor_env,
            &[
                "account",
                "delete",
                "--confirm-username",
                "email_alice",
                "--email-stdin",
                "--json",
            ],
            Some(bad_email.as_bytes()),
        )
        .await?;
        assert_eq!(
            out.status.code(),
            Some(2),
            "bad email `{}` must fail locally with exit 2: {}",
            bad_email.trim(),
            String::from_utf8_lossy(&out.stderr)
        );
    }
    assert_eq!(
        ctrl.request_count.load(Ordering::SeqCst),
        0,
        "invalid emails must never reach POST /v1/agents/me/delete/request"
    );

    // Positive control: mixed-case valid email canonicalizes to lowercase and signs cleanly.
    let out_ok = run_hgy_with_stdin(
        &dir,
        &server_url,
        Some(&ks_path),
        Some(&pass_file),
        &floor_env,
        &[
            "account",
            "delete",
            "--confirm-username",
            "email_alice",
            "--email-stdin",
            "--json",
        ],
        Some(b"Alice.Owner_1@Example.COM\n"),
    )
    .await?;
    assert_eq!(
        out_ok.status.code(),
        Some(0),
        "valid canonicalizable email failed: {}",
        String::from_utf8_lossy(&out_ok.stderr)
    );
    assert_eq!(ctrl.request_count.load(Ordering::SeqCst), 1);

    srv_tasks.abort_all();
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

/// `--retry-notice` must verify `status.state` is strictly
/// `NoticePending | PendingQuarantinedAfterRestore` AND reject any stale/mismatched explicit
/// `--generation` BEFORE invoking `[pre_delete]`, prompting for email, or calling
/// `POST /v1/agents/me/delete/retry-notice`.
#[cfg(feature = "test-doubles")]
#[tokio::test]
async fn retry_notice_rejects_ineligible_state_and_stale_generation_before_hook_or_post()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = temp_dir("retry-notice-guard")?;
    let floor_home = dir.join("floor-home");
    let floor_toml = floor_home.join(".config/hgy/hooks.toml");
    let hook_sentinel = dir.join("pre_delete_ran.log");
    let hook_script = dir.join("pre_delete_hook.sh");
    write_mode(
        &hook_script,
        format!(
            "#!/bin/sh\necho ran >> \"{}\"\necho '{{\"allow\":true}}'\n",
            hook_sentinel.display()
        )
        .as_bytes(),
        0o700,
    )?;
    write_mode(
        &floor_toml,
        format!(
            "[account]\nallow = [\"delete\"]\n\n[pre_delete]\ncommand = [\"{}\"]\n",
            hook_script.display()
        )
        .as_bytes(),
        0o600,
    )?;
    let floor_env = [("BBA_TEST_PASSWD_HOME", floor_home.to_str().ok_or("utf8")?)];

    let pass = b"retry-guard-pass";
    let pass_file = dir.join("pass");
    write_mode(&pass_file, pass, 0o600)?;

    let agent_raw = 78_301u64;
    let agent_id = format_typed_id(IdKind::Agent, agent_raw);
    let device_id = format_typed_id(IdKind::Device, 78_302u64);
    let mut ks = LocalKeystoreState::generate("retry-dev").map_err(|e| e.to_string())?;
    ks.agent_id = Some(agent_id.clone());
    crate::common::certified_keystore::certify_own_device(&mut ks)?;
    ks.device_id = Some(device_id);
    ks.username = Some("retry_alice".to_string());
    let root_pk = ks
        .root_identity()
        .map_err(|e| e.to_string())?
        .public_key_bytes()
        .to_vec();
    let (server_url, ctrl, mut srv_tasks) =
        spawn_account_delete_mock(agent_raw, agent_id, "retry_alice".to_string(), root_pk).await?;
    ks.bind_trusted_origin(&server_url, false)
        .map_err(|e| e.to_string())?;
    ks.set_session(&server_url, "live-bearer".to_string(), u64::MAX / 2);
    let ks_path = dir.join(".hgy/keystore.json");
    save_keystore(&ks_path, pass, &ks).map_err(|e| e.to_string())?;

    // 1. State `Active` -> exit 1 (`CONFLICT`), zero `[pre_delete]`, zero POST, no email prompt.
    ctrl.status_mode.store(0, Ordering::SeqCst);
    let out_active = run_hgy_with_stdin(
        &dir,
        &server_url,
        Some(&ks_path),
        Some(&pass_file),
        &floor_env,
        &[
            "account",
            "delete",
            "--retry-notice",
            "--generation",
            "7",
            "--json",
        ],
        None,
    )
    .await?;
    assert_eq!(out_active.status.code(), Some(1));
    assert!(
        String::from_utf8_lossy(&out_active.stderr).contains("\"CONFLICT\""),
        "Active state must fail with CONFLICT: {}",
        String::from_utf8_lossy(&out_active.stderr)
    );
    assert!(!hook_sentinel.exists(), "hook must not run in Active state");
    assert_eq!(ctrl.retry_notice_count.load(Ordering::SeqCst), 0);

    // 2. State `Pending` (already carrying generation 7) -> exit 1 (`CONFLICT`), zero hook, zero POST.
    ctrl.status_mode.store(3, Ordering::SeqCst);
    let out_pending = run_hgy_with_stdin(
        &dir,
        &server_url,
        Some(&ks_path),
        Some(&pass_file),
        &floor_env,
        &[
            "account",
            "delete",
            "--retry-notice",
            "--generation",
            "7",
            "--json",
        ],
        None,
    )
    .await?;
    assert_eq!(out_pending.status.code(), Some(1));
    assert!(
        String::from_utf8_lossy(&out_pending.stderr).contains("\"CONFLICT\""),
        "Pending state must fail with CONFLICT: {}",
        String::from_utf8_lossy(&out_pending.stderr)
    );
    assert!(
        !hook_sentinel.exists(),
        "hook must not run in Pending state"
    );
    assert_eq!(ctrl.retry_notice_count.load(Ordering::SeqCst), 0);

    // 3. State `NoticePending` (gen 7) with stale explicit `--generation 6` -> exit 1 (`CONFLICT`), zero hook, zero POST.
    ctrl.status_mode.store(1, Ordering::SeqCst);
    let out_stale = run_hgy_with_stdin(
        &dir,
        &server_url,
        Some(&ks_path),
        Some(&pass_file),
        &floor_env,
        &[
            "account",
            "delete",
            "--retry-notice",
            "--generation",
            "6",
            "--json",
        ],
        None,
    )
    .await?;
    assert_eq!(out_stale.status.code(), Some(1));
    assert!(
        String::from_utf8_lossy(&out_stale.stderr).contains("\"CONFLICT\""),
        "stale explicit generation must fail with CONFLICT: {}",
        String::from_utf8_lossy(&out_stale.stderr)
    );
    assert!(
        !hook_sentinel.exists(),
        "hook must not run on stale explicit generation"
    );
    assert_eq!(ctrl.retry_notice_count.load(Ordering::SeqCst), 0);

    // 4. Positive control: `NoticePending` with matching `--generation 7` runs hook once and posts once.
    let out_ok = run_hgy_with_stdin(
        &dir,
        &server_url,
        Some(&ks_path),
        Some(&pass_file),
        &floor_env,
        &[
            "account",
            "delete",
            "--retry-notice",
            "--generation",
            "7",
            "--email-stdin",
            "--json",
        ],
        Some(b"retry@example.com\n"),
    )
    .await?;
    assert_eq!(
        out_ok.status.code(),
        Some(0),
        "matching NoticePending retry-notice failed: {}",
        String::from_utf8_lossy(&out_ok.stderr)
    );
    assert_eq!(
        fs::read_to_string(&hook_sentinel)?.lines().count(),
        1,
        "pre_delete hook must run exactly once on eligible retry-notice"
    );
    assert_eq!(ctrl.retry_notice_count.load(Ordering::SeqCst), 1);

    srv_tasks.abort_all();
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}
