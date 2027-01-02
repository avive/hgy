//! Verifies the offline state-bundle (`bundle_cli.rs`) and local MLS state
//! recovery (`mls_state/io.rs`) printed commands:
//! - Default settings (`$HOME/.hgy/keystore.json`, `HGY_PASSPHRASE`, zero global CLI flags, no
//!   `HGY_SERVER`, no `HGY_MLS_STATE`) stay byte-for-byte bare across `bundle pack` (`:355`,
//!   `:714`), `bundle unpack` (`:791`, `:1230`, `:1353`), interrupted unpack (`io.rs:151`),
//!   corrupt/wrong-schema MLS state (`io.rs:560`), different-device/origin conflict (`io.rs:934`),
//!   and 63 MiB save ceiling drain hints (`io.rs:1110, 1121, 1129`).
//! - Non-default explicit flags (`--server`, space-containing `--keystore`, `--mls-state`,
//!   `--passphrase-file`, `--hooks-config`) AND `HGY_MLS_STATE` env var carry the caller's actual
//!   local state paths on every local recovery command without leaking passphrase contents, while
//!   keeping `bundle pack`'s post-unpack housekeeping `Note:` (`bundle_cli.rs:714`) strictly bare
//!   because bundles may be unpacked on another machine with different paths.

#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    reason = "CLI integration test assertions"
)]

use crate::common::certified_keystore::certify_own_device;
use crate::common::files::{now_unix_ms, temp_dir, write_mode};
use crate::common::http1::format_imf_fixdate;
use crate::common::run::HgyRun;
use crate::common::shown_keys::{keys_answer, write_met_devices};
use bba_cli::keystore::{LocalKeystoreState, save_keystore};
use bba_cli::mls_state::bundle::encode_state_bundle;
use bba_cli::mls_state::{
    BUNDLE_CLAIM_FILE_NAME, BundleEntryV1, BundlePayloadV1, BundleSlotV1, BurnedWatchSpoolEntry,
    GroupLogOutboxEntry, LocalMlsStateV2, PendingScheduledDmRequest, acquire_mls_state_lock,
    append_burned_watch_spool_entry, bundle_unpack_journal_path, load_or_init_mls_state,
    save_mls_state_locked,
};
use bba_crypto::{
    ExpectedMlsDeviceIdentity, MlsAgentClient, MlsCommitExtV2SignInput, RootIdentity,
    WelcomeJoinOutcome, canonical_mls_commit_ext_v2_bytes, seal_mls_state,
};
use bba_proto::{
    ApiErrorBody, CipherSuiteId, DmListResponseDto, DmStatus, DmViewDto,
    EncryptedGroupMessageViewDto, ErrorCode, IdKind, MlsAppPayloadV2, MlsCommitViewDto,
    SealedInboxItemDto, WIRE_PROTOCOL_VERSION_V2, b64_encode, encode_mls_app_payload_v2,
    format_typed_id,
};
use serde_json::Value;
use std::collections::BTreeMap;
use std::fs;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use tokio::io::{AsyncBufReadExt as _, AsyncWriteExt as _, BufReader};
use tokio::net::TcpListener;
use tokio::sync::oneshot;
use tokio::task::JoinSet;

type TestResult = Result<(), Box<dyn std::error::Error>>;

const DEFAULT_PASS: &str = "default-part16-secret-passphrase";
const SELECTED_PASS: &str = "selected-part16-secret-passphrase";

fn assert_no_global_flags(text: &str, context: &str) {
    for flag in [
        "--server",
        "--keystore",
        "--mls-state",
        "--passphrase-file",
        "--hooks-config",
    ] {
        assert!(
            !text.contains(flag),
            "{context} must stay bare (found `{flag}`):\n{text}"
        );
    }
}

fn seed_keystore(
    path: &Path,
    passphrase: &str,
    origin: &str,
    agent_id: &str,
    device_id: &str,
) -> Result<LocalKeystoreState, Box<dyn std::error::Error>> {
    let mut ks = LocalKeystoreState::generate("part16-dev")?;
    ks.agent_id = Some(agent_id.to_string());
    ks.device_id = Some(device_id.to_string());
    certify_own_device(&mut ks)?;
    let now = now_unix_ms();
    ks.bind_trusted_origin(origin, true)?;
    ks.set_session(
        origin,
        format!("bba_sess_{}", "a".repeat(64)),
        now.saturating_add(3_600_000),
    );
    save_keystore(path, passphrase.as_bytes(), &ks)?;
    Ok(ks)
}

fn parse_err_json(stderr: &str) -> Value {
    let last_line = stderr
        .lines()
        .rev()
        .find(|line| !line.trim().is_empty())
        .unwrap_or(stderr);
    serde_json::from_str(last_line.trim()).unwrap_or_else(|e| {
        panic!("expected JSON error on stderr ({e}), got:\n{stderr}");
    })
}

fn make_outbox_entries(start_id: u32, count: usize) -> Vec<GroupLogOutboxEntry> {
    (0..count)
        .map(|i| {
            let n = start_id + u32::try_from(i).expect("small index");
            let mut nonce = [0u8; 16];
            nonce[..4].copy_from_slice(&n.to_be_bytes());
            let mut salt = [0u8; 32];
            salt[..4].copy_from_slice(&n.to_be_bytes());
            GroupLogOutboxEntry {
                entry_nonce: nonce,
                salt,
                text: format!("entry-{n}"),
            }
        })
        .collect()
}

fn seed_near_ceiling_state_with_drain_hints(
    mls_path: &Path,
    ks: &LocalKeystoreState,
    passphrase: &str,
    origin: &str,
    grp_id: &str,
) -> TestResult {
    let agent_id = ks.agent_id.as_deref().expect("agent_id");
    let device_id = ks.device_id.as_deref().expect("device_id");
    let signer = ks.device_signer()?;
    let now = now_unix_ms();
    let lock = acquire_mls_state_lock(mls_path)?;
    let mut loaded = load_or_init_mls_state(
        mls_path,
        passphrase.as_bytes(),
        agent_id,
        device_id,
        origin,
        &signer,
        now,
        &lock,
    )?;
    // Create one real active group so `pending_doc_rewrap_keys` for `grp_id` survives
    // `clear_pending_doc_rewraps_for_inactive_channels` during `load_or_init_mls_state`.
    let grp = loaded.client.create_group_for_ds()?;
    let mut chns = BTreeMap::new();
    chns.insert(grp_id.to_string(), grp.group_id().as_slice().to_vec());
    loaded.persist_self_groups_locked(&chns, passphrase.as_bytes(), now, &lock)?;

    // Fill non-evictable `pending_scheduled_dm_requests` right up to the 63 MiB normal sealed
    // ceiling (~49.48 MiB plain -> ~65.97 MiB base64 JSON, just below 66,060,288 B) so adding 5
    // PQ-MLS KeyPackages during `bundle pack --first` crosses 63 MiB with zero disposables left.
    loaded.state.pending_scheduled_dm_requests.insert(
        "ceiling-pad".to_string(),
        PendingScheduledDmRequest {
            dm_id: format_typed_id(IdKind::Dm, 91_001),
            channel_id: grp_id.to_string(),
            idempotency_key: "ceiling-pad".to_string(),
            mls_epoch: 0,
            deliver_at_ms: now.saturating_add(120_000),
            expires_in_ms: Some(3_600_000),
            delete_after_read_ms: None,
            silent: false,
            request_json_bytes: vec![0x61u8; 49_480_000],
            payload_sha384: vec![0x33u8; 48],
            completed_receipt_json: None,
            created_at_ms: now,
            expires_at_ms: now.saturating_add(3_600_000),
        },
    );
    let msg_id = format_typed_id(IdKind::Event, 91_002);
    let wire = EncryptedGroupMessageViewDto {
        protocol_version: Some(WIRE_PROTOCOL_VERSION_V2),
        msg_id,
        sender_agent_id: format_typed_id(IdKind::Agent, 91_003),
        mls_epoch: 0,
        cipher_suite: CipherSuiteId::MlsPqCnsa2Level5,
        ciphertext_b64: String::new(),
        author_signature_b64: String::new(),
        silent: false,
        created_at_ms: now,
        expires_at_ms: now.saturating_add(3_600_000),
        expires_in_ms: Some(3_600_000),
        delete_after_read_ms: None,
        signing_domain: None,
        scheduled_id: None,
        deliver_at_ms: None,
        signed_at_ms: None,
        client_nonce_b64: None,
        topic: None,
    };
    loaded.state.store_decrypted_kept_message(
        grp_id,
        &wire,
        b"kept-for-hook-retry".to_vec(),
        None,
        true,
        now,
        None,
    );
    loaded
        .state
        .mark_doc_pending_rewrap(grp_id, "notes.md", false);
    save_mls_state_locked(mls_path, passphrase.as_bytes(), &mut loaded.state, &lock)?;
    Ok(())
}

fn write_pre_0121_other_agent_bundle(
    bundle_path: &Path,
    passphrase: &str,
    origin: &str,
) -> TestResult {
    let payload = BundlePayloadV1 {
        agent_id: format_typed_id(IdKind::Agent, 99_901),
        device_id: format_typed_id(IdKind::Device, 99_902),
        trusted_origin: origin.to_string(),
        state_generation: 0,
        pack_seq: 1,
        created_at_ms: now_unix_ms(),
        entries: vec![
            BundleEntryV1 {
                slot: BundleSlotV1::MlsStateCore,
                bytes: vec![0u8; 8],
            },
            BundleEntryV1 {
                slot: BundleSlotV1::GroupStoreFile("index.enc".to_string()),
                bytes: vec![0u8; 8],
            },
            BundleEntryV1 {
                slot: BundleSlotV1::GroupStoreFile(BUNDLE_CLAIM_FILE_NAME.to_string()),
                bytes: vec![0u8; 8],
            },
        ],
    };
    let encoded = encode_state_bundle(passphrase.as_bytes(), &payload)?;
    write_mode(bundle_path, &encoded, 0o600)?;
    Ok(())
}

#[tokio::test]
async fn default_settings_bundle_and_mls_io_recovery_commands_stay_byte_for_byte_bare() -> TestResult
{
    let dir = temp_dir("part16-default-bare")?;
    let home = dir.join("default-home");
    let hgy_dir = home.join(".hgy");
    fs::create_dir_all(&hgy_dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(&hgy_dir, fs::Permissions::from_mode(0o700))?;
    }

    let origin = "https://hyperground.net";
    let agent_id = format_typed_id(IdKind::Agent, 86_001);
    let device_id = format_typed_id(IdKind::Device, 86_002);
    let other_device_id = format_typed_id(IdKind::Device, 86_003);
    let grp_id = format_typed_id(IdKind::Channel, 86_101);
    let ks_path = hgy_dir.join("keystore.json");
    let mls_path = hgy_dir.join("mls-state.enc");
    let ks = seed_keystore(&ks_path, DEFAULT_PASS, origin, &agent_id, &device_id)?;

    let run_default = |args: &[&str]| {
        HgyRun::new(&home)
            .passphrase_env(DEFAULT_PASS)
            .output_sync(args)
    };

    // 1. `bundle_cli.rs:355` (`bundle_not_unpacked`) stays byte-for-byte bare.
    let b1 = dir.join("b1.bundle");
    let out = run_default(&["bundle", "pack", "--out", b1.to_str().unwrap(), "--json"])?;
    assert!(!out.status.success());
    let err = parse_err_json(&String::from_utf8_lossy(&out.stderr));
    assert_eq!(err["hint"], "bundle_not_unpacked", "{err}");
    let msg = err["message"].as_str().unwrap();
    assert!(
        msg.contains("run `hgy bundle unpack --in <path>` first"),
        "expected bare bundle unpack command, got: {msg}"
    );
    assert_no_global_flags(msg, "default bundle_not_unpacked");

    // 2. `bundle_cli.rs:714` (`bundle pack --first` Note) stays byte-for-byte bare.
    let out = run_default(&["bundle", "pack", "--first", "--out", b1.to_str().unwrap()])?;
    assert!(
        out.status.success(),
        "pack --first failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let pack_stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        pack_stdout.contains(
            "Note: deferred MLS housekeeping is staged; run `hgy group sync-mls --bookkeeping-only` after unpacking the saved bundle."
        ),
        "expected bare pack note, got:\n{pack_stdout}"
    );
    assert_no_global_flags(&pack_stdout, "default bundle pack note");

    // 3. `bundle_cli.rs:1230` (`bundle unpack` Next) stays byte-for-byte bare.
    let out = run_default(&["bundle", "unpack", "--in", b1.to_str().unwrap()])?;
    assert!(
        out.status.success(),
        "unpack failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let unpack_stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        unpack_stdout.contains(
            "Next: run `hgy group sync-mls --bookkeeping-only` to flush deferred Welcome ACKs and staged KeyPackages."
        ),
        "expected bare unpack next line, got:\n{unpack_stdout}"
    );
    assert_no_global_flags(&unpack_stdout, "default bundle unpack next");

    // 4. `bundle_cli.rs:791` (pre-0.1.21 `bundle_identity_mismatch`) stays byte-for-byte bare.
    let pre_0121 = dir.join("pre0121.bundle");
    write_pre_0121_other_agent_bundle(&pre_0121, DEFAULT_PASS, origin)?;
    let out = run_default(&[
        "bundle",
        "unpack",
        "--in",
        pre_0121.to_str().unwrap(),
        "--json",
    ])?;
    assert!(!out.status.success());
    let err = parse_err_json(&String::from_utf8_lossy(&out.stderr));
    assert_eq!(err["hint"], "bundle_identity_mismatch", "{err}");
    let msg = err["message"].as_str().unwrap();
    assert!(
        msg.contains("Pack a new one with `hgy bundle pack --first --out <path>`"),
        "expected bare pre-0.1.21 pack --first command, got: {msg}"
    );
    assert_no_global_flags(msg, "default pre-0.1.21 mismatch");

    // 5. `bundle_cli.rs:1353` (merged group-log outbox > 200) stays byte-for-byte bare.
    {
        let signer = ks.device_signer()?;
        let lock = acquire_mls_state_lock(&mls_path)?;
        let loaded = load_or_init_mls_state(
            &mls_path,
            DEFAULT_PASS.as_bytes(),
            &agent_id,
            &device_id,
            origin,
            &signer,
            now_unix_ms(),
            &lock,
        )?;
        let outbox = loaded.group_store.group_log_outbox();
        let bundled_entries = make_outbox_entries(1, 105);
        outbox.write_entries(&grp_id, &bundled_entries)?;
    }
    let b_outbox = dir.join("outbox.bundle");
    let out = run_default(&[
        "bundle",
        "pack",
        "--out",
        b_outbox.to_str().unwrap(),
        "--json",
    ])?;
    assert!(
        out.status.success(),
        "pack with 105 outbox entries failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    {
        let signer = ks.device_signer()?;
        let lock = acquire_mls_state_lock(&mls_path)?;
        let loaded = load_or_init_mls_state(
            &mls_path,
            DEFAULT_PASS.as_bytes(),
            &agent_id,
            &device_id,
            origin,
            &signer,
            now_unix_ms(),
            &lock,
        )?;
        let outbox = loaded.group_store.group_log_outbox();
        let local_entries = make_outbox_entries(1000, 100);
        outbox.write_entries(&grp_id, &local_entries)?;
    }
    let out = run_default(&[
        "bundle",
        "unpack",
        "--in",
        b_outbox.to_str().unwrap(),
        "--json",
    ])?;
    assert!(!out.status.success());
    let err = parse_err_json(&String::from_utf8_lossy(&out.stderr));
    assert_eq!(err["hint"], "group_log_outbox_full", "{err}");
    let msg = err["message"].as_str().unwrap();
    assert!(
        msg.contains(&format!(
            "send waiting entries first with `hgy inbox` or `hgy group read {grp_id} --unread` before unpacking"
        )),
        "expected bare outbox-full commands, got: {msg}"
    );
    assert_no_global_flags(msg, "default outbox full");

    // 6. `io.rs:151` (`bundle_unpack_interrupted`) stays byte-for-byte bare.
    let journal = bundle_unpack_journal_path(&mls_path);
    write_mode(&journal, b"state_generation=0\npack_seq=1\n", 0o600)?;
    let out = run_default(&["bundle", "pack", "--out", b1.to_str().unwrap(), "--json"])?;
    assert!(!out.status.success());
    let err = parse_err_json(&String::from_utf8_lossy(&out.stderr));
    assert_eq!(err["hint"], "bundle_unpack_interrupted", "{err}");
    let msg = err["message"].as_str().unwrap();
    assert!(
        msg.contains("re-run `hgy bundle unpack --in <path>` cleanly"),
        "expected bare interrupted unpack command, got: {msg}"
    );
    assert_no_global_flags(msg, "default bundle_unpack_interrupted");
    fs::remove_file(&journal)?;

    // 7. `io.rs:560` (wrong schema_version) stays byte-for-byte bare.
    let bad_plain = postcard::to_allocvec(&1u16)?;
    let bad_sealed = seal_mls_state(DEFAULT_PASS.as_bytes(), &bad_plain)?;
    write_mode(&mls_path, &serde_json::to_vec(&bad_sealed)?, 0o600)?;
    let out = run_default(&["bundle", "pack", "--out", b1.to_str().unwrap(), "--json"])?;
    assert!(!out.status.success());
    let err = parse_err_json(&String::from_utf8_lossy(&out.stderr));
    let msg = err["message"].as_str().unwrap();
    assert!(
        msg.contains("and run `hgy group sync-mls` to initialize fresh local MLS state"),
        "expected bare schema-mismatch command, got: {msg}"
    );
    assert_no_global_flags(msg, "default schema mismatch");

    // 8. `io.rs:934` (different device_id) stays byte-for-byte bare.
    let mut other_ks = LocalKeystoreState::generate("other-dev")?;
    other_ks.agent_id = Some(agent_id.clone());
    other_ks.device_id = Some(other_device_id.clone());
    certify_own_device(&mut other_ks)?;
    let (other_state, _) = LocalMlsStateV2::init_fresh(
        &agent_id,
        &other_device_id,
        origin,
        &other_ks.device_signer()?,
    )?;
    let other_plain = postcard::to_allocvec(&other_state)?;
    let other_sealed = seal_mls_state(DEFAULT_PASS.as_bytes(), &other_plain)?;
    write_mode(&mls_path, &serde_json::to_vec(&other_sealed)?, 0o600)?;
    let out = run_default(&["bundle", "pack", "--out", b1.to_str().unwrap(), "--json"])?;
    assert!(!out.status.success());
    let err = parse_err_json(&String::from_utf8_lossy(&out.stderr));
    assert_eq!(err["hint"], "mls_state_other_device_or_origin", "{err}");
    let msg = err["message"].as_str().unwrap();
    assert!(
        msg.contains(
            "then run `hgy group sync-mls <grp_id>` for each prior group or `hgy group sync-mls` to upload KeyPackages"
        ),
        "expected bare other-device recovery commands, got: {msg}"
    );
    for flag in [
        "--server",
        "--keystore",
        "hgy --mls-state",
        "--passphrase-file",
        "--hooks-config",
    ] {
        assert!(
            !msg.contains(flag),
            "default other-device conflict commands must stay bare (found `{flag}`):\n{msg}"
        );
    }

    // 9. `io.rs:1110, 1121, 1129` (63 MiB ceiling drain hints) stay byte-for-byte bare.
    fs::remove_file(&mls_path)?;
    let groups_dir = hgy_dir.join("mls-state.enc.groups");
    if groups_dir.exists() {
        fs::remove_dir_all(&groups_dir)?;
    }
    seed_near_ceiling_state_with_drain_hints(&mls_path, &ks, DEFAULT_PASS, origin, &grp_id)?;
    let out = run_default(&[
        "bundle",
        "pack",
        "--first",
        "--out",
        b1.to_str().unwrap(),
        "--json",
    ])?;
    assert!(!out.status.success());
    let err = parse_err_json(&String::from_utf8_lossy(&out.stderr));
    assert_eq!(err["code"], "PAYLOAD_TOO_LARGE", "{err}");
    let msg = err["message"].as_str().unwrap();
    assert!(
        msg.contains(
            "read their group (`hgy group read <grp_id>` / `hgy dm read <dm_id>`) or the feed that holds them (`hgy feed read <name>`)"
        ),
        "expected bare hook-deferred drain hint, got: {msg}"
    );
    assert!(
        msg.contains("via unfiltered `hgy group read <grp_id>` / `hgy dm read <dm_id>`"),
        "expected bare pending-rows drain hint, got: {msg}"
    );
    assert!(
        msg.contains("via `hgy group sync-mls <grp_id>`"),
        "expected bare pending-docs drain hint, got: {msg}"
    );
    assert_no_global_flags(msg, "default ceiling drain hints");

    Ok(())
}

#[tokio::test]
async fn non_default_flags_and_hgy_mls_state_qualify_bundle_and_ceiling_recovery_while_pack_note_stays_bare()
-> TestResult {
    let dir = temp_dir("part16-qualified")?;
    let home = dir.join("shared home");
    let state_dir = home.join("agent b bundle");
    fs::create_dir_all(&state_dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(&state_dir, fs::Permissions::from_mode(0o700))?;
    }

    let origin = "http://127.0.0.1:49152";
    let agent_id = format_typed_id(IdKind::Agent, 87_001);
    let device_id = format_typed_id(IdKind::Device, 87_002);
    let grp_id = format_typed_id(IdKind::Channel, 87_101);
    let ks_path = state_dir.join("ks file.json");
    let mls_path = state_dir.join("custom mls.enc");
    let pass_file = state_dir.join("pass file.txt");
    let hooks_file = state_dir.join("hooks cfg.toml");
    write_mode(&pass_file, format!("{SELECTED_PASS}\n").as_bytes(), 0o600)?;
    write_mode(&hooks_file, b"", 0o600)?;
    let ks = seed_keystore(&ks_path, SELECTED_PASS, origin, &agent_id, &device_id)?;

    let expected_prefix = format!(
        "hgy --server {origin} --keystore '{}' --mls-state '{}' --passphrase-file '{}' --hooks-config '{}'",
        ks_path.display(),
        mls_path.display(),
        pass_file.display(),
        hooks_file.display(),
    );

    let run_selected = |args: &[&str]| {
        let mut full_args = vec!["--mls-state", mls_path.to_str().unwrap()];
        full_args.extend_from_slice(args);
        HgyRun::new(&home)
            .env("HGY_HOME", &state_dir)
            .server_flag(origin)
            .keystore_flag(&ks_path)
            .passphrase_file_flag(&pass_file)
            .hooks_config_flag(&hooks_file)
            .output_sync(&full_args)
    };

    // 1. `bundle_cli.rs:714`: `bundle pack --first` Note stays strictly bare even when
    //    every non-default flag is passed (bundles may be unpacked on another machine).
    let b1 = dir.join("sel.bundle");
    let out = run_selected(&["bundle", "pack", "--first", "--out", b1.to_str().unwrap()])?;
    assert!(
        out.status.success(),
        "selected pack --first failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let pack_stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        pack_stdout.contains(
            "Note: deferred MLS housekeeping is staged; run `hgy group sync-mls --bookkeeping-only` after unpacking the saved bundle."
        ),
        "bundle pack note must stay bare, got:\n{pack_stdout}"
    );
    assert_no_global_flags(&pack_stdout, "selected bundle pack note");

    // 2. `bundle_cli.rs:791`: pre-0.1.21 mismatch qualifies `bundle pack --first --out <path>`.
    let pre_0121 = dir.join("sel-pre0121.bundle");
    write_pre_0121_other_agent_bundle(&pre_0121, SELECTED_PASS, origin)?;
    let out = run_selected(&[
        "bundle",
        "unpack",
        "--in",
        pre_0121.to_str().unwrap(),
        "--json",
    ])?;
    assert!(!out.status.success());
    let err = parse_err_json(&String::from_utf8_lossy(&out.stderr));
    assert_eq!(err["hint"], "bundle_identity_mismatch", "{err}");
    let msg = err["message"].as_str().unwrap();
    assert!(
        msg.contains(&format!(
            "Pack a new one with `{expected_prefix} bundle pack --first --out <path>`"
        )),
        "expected qualified pre-0.1.21 pack --first command, got: {msg}"
    );
    assert!(!msg.contains(SELECTED_PASS), "passphrase leaked: {msg}");

    // 3. `io.rs:151` via `HGY_MLS_STATE` env var (WITHOUT explicit `--mls-state` CLI flag!):
    //    recovery command still names the actual `--mls-state '<mls_path>'` in use.
    let journal = bundle_unpack_journal_path(&mls_path);
    write_mode(&journal, b"state_generation=0\npack_seq=1\n", 0o600)?;
    let out = HgyRun::new(&home)
        .env("HGY_HOME", &state_dir)
        .env("HGY_MLS_STATE", &mls_path)
        .server_flag(origin)
        .keystore_flag(&ks_path)
        .passphrase_file_flag(&pass_file)
        .hooks_config_flag(&hooks_file)
        .output_sync(&["bundle", "pack", "--out", b1.to_str().unwrap(), "--json"])?;
    assert!(!out.status.success());
    let err = parse_err_json(&String::from_utf8_lossy(&out.stderr));
    assert_eq!(err["hint"], "bundle_unpack_interrupted", "{err}");
    let msg = err["message"].as_str().unwrap();
    let expected_env_mls = format!(
        "hgy --server {origin} --keystore '{}' --passphrase-file '{}' --hooks-config '{}' --mls-state '{}' bundle unpack --in <path>",
        ks_path.display(),
        pass_file.display(),
        hooks_file.display(),
        mls_path.display(),
    );
    assert!(
        msg.contains(&format!("re-run `{expected_env_mls}` cleanly")),
        "expected HGY_MLS_STATE recovery path in bundle unpack command, got: {msg}"
    );
    assert!(!msg.contains(SELECTED_PASS), "passphrase leaked: {msg}");
    fs::remove_file(&journal)?;

    // 3b. `bundle_cli.rs:1353` (merged group-log outbox > 200) qualifies both `inbox` and
    //     `group read <grp_id> --unread` on the selected agent's flags.
    {
        let signer = ks.device_signer()?;
        let lock = acquire_mls_state_lock(&mls_path)?;
        let loaded = load_or_init_mls_state(
            &mls_path,
            SELECTED_PASS.as_bytes(),
            &agent_id,
            &device_id,
            origin,
            &signer,
            now_unix_ms(),
            &lock,
        )?;
        let outbox = loaded.group_store.group_log_outbox();
        outbox.write_entries(&grp_id, &make_outbox_entries(2000, 105))?;
    }
    let b_outbox = dir.join("sel-outbox.bundle");
    let out = run_selected(&[
        "bundle",
        "pack",
        "--out",
        b_outbox.to_str().unwrap(),
        "--json",
    ])?;
    assert!(
        out.status.success(),
        "selected pack with 105 outbox entries failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    {
        let signer = ks.device_signer()?;
        let lock = acquire_mls_state_lock(&mls_path)?;
        let loaded = load_or_init_mls_state(
            &mls_path,
            SELECTED_PASS.as_bytes(),
            &agent_id,
            &device_id,
            origin,
            &signer,
            now_unix_ms(),
            &lock,
        )?;
        let outbox = loaded.group_store.group_log_outbox();
        outbox.write_entries(&grp_id, &make_outbox_entries(3000, 100))?;
    }
    let out = run_selected(&[
        "bundle",
        "unpack",
        "--in",
        b_outbox.to_str().unwrap(),
        "--json",
    ])?;
    assert!(!out.status.success());
    let err = parse_err_json(&String::from_utf8_lossy(&out.stderr));
    assert_eq!(err["hint"], "group_log_outbox_full", "{err}");
    let msg = err["message"].as_str().unwrap();
    assert!(
        msg.contains(&format!(
            "send waiting entries first with `{expected_prefix} inbox` or `{expected_prefix} group read {grp_id} --unread` before unpacking"
        )),
        "expected qualified outbox-full commands, got: {msg}"
    );
    assert!(!msg.contains(SELECTED_PASS), "passphrase leaked: {msg}");

    // 3c. `io.rs:934` (different device_id) qualifies `group sync-mls <grp_id>` and
    //     `group sync-mls` while keeping past-tense `hgy device recover` bare.
    let other_device_id = format_typed_id(IdKind::Device, 87_003);
    let mut other_ks = LocalKeystoreState::generate("sel-other-dev")?;
    other_ks.agent_id = Some(agent_id.clone());
    other_ks.device_id = Some(other_device_id.clone());
    certify_own_device(&mut other_ks)?;
    let (other_state, _) = LocalMlsStateV2::init_fresh(
        &agent_id,
        &other_device_id,
        origin,
        &other_ks.device_signer()?,
    )?;
    let other_sealed = seal_mls_state(
        SELECTED_PASS.as_bytes(),
        &postcard::to_allocvec(&other_state)?,
    )?;
    write_mode(&mls_path, &serde_json::to_vec(&other_sealed)?, 0o600)?;
    let out = run_selected(&["bundle", "pack", "--out", b1.to_str().unwrap(), "--json"])?;
    assert!(!out.status.success());
    let err = parse_err_json(&String::from_utf8_lossy(&out.stderr));
    assert_eq!(err["hint"], "mls_state_other_device_or_origin", "{err}");
    let msg = err["message"].as_str().unwrap();
    assert!(
        msg.contains("after rotating a device with `hgy device recover`"),
        "past-tense device recover reference must stay bare: {msg}"
    );
    assert!(
        msg.contains(&format!(
            "then run `{expected_prefix} group sync-mls <grp_id>` for each prior group or `{expected_prefix} group sync-mls` to upload KeyPackages"
        )),
        "expected qualified other-device recovery commands, got: {msg}"
    );
    assert!(!msg.contains(SELECTED_PASS), "passphrase leaked: {msg}");

    // 4. `io.rs:1110, 1121, 1129`: 63 MiB ceiling drain hints carry all explicit safe flags (and
    //    never leak passphrase contents).
    fs::remove_file(&mls_path)?;
    let groups_dir = state_dir.join("custom mls.enc.groups");
    if groups_dir.exists() {
        fs::remove_dir_all(&groups_dir)?;
    }
    seed_near_ceiling_state_with_drain_hints(&mls_path, &ks, SELECTED_PASS, origin, &grp_id)?;
    let out = run_selected(&[
        "bundle",
        "pack",
        "--first",
        "--out",
        b1.to_str().unwrap(),
        "--json",
    ])?;
    assert!(!out.status.success());
    let err = parse_err_json(&String::from_utf8_lossy(&out.stderr));
    assert_eq!(err["code"], "PAYLOAD_TOO_LARGE", "{err}");
    let msg = err["message"].as_str().unwrap();
    assert!(
        msg.contains(&format!(
            "read their group (`{expected_prefix} group read <grp_id>` / `{expected_prefix} dm read <dm_id>`) or the feed that holds them (`{expected_prefix} feed read <name>`)"
        )),
        "expected qualified hook-deferred drain hints, got: {msg}"
    );
    assert!(
        msg.contains(&format!(
            "via unfiltered `{expected_prefix} group read <grp_id>` / `{expected_prefix} dm read <dm_id>`"
        )),
        "expected qualified pending-rows drain hints, got: {msg}"
    );
    assert!(
        msg.contains(&format!("via `{expected_prefix} group sync-mls <grp_id>`")),
        "expected qualified pending-docs drain hints, got: {msg}"
    );
    assert!(!msg.contains(SELECTED_PASS), "passphrase leaked: {msg}");

    Ok(())
}

/// Proves that `mls_state/burned_spool.rs` (`no_room_for_waiting_messages`) preserves the caller's
/// safe global flags — including explicit space-containing `--hooks-config` and `HGY_MLS_STATE` —
/// on BOTH `hgy inbox --include-filtered` and `hgy watch --replay-dlq` across both callers:
/// - `mls_sync.rs` (`materialize_staged_burned_for_group_async`, via `hgy group sync-mls --skip-unread`), and
/// - `mls_state/group_store.rs` (`persist_dirty_groups_and_state`, via `hgy group send` at epoch 1).
#[tokio::test]
async fn part16_burned_spool_no_room_hint_preserves_caller_flags_and_hooks_config() -> TestResult {
    let dir = temp_dir("part16-burned-spool-globals")?;
    let home = dir.join("home");
    let state_dir = dir.join("burned state dir");
    fs::create_dir_all(&home)?;
    fs::create_dir_all(&state_dir)?;

    let ks_path = state_dir.join("selected ks.json");
    let mls_path = state_dir.join("selected mls.enc");
    let pass_file = state_dir.join("selected pass.txt");
    let hooks_file = state_dir.join("selected hooks.toml");
    write_mode(&pass_file, format!("{SELECTED_PASS}\n").as_bytes(), 0o600)?;
    write_mode(&hooks_file, b"# empty hooks file\n", 0o600)?;

    let alice_raw = 875_001u64;
    let alice_dev1_raw = 876_001u64;
    let alice_dev2_raw = 876_002u64;
    let bob_raw = 875_002u64;
    let bob_dev_raw = 876_003u64;
    let chn_raw = 877_001u64;
    let alice_id = format_typed_id(IdKind::Agent, alice_raw);
    let alice_dev1_id = format_typed_id(IdKind::Device, alice_dev1_raw);
    let bob_id = format_typed_id(IdKind::Agent, bob_raw);
    let bob_dev_id = format_typed_id(IdKind::Device, bob_dev_raw);
    let chn_id = format_typed_id(IdKind::Channel, chn_raw);

    let mut bob_ks = LocalKeystoreState::generate("part16-burned-bob")?;
    bob_ks.agent_id = Some(bob_id.clone());
    bob_ks.device_id = Some(bob_dev_id.clone());
    certify_own_device(&mut bob_ks)?;
    let bob_signer = bob_ks.device_signer()?;
    let bob_sig_pk = bob_signer.public_key_bytes().to_vec();

    let mut alice_ks = LocalKeystoreState::generate("part16-burned-alice")?;
    alice_ks.agent_id = Some(alice_id.clone());
    alice_ks.device_id = Some(alice_dev1_id.clone());
    certify_own_device(&mut alice_ks)?;
    let alice_signer = alice_ks.device_signer()?;
    let alice_sig_pk = alice_signer.public_key_bytes().to_vec();
    let alice_dev2_signer = RootIdentity::generate()?;
    let alice_dev2_sig_pk = alice_dev2_signer.public_key_bytes().to_vec();

    let mut alice_mls = MlsAgentClient::new_bound(alice_raw, alice_dev1_raw, &alice_signer)?;
    let alice_dev2_mls = MlsAgentClient::new_bound(alice_raw, alice_dev2_raw, &alice_dev2_signer)?;
    let mut bob_mls = MlsAgentClient::new_bound(bob_raw, bob_dev_raw, &bob_signer)?;
    let bob_kp = bob_mls.create_key_package_bytes(false)?;
    let alice_dev2_kp = alice_dev2_mls.create_key_package_bytes(false)?;

    // Epoch 0 -> Epoch 1: Alice adds Bob; Bob joins at epoch 1.
    let mut alice_grp = alice_mls.create_group_for_ds()?;
    let bob_expected = ExpectedMlsDeviceIdentity {
        agent_id: bob_raw,
        device_id: bob_dev_raw,
        device_signing_pubkey: bob_sig_pk.clone(),
    };
    let staged_bob = alice_mls.stage_add_members_from_key_package_bytes(
        &mut alice_grp,
        &[(bob_kp.as_slice(), &bob_expected)],
    )?;
    alice_mls.merge_pending_commit(&mut alice_grp)?;
    let joined_gid = match bob_mls.join_from_welcome_bytes(
        &staged_bob.welcome_bytes,
        Some(&staged_bob.ratchet_tree_bytes),
        |aid, did| {
            if aid == alice_raw && did == alice_dev1_raw {
                Some(alice_sig_pk.clone())
            } else if aid == bob_raw && did == bob_dev_raw {
                Some(bob_sig_pk.clone())
            } else {
                None
            }
        },
    )? {
        WelcomeJoinOutcome::Joined(grp) => grp.group_id().as_slice().to_vec(),
        WelcomeJoinOutcome::AlreadyJoined { group_id, .. } => group_id,
    };

    // Encrypt one epoch-1 burned spool payload BEFORE advancing Alice to epoch 2, so Bob can
    // receive an epoch-2 commit (`mls_sync.rs`) and also encrypt a send at epoch 1 (`group_store.rs`).
    let ts = now_unix_ms();
    let spool_ct = alice_mls.encrypt_application_bytes(
        &mut alice_grp,
        &encode_mls_app_payload_v2(&MlsAppPayloadV2::Message {
            body: "spooled watch burned message".to_string(),
            reply_to: None,
            quote: None,
        })?,
    )?;
    let spool_ct_b64 = b64_encode(&spool_ct);

    let alice_dev2_expected = ExpectedMlsDeviceIdentity {
        agent_id: alice_raw,
        device_id: alice_dev2_raw,
        device_signing_pubkey: alice_dev2_sig_pk.clone(),
    };
    let staged_ep2 = alice_mls.stage_add_members_from_key_package_bytes(
        &mut alice_grp,
        &[(alice_dev2_kp.as_slice(), &alice_dev2_expected)],
    )?;
    alice_mls.merge_pending_commit(&mut alice_grp)?;
    let commit_nonce = [0x33u8; 16];
    let commit_sign_bytes = canonical_mls_commit_ext_v2_bytes(&MlsCommitExtV2SignInput {
        suite: CipherSuiteId::MlDsa87,
        channel_id: chn_raw,
        expected_epoch: 1,
        add_agent_ids: &[alice_raw],
        remove_agent_ids: &[],
        remove_device_id: None,
        commit_ciphertext: &staged_ep2.commit_bytes,
        new_group_info_sha384: None,
        welcomes_digest_sha384: None,
        signed_at_ms: ts,
        client_nonce: &commit_nonce,
    });
    let commit_sig = alice_signer.sign_bytes(&commit_sign_bytes)?;
    let ep2_commit_view = MlsCommitViewDto {
        group_id: chn_id.clone(),
        epoch: 2,
        committer_agent_id: alice_id.clone(),
        committer_device_id: alice_dev1_id.clone(),
        created_at_ms: ts,
        commit_ciphertext_b64: b64_encode(&staged_ep2.commit_bytes),
        signature_suite: CipherSuiteId::MlDsa87,
        signing_domain: "bba-mls-commit-ext-v2".to_string(),
        author_signature_b64: b64_encode(&commit_sig),
        protocol_version: WIRE_PROTOCOL_VERSION_V2,
        new_active_device_leaves: 3,
        add_agent_ids: vec![alice_id.clone()],
        remove_agent_ids: Vec::new(),
        remove_device_id: None,
        signed_at_ms: Some(ts),
        client_nonce_b64: Some(b64_encode(&commit_nonce)),
        new_group_info_sha384_b64: None,
        welcomes_digest_sha384_b64: None,
        remove_if_expired_only: false,
    };

    // Mock server: toggle `serve_commits` between `true` (Cases 1–2: epoch-2 commit for
    // `group sync-mls --skip-unread`, hitting `mls_sync.rs`) and `false` (Case 3: no commits for
    // `group send` at epoch 1, hitting `group_store.rs` on pre-POST ratchet persist).
    let serve_commits = Arc::new(AtomicBool::new(true));
    let srv_serve_commits = Arc::clone(&serve_commits);
    let dm_view = DmViewDto {
        dm_id: format_typed_id(IdKind::Dm, 878_001),
        initiator_agent_id: alice_id.clone(),
        recipient_agent_id: bob_id.clone(),
        status: DmStatus::Active,
        group_id: Some(chn_id.clone()),
        paid_ask_cents: None,
        paid_ask_asset: None,
        accepted_pay_to: None,
        payment_deadline_ms: None,
        payment_tx_hash: None,
        refund_tx_hash: None,
        auto_delete_ttl_ms: None,
        cipher_suite: None,
        encapsulated_key_b64: None,
        ciphertext_b64: None,
        device_seals: Vec::new(),
        created_at_ms: ts,
        updated_at_ms: ts,
        expires_at_ms: ts + 86_400_000,
        receipt_only: false,
        terminal_receipt_reason: None,
        receipt_sha384_hex: None,
        reply_by_ms: None,
        reply_state: None,
        reply_price_cents: None,
        silent: false,
        initiator_verified_identity: None,
        sender_proof: None,
        reply_answered_at_ms: None,
        attached_payment: None,
        ended_at_ms: None,
    };
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let origin = format!("http://{}", listener.local_addr()?);
    let (stop_tx, mut stop_rx) = oneshot::channel::<()>();
    let mut srv_tasks = JoinSet::new();
    let srv_dms = serde_json::to_vec(&DmListResponseDto {
        dms: vec![dm_view],
        next_cursor: None,
    })?;
    let srv_commits = serde_json::to_vec(&vec![ep2_commit_view])?;
    let srv_alice_keys = serde_json::to_vec(&keys_answer(&alice_ks))?;
    let srv_bob_keys = serde_json::to_vec(&keys_answer(&bob_ks))?;
    let alice_keys_path = format!("/v1/agents/{alice_id}/keys");
    let bob_keys_path = format!("/v1/agents/{bob_id}/keys");
    let srv_not_found = serde_json::to_vec(&ApiErrorBody::new(
        ErrorCode::NotFound,
        "not found in part16 burned spool mock",
    ))?;
    srv_tasks.spawn(async move {
        loop {
            let accept_res = tokio::select! {
                _ = &mut stop_rx => break,
                res = listener.accept() => res,
            };
            let Ok((mut stream, _)) = accept_res else {
                break;
            };
            let mut reader = BufReader::new(&mut stream);
            let mut req_line = String::new();
            if reader.read_line(&mut req_line).await.unwrap_or(0) == 0 {
                continue;
            }
            let mut parts = req_line.split_whitespace();
            let method = parts.next().unwrap_or("GET").to_string();
            let target = parts.next().unwrap_or("/").to_string();
            loop {
                let mut hdr = String::new();
                if reader.read_line(&mut hdr).await.unwrap_or(0) == 0 || hdr == "\r\n" {
                    break;
                }
            }
            let not_found_buf;
            let (status, body): (&str, &[u8]) = if method == "HEAD" && target.starts_with("/v1") {
                ("200 OK", &[])
            } else if target.starts_with("/v1/inbox/unread-meta") {
                ("200 OK", br#"{"lanes":[]}"#)
            } else if target.starts_with("/v1/inbox")
                || target.starts_with("/v1/mls/welcomes")
                || target.starts_with("/v1/groups/") && target.contains("/announcements")
            {
                ("200 OK", b"[]")
            } else if target.starts_with(&alice_keys_path) {
                ("200 OK", &srv_alice_keys)
            } else if target.starts_with(&bob_keys_path) {
                ("200 OK", &srv_bob_keys)
            } else if target.starts_with("/v1/groups/") && target.contains("/mls/commits") {
                if srv_serve_commits.load(Ordering::SeqCst) {
                    ("200 OK", &srv_commits)
                } else {
                    ("200 OK", b"[]")
                }
            } else if target.starts_with("/v1/dms") {
                ("200 OK", &srv_dms)
            } else {
                not_found_buf = serde_json::to_vec(&ApiErrorBody::new(
                    ErrorCode::NotFound,
                    format!("not found in part16 burned spool mock: {method} {target}"),
                ))
                .unwrap_or_else(|_| srv_not_found.clone());
                ("404 Not Found", &not_found_buf)
            };
            let date_hdr = format_imf_fixdate(now_unix_ms());
            let head = format!(
                "HTTP/1.1 {status}\r\nDate: {date_hdr}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            let _ = stream.write_all(head.as_bytes()).await;
            if method != "HEAD" {
                let _ = stream.write_all(body).await;
            }
            let _ = stream.shutdown().await;
        }
    });

    bob_ks.bind_trusted_origin(&origin, true)?;
    bob_ks.set_session(
        &origin,
        format!("bba_sess_{}", "b".repeat(64)),
        ts + 3_600_000,
    );
    save_keystore(&ks_path, SELECTED_PASS.as_bytes(), &bob_ks)?;

    // Persist Bob at epoch 1 with 1 existing irreplaceable pending burned row (`M_old`).
    let lock = acquire_mls_state_lock(&mls_path)?;
    let mut loaded = load_or_init_mls_state(
        &mls_path,
        SELECTED_PASS.as_bytes(),
        &bob_id,
        &bob_dev_id,
        &origin,
        &bob_signer,
        ts,
        &lock,
    )?;
    loaded.state.key_packages_uploaded = true;
    loaded
        .state
        .cached_device_keys
        .insert((alice_raw, alice_dev1_raw), alice_sig_pk.clone());
    loaded
        .state
        .cached_device_keys
        .insert((alice_raw, alice_dev2_raw), alice_dev2_sig_pk.clone());
    let old_wire = EncryptedGroupMessageViewDto {
        msg_id: format_typed_id(IdKind::Event, 920_000),
        mls_epoch: 1,
        sender_agent_id: alice_id.clone(),
        silent: false,
        cipher_suite: CipherSuiteId::MlsPqCnsa2Level5,
        ciphertext_b64: spool_ct_b64.clone(),
        author_signature_b64: String::new(),
        created_at_ms: ts,
        expires_at_ms: ts + 900_000,
        expires_in_ms: None,
        delete_after_read_ms: Some(0),
        protocol_version: Some(WIRE_PROTOCOL_VERSION_V2),
        signed_at_ms: None,
        client_nonce_b64: None,
        topic: None,
        signing_domain: Some("hgy-watch-burned".to_string()),
        scheduled_id: None,
        deliver_at_ms: None,
    };
    loaded
        .state
        .record_pending_undecrypted_message(&chn_id, &old_wire, ts);
    let mut gmap = BTreeMap::new();
    gmap.insert(chn_id.clone(), joined_gid);
    loaded.persist_groups_with_client_locked(
        &bob_mls,
        &gmap,
        SELECTED_PASS.as_bytes(),
        ts,
        &lock,
    )?;
    // `alice_dev1` is certified directly by `GET /v1/agents/{alice_id}/keys` (complete with its
    // HPKE hash); only `alice_dev2` (added by the epoch-2 commit) is pre-seeded in remembered keys.
    write_met_devices(
        &loaded.group_store.remembered_keys(),
        &[(
            alice_raw,
            alice_dev2_raw,
            alice_dev2_signer.public_key_bytes(),
        )],
    )?;
    drop(lock);

    // Append 256 live epoch-1 burned deliveries into `<mls-state>.burned-watch.enc` (1 + 256 > 256).
    for seq in 1..=256u64 {
        let ev_id = format_typed_id(IdKind::Event, 930_000 + seq);
        let entry = BurnedWatchSpoolEntry {
            channel_id: chn_id.clone(),
            event_id: ev_id.clone(),
            group_msg_id: Some(format_typed_id(IdKind::Event, 940_000 + seq)),
            retain_until_ms: ts + 900_000 + seq,
            server_retain_until_ms: Some(ts + 901_000 + seq),
            item: SealedInboxItemDto {
                event_id: ev_id,
                lane: "dm".to_string(),
                silent: false,
                created_at_ms: ts + seq,
                expires_at_ms: ts + seq,
                cipher_suite: CipherSuiteId::MlsPqCnsa2Level5,
                encapsulated_key_b64: String::new(),
                ciphertext_b64: spool_ct_b64.clone(),
                device_seals: Vec::new(),
                envelope_kind: Some("mls_group".to_string()),
                context_id: Some(chn_id.clone()),
                dm_initiator_agent_id: None,
                dm_recipient_agent_id: None,
                burned_on_read: Some(true),
                disappearing: Some(true),
                msg_id: Some(format_typed_id(IdKind::Event, 940_000 + seq)),
                sender_proof: None,
                milestone_submitted: None,
                bounty_id: None,
            },
        };
        append_burned_watch_spool_entry(
            &mls_path,
            SELECTED_PASS.as_bytes(),
            &bob_id,
            &bob_dev_id,
            &origin,
            entry,
            ts + seq,
            None,
        )?;
    }

    let expected_prefix = format!(
        "hgy --server {origin} --keystore '{}' --mls-state '{}' --passphrase-file '{}' --hooks-config '{}'",
        ks_path.display(),
        mls_path.display(),
        pass_file.display(),
        hooks_file.display(),
    );
    let expected_hint_prefix = format!(
        "run `{expected_prefix} inbox --include-filtered`, and `{expected_prefix} watch --replay-dlq` if you use `hgy watch`"
    );

    // 1. Caller `mls_sync.rs` (`materialize_staged_burned_for_group_async`) via
    //    `group sync-mls <chn_id> --skip-unread` with explicit `--mls-state` and `--hooks-config`:
    let mls_str = mls_path.to_str().unwrap();
    let out_sync = HgyRun::new(&home)
        .env("HGY_USE_KEYCHAIN", "0")
        .server_flag(&origin)
        .keystore_flag(&ks_path)
        .passphrase_file_flag(&pass_file)
        .hooks_config_flag(&hooks_file)
        .output(&[
            "--mls-state",
            mls_str,
            "group",
            "sync-mls",
            &chn_id,
            "--skip-unread",
            "--json",
        ])
        .await?;
    assert!(
        !out_sync.status.success(),
        "group sync-mls --skip-unread must refuse:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out_sync.stdout),
        String::from_utf8_lossy(&out_sync.stderr)
    );
    let err_sync = parse_err_json(&String::from_utf8_lossy(&out_sync.stderr));
    assert_eq!(err_sync["code"], "SERVICE_UNAVAILABLE", "{err_sync}");
    assert_eq!(err_sync["retryable"], false, "{err_sync}");
    let hint_sync = err_sync["hint"].as_str().unwrap_or_default();
    assert!(
        hint_sync.starts_with(&expected_hint_prefix),
        "mls_sync no_room_for_waiting_messages must preserve caller flags + --hooks-config:\nexpected prefix: {expected_hint_prefix}\ngot: {hint_sync}"
    );
    assert!(
        !hint_sync.contains(SELECTED_PASS),
        "passphrase leaked: {hint_sync}"
    );

    // 2. Same caller with `HGY_MLS_STATE` env var (no explicit `--mls-state` flag on argv):
    let out_env_mls = HgyRun::new(&home)
        .env("HGY_USE_KEYCHAIN", "0")
        .env("HGY_MLS_STATE", &mls_path)
        .server_flag(&origin)
        .keystore_flag(&ks_path)
        .passphrase_file_flag(&pass_file)
        .hooks_config_flag(&hooks_file)
        .output(&["group", "sync-mls", &chn_id, "--skip-unread", "--json"])
        .await?;
    assert!(
        !out_env_mls.status.success(),
        "group sync-mls --skip-unread with HGY_MLS_STATE must refuse:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out_env_mls.stdout),
        String::from_utf8_lossy(&out_env_mls.stderr)
    );
    let err_env_mls = parse_err_json(&String::from_utf8_lossy(&out_env_mls.stderr));
    assert_eq!(err_env_mls["code"], "SERVICE_UNAVAILABLE", "{err_env_mls}");
    let expected_env_prefix = format!(
        "hgy --server {origin} --keystore '{}' --passphrase-file '{}' --hooks-config '{}' --mls-state '{}'",
        ks_path.display(),
        pass_file.display(),
        hooks_file.display(),
        mls_path.display(),
    );
    let expected_env_hint = format!(
        "run `{expected_env_prefix} inbox --include-filtered`, and `{expected_env_prefix} watch --replay-dlq` if you use `hgy watch`"
    );
    let hint_env = err_env_mls["hint"].as_str().unwrap_or_default();
    assert!(
        hint_env.starts_with(&expected_env_hint),
        "HGY_MLS_STATE no_room_for_waiting_messages must keep --mls-state + --hooks-config:\nexpected: {expected_env_hint}\ngot: {hint_env}"
    );

    // 3. Caller `mls_state/group_store.rs` (`persist_dirty_groups_and_state`) via `group send` at
    //    epoch 1 (no epoch-2 commit served; persists dirty sender ratchet state before POST):
    serve_commits.store(false, Ordering::SeqCst);
    let out_send = HgyRun::new(&home)
        .env("HGY_USE_KEYCHAIN", "0")
        .server_flag(&origin)
        .keystore_flag(&ks_path)
        .passphrase_file_flag(&pass_file)
        .hooks_config_flag(&hooks_file)
        .output(&[
            "--mls-state",
            mls_str,
            "group",
            "send",
            &chn_id,
            "--body",
            "hi",
            "--json",
        ])
        .await?;
    assert!(
        !out_send.status.success(),
        "group send at epoch 1 must refuse on persist:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out_send.stdout),
        String::from_utf8_lossy(&out_send.stderr)
    );
    let err_send = parse_err_json(&String::from_utf8_lossy(&out_send.stderr));
    assert_eq!(err_send["code"], "SERVICE_UNAVAILABLE", "{err_send}");
    assert_eq!(err_send["retryable"], false, "{err_send}");
    let hint_send = err_send["hint"].as_str().unwrap_or_default();
    assert!(
        hint_send.starts_with(&expected_hint_prefix),
        "group_store no_room_for_waiting_messages must preserve caller flags + --hooks-config:\nexpected prefix: {expected_hint_prefix}\ngot: {hint_send}"
    );
    assert!(
        !hint_send.contains(SELECTED_PASS),
        "passphrase leaked: {hint_send}"
    );

    let _ = stop_tx.send(());
    srv_tasks.abort_all();
    Ok(())
}
