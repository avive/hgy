//! Stopping the epoch-batch decryption worker mid-epoch loses zero messages — including a
//! burn-after-reading message that the server already deleted on the first fetch:
//! - Cancelling `run_locked_mls_op` mid-epoch after decrypting 2 of 3 messages (1 normal, 1
//!   burn-after-reading, 1 normal) keeps `.bba-mls-state.lock` held until the worker finishes,
//!   writes zero bytes to disk, leaves the interrupted session failed closed across every
//!   follow-up read/decrypt/save, and lets a fresh session read again (with the burned message
//!   absent from the server's page) and recover all 3 messages cleanly.
//! - A worker panic mid-epoch unwinds `.bba-mls-state.lock`, leaves the panicked session failed
//!   closed with zero disk writes, and lets a fresh session recover all 3 messages cleanly.
//! - A Step 1 failed-write (`0o500` unwritable directory) returns an ordinary I/O error that
//!   restores `.bba-mls-state.lock` so `decrypt_epoch_batch_async` still decrypts all 3 messages
//!   in memory without advancing the saved ratchet on disk.

#![cfg(feature = "test-doubles")]
#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    reason = "integration test assertions"
)]

use crate::common::files::{now_unix_ms, temp_dir};
use crate::common::shown_keys::write_met_devices;
use bba_cli::epoch_decrypt_worker_for_test::{
    TestEpochDrainProgress, TestEpochDrainShared, TestMlsSession,
};
use bba_cli::keystore::{LocalKeystoreState, save_keystore};
use bba_cli::mls_state::{
    acquire_mls_state_lock, acquire_mls_state_lock_within, load_or_init_mls_state,
};
use bba_crypto::{ExpectedMlsDeviceIdentity, MlsAgentClient, RootIdentity, WelcomeJoinOutcome};
use bba_proto::{
    CipherSuiteId, DecodedMlsPayloadOutcome, EncryptedGroupMessageViewDto, ErrorCode, IdKind,
    MlsAppPayloadV2, MlsDecodedKind, WIRE_PROTOCOL_VERSION_V2, b64_encode,
    decode_mls_application_payload_tolerant, encode_mls_app_payload_v2, format_typed_id,
    parse_typed_id,
};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;

const MSG1_BODY: &str = "first normal message in epoch";
const MSG2_BURNED_BODY: &str = "secret burn-after-reading message in epoch";
const MSG3_BODY: &str = "third normal message in epoch";

struct EpochFixture {
    dir: PathBuf,
    ks_path: PathBuf,
    mls_path: PathBuf,
    pass: Vec<u8>,
    server_url: String,
    channel_id: String,
    bob_ks: LocalKeystoreState,
    ts: u64,
    wire_msgs: Vec<EncryptedGroupMessageViewDto>,
}

impl Drop for EpochFixture {
    fn drop(&mut self) {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let _ = fs::set_permissions(&self.dir, fs::Permissions::from_mode(0o700));
            if let Some(parent) = self.mls_path.parent() {
                let _ = fs::set_permissions(parent, fs::Permissions::from_mode(0o700));
            }
        }
        let _ = fs::remove_dir_all(&self.dir);
    }
}

fn build_three_message_epoch_fixture(prefix: &str) -> EpochFixture {
    let dir = temp_dir(prefix).expect("create tempdir");
    let home = dir.join("home");
    fs::create_dir_all(&home).expect("create home dir");
    let ks_path = home.join("keystore.json");
    let mls_path = home.join("mls-state.enc");
    let pass = b"epoch-worker-test-passphrase".to_vec();
    let server_url = "https://hg.example".to_string();
    let ts = now_unix_ms();

    let alice_raw = 911_001u64;
    let alice_dev_raw = 921_001u64;
    let bob_raw = 911_002u64;
    let bob_dev_raw = 921_002u64;
    let chn_raw = 931_001u64;
    let alice_id = format_typed_id(IdKind::Agent, alice_raw);
    let bob_id = format_typed_id(IdKind::Agent, bob_raw);
    let bob_dev_id = format_typed_id(IdKind::Device, bob_dev_raw);
    let channel_id = format_typed_id(IdKind::Channel, chn_raw);

    let mut bob_ks = LocalKeystoreState::generate("bob-epoch-worker").expect("generate keystore");
    bob_ks.agent_id = Some(bob_id.clone());
    crate::common::certified_keystore::certify_own_device(&mut bob_ks).expect("certify bob device");
    bob_ks.device_id = Some(bob_dev_id.clone());
    bob_ks
        .bind_trusted_origin(&server_url, true)
        .expect("bind origin");
    save_keystore(&ks_path, &pass, &bob_ks).expect("save keystore");

    let bob_signer = bob_ks.device_signer().expect("bob device signer");
    let bob_sig_pk = bob_signer.public_key_bytes().to_vec();
    let alice_signer = RootIdentity::generate().expect("alice signer");
    let alice_sig_pk = alice_signer.public_key_bytes().to_vec();

    let mut alice_mls =
        MlsAgentClient::new_bound(alice_raw, alice_dev_raw, &alice_signer).expect("alice mls");
    let mut bob_mls =
        MlsAgentClient::new_bound(bob_raw, bob_dev_raw, &bob_signer).expect("bob mls");
    let bob_kp = bob_mls.create_key_package_bytes(false).expect("bob kp");

    // Epoch 0 -> Epoch 1: Alice adds Bob, Bob joins via Welcome.
    let mut alice_grp = alice_mls.create_group_for_ds().expect("create group");
    let bob_expected = ExpectedMlsDeviceIdentity {
        agent_id: bob_raw,
        device_id: bob_dev_raw,
        device_signing_pubkey: bob_sig_pk.clone(),
    };
    let staged = alice_mls
        .stage_add_members_from_key_package_bytes(
            &mut alice_grp,
            &[(bob_kp.as_slice(), &bob_expected)],
        )
        .expect("stage add bob");
    alice_mls
        .merge_pending_commit(&mut alice_grp)
        .expect("merge add bob");
    let joined_gid = match bob_mls
        .join_from_welcome_bytes(
            &staged.welcome_bytes,
            Some(&staged.ratchet_tree_bytes),
            |aid, did| {
                if aid == alice_raw && did == alice_dev_raw {
                    Some(alice_sig_pk.clone())
                } else if aid == bob_raw && did == bob_dev_raw {
                    Some(bob_sig_pk.clone())
                } else {
                    None
                }
            },
        )
        .expect("bob join welcome")
    {
        WelcomeJoinOutcome::Joined(grp) => grp.group_id().as_slice().to_vec(),
        WelcomeJoinOutcome::AlreadyJoined { group_id, .. } => group_id,
    };

    // Persist Bob's pre-decrypt epoch-1 state on disk.
    let lock = acquire_mls_state_lock(&mls_path).expect("initial lock");
    let mut loaded = load_or_init_mls_state(
        &mls_path,
        &pass,
        &bob_id,
        &bob_dev_id,
        &server_url,
        &bob_signer,
        ts,
        &lock,
    )
    .expect("init bob mls state");
    loaded.state.key_packages_uploaded = true;
    loaded
        .state
        .cached_device_keys
        .insert((alice_raw, alice_dev_raw), alice_sig_pk);
    let mut gmap = BTreeMap::new();
    gmap.insert(channel_id.clone(), joined_gid);
    loaded
        .persist_groups_with_client_locked(&bob_mls, &gmap, &pass, ts, &lock)
        .expect("persist initial bob group");
    write_met_devices(
        &loaded.group_store.remembered_keys(),
        &[(alice_raw, alice_dev_raw, alice_signer.public_key_bytes())],
    )
    .expect("write met devices");
    drop(lock);

    // Alice encrypts 3 messages in epoch 1: normal, burn-after-reading (`dar = Some(0)`), normal.
    let epoch = alice_grp.epoch().as_u64();
    assert_eq!(epoch, 1);
    let specs: [(u64, &str, Option<u64>); 3] = [
        (940_001, MSG1_BODY, None),
        (940_002, MSG2_BURNED_BODY, Some(0)),
        (940_003, MSG3_BODY, None),
    ];
    let mut wire_msgs = Vec::with_capacity(3);
    for (idx, (evt_raw, body, dar_ms)) in specs.into_iter().enumerate() {
        let payload = encode_mls_app_payload_v2(&MlsAppPayloadV2::Message {
            body: body.to_string(),
            reply_to: None,
            quote: None,
        })
        .expect("encode v2 payload");
        let ct = alice_mls
            .encrypt_application_bytes(&mut alice_grp, &payload)
            .expect("encrypt app message");
        wire_msgs.push(EncryptedGroupMessageViewDto {
            msg_id: format_typed_id(IdKind::Event, evt_raw),
            mls_epoch: epoch,
            sender_agent_id: alice_id.clone(),
            silent: false,
            cipher_suite: CipherSuiteId::MlsPqCnsa2Level5,
            ciphertext_b64: b64_encode(&ct),
            author_signature_b64: String::new(),
            created_at_ms: ts + 10 + u64::try_from(idx).unwrap(),
            expires_at_ms: ts + 86_400_000,
            expires_in_ms: None,
            delete_after_read_ms: dar_ms,
            protocol_version: Some(WIRE_PROTOCOL_VERSION_V2),
            signed_at_ms: None,
            client_nonce_b64: None,
            topic: None,
            signing_domain: None,
            scheduled_id: None,
            deliver_at_ms: None,
        });
    }

    EpochFixture {
        dir,
        ks_path,
        mls_path,
        pass,
        server_url,
        channel_id,
        bob_ks,
        ts,
        wire_msgs,
    }
}

fn snapshot_tree_bytes(root: &Path) -> BTreeMap<PathBuf, Vec<u8>> {
    fn walk(base: &Path, cur: &Path, out: &mut BTreeMap<PathBuf, Vec<u8>>) {
        let Ok(rd) = fs::read_dir(cur) else {
            return;
        };
        for entry in rd.flatten() {
            let path = entry.path();
            if path.is_dir() {
                walk(base, &path, out);
            } else if path.is_file()
                && !path
                    .file_name()
                    .is_some_and(|n| n.to_string_lossy().ends_with(".lock"))
            {
                let rel = path.strip_prefix(base).unwrap_or(&path).to_path_buf();
                if let Ok(bytes) = fs::read(&path) {
                    out.insert(rel, bytes);
                }
            }
        }
    }
    let mut out = BTreeMap::new();
    walk(root, root, &mut out);
    out
}

fn decode_body(raw: &[u8]) -> String {
    match decode_mls_application_payload_tolerant(raw).expect("decode v2 payload") {
        DecodedMlsPayloadOutcome::Supported(decoded) => match decoded.payload {
            MlsDecodedKind::Message(msg) => msg.body,
            other => panic!("expected message payload, got {other:?}"),
        },
        other => panic!("expected supported payload, got {other:?}"),
    }
}

async fn open_bob_session(fx: &EpochFixture) -> TestMlsSession {
    TestMlsSession::open_async(
        fx.mls_path.clone(),
        fx.ks_path.clone(),
        &fx.server_url,
        &fx.bob_ks,
        &fx.pass,
    )
    .await
    .expect("open bob session")
}

fn make_shared(
    session: &TestMlsSession,
    fx: &EpochFixture,
    rows: Vec<EncryptedGroupMessageViewDto>,
) -> TestEpochDrainShared {
    TestEpochDrainShared::new(
        rows,
        fx.channel_id.clone(),
        session.self_agent_id().to_string(),
        session.self_device_pubkey().to_vec(),
        session.device_keys_snapshot(),
        fx.ts + 1_000,
        Some(fx.ts + 1_000),
    )
}

/// Re-open Bob's session from disk and simulate the second read where the server only returns
/// `[msg 1, msg 3]` because burn-after-reading `msg 2` was already deleted on the first fetch.
async fn read_again_with_burned_msg_absent_from_server(fx: &EpochFixture) {
    let mut session = open_bob_session(fx).await;
    let group = session
        .load_channel_group_async(&fx.channel_id)
        .await
        .expect("load channel group on retry")
        .expect("group present on retry");

    // Server page omits msg 2 (already burned on first fetch); merge locally retained Step 1 rows
    // in event-ID order, matching `mls_chat.rs`.
    let mut merged: Vec<EncryptedGroupMessageViewDto> =
        vec![fx.wire_msgs[0].clone(), fx.wire_msgs[2].clone()];
    let mut seen_ids: std::collections::HashSet<String> =
        merged.iter().map(|m| m.msg_id.clone()).collect();
    for kept in session
        .state()
        .pending_undecrypted_for_channel_by_local_deadline(&fx.channel_id, fx.ts + 1_000)
    {
        if seen_ids.insert(kept.msg_id.clone()) {
            merged.push(kept);
        }
    }
    merged.sort_by_key(|m| parse_typed_id(IdKind::Event, &m.msg_id).unwrap_or(0));
    assert_eq!(
        merged.len(),
        3,
        "burned msg 2 must be restored from Step 1 mls-state.enc even though absent from server"
    );
    assert_eq!(merged[1].msg_id, fx.wire_msgs[1].msg_id);
    assert_eq!(merged[1].delete_after_read_ms, Some(0));

    let shared = make_shared(&session, fx, merged);
    let mut progress = TestEpochDrainProgress::new(3);
    let group = session
        .decrypt_epoch_batch_async(group, &shared, &mut progress)
        .await
        .expect("recovery decrypt_epoch_batch_async succeeds");
    assert_eq!(group.epoch().as_u64(), 1);
    assert!(progress.mutated());

    let bodies: Vec<String> = progress
        .out()
        .iter()
        .map(|slot| decode_body(&slot.as_ref().expect("message decrypted").0))
        .collect();
    assert_eq!(bodies, vec![MSG1_BODY, MSG2_BURNED_BODY, MSG3_BODY]);

    // Burn-after-reading msg 2 must now hold decrypted plaintext in the kept set prior to Step 4.
    let kept_plain = session.state().kept_decrypted_messages_for_channel(
        &fx.channel_id,
        fx.ts + 1_000,
        Some(fx.ts + 1_000),
    );
    assert_eq!(kept_plain.len(), 1);
    assert_eq!(kept_plain[0].0.msg_id, fx.wire_msgs[1].msg_id);
    assert_eq!(decode_body(&kept_plain[0].1), MSG2_BURNED_BODY);

    // Step 2b + Step 3 persist cleanly after recovery.
    session
        .save_core_only_async(&fx.pass)
        .await
        .expect("Step 2b save_core_only_async succeeds");
    session
        .save_async(&fx.pass)
        .await
        .expect("Step 3 save_async succeeds");
}

async fn assert_interrupted_session_fails_closed(
    session: &mut TestMlsSession,
    fx: &EpochFixture,
    before_files: &BTreeMap<PathBuf, Vec<u8>>,
) {
    let err = session
        .save_core_only_async(&fx.pass)
        .await
        .expect_err("save_core_only_async must fail closed after interrupted worker");
    assert_eq!(err.body.code, ErrorCode::InternalError);

    let err = session
        .save_async(&fx.pass)
        .await
        .expect_err("save_async must fail closed after interrupted worker");
    assert_eq!(err.body.code, ErrorCode::InternalError);

    let err = session
        .load_channel_group_async(&fx.channel_id)
        .await
        .expect_err("load_channel_group_async must fail closed after interrupted worker");
    assert_eq!(err.body.code, ErrorCode::InternalError);

    // Even a short-circuiting empty batch must fail closed on a poisoned/interrupted session.
    let scratch_signer = RootIdentity::generate().expect("scratch signer");
    let mut scratch_mls =
        MlsAgentClient::new_bound(999_001, 999_002, &scratch_signer).expect("scratch mls");
    let dummy_group = scratch_mls.create_group_for_ds().expect("dummy group");
    let empty_shared = make_shared(session, fx, Vec::new());
    let mut empty_progress = TestEpochDrainProgress::new(0);
    let err = session
        .decrypt_epoch_batch_async(dummy_group, &empty_shared, &mut empty_progress)
        .await
        .expect_err("decrypt_epoch_batch_async must fail closed after interrupted worker");
    assert_eq!(err.body.code, ErrorCode::InternalError);

    let after_files = snapshot_tree_bytes(fx.mls_path.parent().expect("home dir"));
    assert_eq!(
        &after_files, before_files,
        "interrupted worker and failed-closed follow-up calls must write zero bytes to disk"
    );
}

#[tokio::test]
async fn cancelled_epoch_worker_mid_batch_loses_no_messages_including_burn_after_reading() {
    let fx = build_three_message_epoch_fixture("epoch-worker-cancel");
    let mut session = open_bob_session(&fx).await;

    // Step 1: persist all 3 fetched ciphertexts (including burn-after-reading msg 2) before
    // decrypting anything.
    for wire in &fx.wire_msgs {
        session
            .state_mut()
            .record_pending_undecrypted_message_with_headroom_at_server_time(
                &fx.channel_id,
                wire,
                fx.ts + 500,
                Some(fx.ts + 500),
                0,
                0,
            );
    }
    session
        .save_core_only_async(&fx.pass)
        .await
        .expect("Step 1 save_core_only_async");
    let disk_after_step1 = snapshot_tree_bytes(fx.mls_path.parent().expect("home dir"));

    let group = session
        .load_channel_group_async(&fx.channel_id)
        .await
        .expect("load group")
        .expect("group exists");
    let first_two = make_shared(&session, &fx, fx.wire_msgs[..2].to_vec());
    let third_only = make_shared(&session, &fx, vec![fx.wire_msgs[2].clone()]);
    let progress = TestEpochDrainProgress::new(2);

    let (mid_epoch_tx, mid_epoch_rx) = tokio::sync::oneshot::channel::<()>();
    let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
    let (done_tx, done_rx) = tokio::sync::oneshot::channel::<()>();

    // Cancel the worker future right after msg 1 (normal) and msg 2 (burn-after-reading) have
    // already been decrypted in memory, BEFORE msg 3 runs or the worker returns.
    {
        let work_fut = session.run_locked_mls_op(
            group,
            progress,
            "decrypt mls epoch batch",
            move |mls, state, grp, prog, _lock| {
                first_two.decrypt_into(mls, state, grp, prog);
                assert!(prog.out()[0].is_some(), "msg 1 decrypted in memory");
                assert!(
                    prog.out()[1].is_some(),
                    "burned msg 2 decrypted in memory before stop"
                );
                let _ = mid_epoch_tx.send(());
                let _ = release_rx.recv();
                let mut prog3 = TestEpochDrainProgress::new(1);
                third_only.decrypt_into(mls, state, grp, &mut prog3);
                let _ = done_tx.send(());
                Ok(())
            },
        );
        tokio::pin!(work_fut);
        tokio::select! {
            _ = &mut work_fut => panic!("worker should still be blocked mid-epoch"),
            res = mid_epoch_rx => res.expect("worker reached mid-epoch pause"),
        }
    }

    // While the cancelled worker is still finishing in memory, `.bba-mls-state.lock` must stay held.
    let contention = acquire_mls_state_lock_within(&fx.mls_path, Duration::from_millis(60));
    assert!(
        contention.is_err(),
        "lock must stay held by the in-flight decrypt worker until it exits"
    );

    release_tx.send(()).expect("release cancelled worker");
    done_rx.await.expect("cancelled worker exited");
    let lock_free =
        acquire_mls_state_lock_within(&fx.mls_path, Duration::from_millis(500)).expect("lock free");
    drop(lock_free);

    assert_interrupted_session_fails_closed(&mut session, &fx, &disk_after_step1).await;
    drop(session);

    // Reopen from disk and read again with burn-after-reading msg 2 already deleted on the server.
    read_again_with_burned_msg_absent_from_server(&fx).await;
}

#[tokio::test]
async fn panicked_epoch_worker_mid_batch_loses_no_messages_including_burn_after_reading() {
    let fx = build_three_message_epoch_fixture("epoch-worker-panic");
    let mut session = open_bob_session(&fx).await;

    for wire in &fx.wire_msgs {
        session
            .state_mut()
            .record_pending_undecrypted_message_with_headroom_at_server_time(
                &fx.channel_id,
                wire,
                fx.ts + 500,
                Some(fx.ts + 500),
                0,
                0,
            );
    }
    session
        .save_core_only_async(&fx.pass)
        .await
        .expect("Step 1 save_core_only_async");
    let disk_after_step1 = snapshot_tree_bytes(fx.mls_path.parent().expect("home dir"));

    let group = session
        .load_channel_group_async(&fx.channel_id)
        .await
        .expect("load group")
        .expect("group exists");
    let first_two = make_shared(&session, &fx, fx.wire_msgs[..2].to_vec());
    let progress = TestEpochDrainProgress::new(2);

    let Err(err) = session
        .run_locked_mls_op(
            group,
            progress,
            "decrypt mls epoch batch",
            move |mls, state, grp, prog, _lock| -> Result<(), _> {
                first_two.decrypt_into(mls, state, grp, prog);
                assert!(prog.out()[0].is_some(), "msg 1 decrypted before panic");
                assert!(
                    prog.out()[1].is_some(),
                    "burned msg 2 decrypted before panic"
                );
                panic!("simulated panic mid-epoch between msg 2 and msg 3");
            },
        )
        .await
    else {
        panic!("panicked worker must return InternalError");
    };
    assert_eq!(err.body.code, ErrorCode::InternalError);

    // Worker unwind must have released `.bba-mls-state.lock`.
    let lock_free =
        acquire_mls_state_lock_within(&fx.mls_path, Duration::from_millis(500)).expect("lock free");
    drop(lock_free);

    assert_interrupted_session_fails_closed(&mut session, &fx, &disk_after_step1).await;
    drop(session);

    // Reopen from disk and read again with burn-after-reading msg 2 already deleted on the server.
    read_again_with_burned_msg_absent_from_server(&fx).await;
}

#[cfg(unix)]
#[tokio::test]
async fn step1_write_failure_restores_lock_so_epoch_worker_decrypts_in_memory_without_disk_writes()
{
    use std::os::unix::fs::PermissionsExt as _;

    let fx = build_three_message_epoch_fixture("epoch-worker-step1-fail");
    let mut session = open_bob_session(&fx).await;
    let home_dir = fx.mls_path.parent().expect("home dir").to_path_buf();
    let disk_before = snapshot_tree_bytes(&home_dir);

    for wire in &fx.wire_msgs {
        session
            .state_mut()
            .record_pending_undecrypted_message_with_headroom_at_server_time(
                &fx.channel_id,
                wire,
                fx.ts + 500,
                Some(fx.ts + 500),
                0,
                0,
            );
    }

    // Make the state directory unwritable so Step 1 `save_core_only_async` returns a normal I/O
    // error (`ENOSPC` / `EACCES` recovery mode).
    fs::set_permissions(&home_dir, fs::Permissions::from_mode(0o500)).expect("chmod 0500");
    let step1_res = session.save_core_only_async(&fx.pass).await;
    assert!(
        step1_res.is_err(),
        "Step 1 save_core_only_async must fail in read-only directory"
    );

    // Lock and MLS client must still be usable for failed-write in-memory recovery decryption.
    let group = session
        .load_channel_group_async(&fx.channel_id)
        .await
        .expect("load group after Step 1 I/O error")
        .expect("group exists");
    let shared = make_shared(&session, &fx, fx.wire_msgs.clone());
    let mut progress = TestEpochDrainProgress::new(3);
    let _group = session
        .decrypt_epoch_batch_async(group, &shared, &mut progress)
        .await
        .expect("failed-write recovery decrypt_epoch_batch_async succeeds in memory");

    let bodies: Vec<String> = progress
        .out()
        .iter()
        .map(|slot| decode_body(&slot.as_ref().expect("message decrypted").0))
        .collect();
    assert_eq!(bodies, vec![MSG1_BODY, MSG2_BURNED_BODY, MSG3_BODY]);
    drop(session);

    // Restore permissions and confirm zero bytes changed on disk (ratchet still at pre-decrypt).
    fs::set_permissions(&home_dir, fs::Permissions::from_mode(0o700)).expect("chmod 0700");
    let disk_after = snapshot_tree_bytes(&home_dir);
    assert_eq!(disk_after, disk_before);

    // A fresh session still decrypts all 3 messages from the untouched pre-decrypt ratchet.
    let mut fresh = open_bob_session(&fx).await;
    let group = fresh
        .load_channel_group_async(&fx.channel_id)
        .await
        .expect("load group in fresh session")
        .expect("group exists");
    let shared_fresh = make_shared(&fresh, &fx, fx.wire_msgs.clone());
    let mut progress_fresh = TestEpochDrainProgress::new(3);
    let _ = fresh
        .decrypt_epoch_batch_async(group, &shared_fresh, &mut progress_fresh)
        .await
        .expect("fresh session decrypts all 3 messages");
    let fresh_bodies: Vec<String> = progress_fresh
        .out()
        .iter()
        .map(|slot| decode_body(&slot.as_ref().expect("message decrypted").0))
        .collect();
    assert_eq!(fresh_bodies, vec![MSG1_BODY, MSG2_BURNED_BODY, MSG3_BODY]);
}
