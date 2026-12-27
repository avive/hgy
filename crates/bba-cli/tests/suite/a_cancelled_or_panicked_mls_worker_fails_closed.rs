//! Blocking MLS disk workers fail closed when cancelled or panicked and preserve the session's
//! cross-file transaction poison latch across worker calls:
//! - Cancelling `run_with_mls_lock` while a worker is writing keeps `.bba-mls-state.lock` held
//!   until the worker finishes and leaves the session unable to write again without the lock.
//! - A panicking worker unwinds `.bba-mls-state.lock` and leaves the session failed closed so no
//!   later write executes on that session.
//! - A Phase 2 write failure after `core-tx.enc` is staged in a worker propagates the in-memory
//!   poison latch back to the owning `MlsGroupStore`.

use bba_cli::mls_state::{
    acquire_mls_state_lock, acquire_mls_state_lock_within, canonical_group_id,
    load_or_init_mls_state, run_with_mls_lock,
};
use bba_crypto::{RootIdentity, random_bytes};
use bba_proto::{ErrorCode, IdKind, format_typed_id};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

struct TestDir(PathBuf);

impl TestDir {
    #[allow(clippy::expect_used, reason = "test tempdir helper")]
    fn new(prefix: &str) -> Self {
        let salt = random_bytes::<8>().expect("random salt");
        let mut hex = String::with_capacity(16);
        for b in salt {
            use std::fmt::Write as _;
            let _ = write!(&mut hex, "{b:02x}");
        }
        let path = std::env::temp_dir().join(format!("bba-{prefix}-{hex}"));
        std::fs::create_dir_all(&path).expect("create test tempdir");
        Self(path)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TestDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[tokio::test]
#[allow(clippy::expect_used, reason = "worker lock cancellation test")]
async fn cancelled_worker_keeps_lock_until_finished_and_subsequent_write_fails_closed() {
    let dir = TestDir::new("mls-worker-cancel");
    let state_path = dir.path().join("mls-state.enc");
    let lock = acquire_mls_state_lock(&state_path).expect("acquire initial lock");
    let mut lock_slot = Some(lock);

    let (started_tx, started_rx) = tokio::sync::oneshot::channel::<()>();
    let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
    let (done_tx, done_rx) = tokio::sync::oneshot::channel::<()>();

    // Cancel the awaiting future as soon as the blocking worker holds the lock mid-operation.
    {
        let work_fut =
            run_with_mls_lock(&mut lock_slot, (), "test cancel write", move |(), _lk| {
                let _ = started_tx.send(());
                let _ = release_rx.recv();
                let _ = done_tx.send(());
                Ok(())
            });
        tokio::pin!(work_fut);
        tokio::select! {
            _ = &mut work_fut => panic!("worker should still be blocked on test channel"),
            res = started_rx => res.expect("worker started"),
        }
    }

    // While the cancelled worker is still finishing, `.bba-mls-state.lock` must remain held.
    let contention = acquire_mls_state_lock_within(&state_path, Duration::from_millis(60));
    assert!(
        contention.is_err(),
        "lock must stay held by the in-flight worker after future cancellation"
    );

    // Let the worker finish and release `.bba-mls-state.lock`.
    release_tx.send(()).expect("release worker");
    done_rx.await.expect("worker finished");
    let reacquired =
        acquire_mls_state_lock_within(&state_path, Duration::from_millis(500)).expect("lock free");
    drop(reacquired);

    // Any later call on the cancelled session must fail closed without invoking the closure or
    // touching disk.
    let ran = Arc::new(AtomicBool::new(false));
    let ran_worker = Arc::clone(&ran);
    let sentinel = dir.path().join("must-not-write-after-cancel");
    let sentinel_worker = sentinel.clone();
    let second = run_with_mls_lock(&mut lock_slot, (), "second write", move |(), _lk| {
        ran_worker.store(true, Ordering::SeqCst);
        let _ = std::fs::write(&sentinel_worker, b"bad");
        Ok(())
    })
    .await;
    let err = second.expect_err("session must fail closed after cancellation");
    assert_eq!(err.body.code, ErrorCode::InternalError);
    assert!(
        !ran.load(Ordering::SeqCst),
        "worker closure must never run after session lock was lost"
    );
    assert!(
        !sentinel.exists(),
        "no file may be written after session lock was lost"
    );
}

#[tokio::test]
#[allow(clippy::expect_used, reason = "worker lock panic test")]
async fn panicked_worker_leaves_session_lock_unavailable_and_fails_closed() {
    let dir = TestDir::new("mls-worker-panic");
    let state_path = dir.path().join("mls-state.enc");
    let lock = acquire_mls_state_lock(&state_path).expect("acquire initial lock");
    let mut lock_slot = Some(lock);

    let first = run_with_mls_lock(
        &mut lock_slot,
        (),
        "panicking write",
        |(), _lk| -> Result<(), _> {
            panic!("simulated blocking worker panic");
        },
    )
    .await;
    let err = first.expect_err("panicking worker must surface InternalError");
    assert_eq!(err.body.code, ErrorCode::InternalError);

    // The panicked worker must have unwound and released the OS file lock.
    let reacquired =
        acquire_mls_state_lock_within(&state_path, Duration::from_millis(500)).expect("lock free");
    drop(reacquired);

    // Any later call on the same session must fail closed and never run or write to disk.
    let ran = Arc::new(AtomicBool::new(false));
    let ran_worker = Arc::clone(&ran);
    let sentinel = dir.path().join("must-not-write-after-panic");
    let sentinel_worker = sentinel.clone();
    let second = run_with_mls_lock(&mut lock_slot, (), "write after panic", move |(), _lk| {
        ran_worker.store(true, Ordering::SeqCst);
        let _ = std::fs::write(&sentinel_worker, b"bad");
        Ok(())
    })
    .await;
    let err = second.expect_err("session must fail closed after worker panic");
    assert_eq!(err.body.code, ErrorCode::InternalError);
    assert!(
        !ran.load(Ordering::SeqCst),
        "worker closure must never run after worker panic"
    );
    assert!(
        !sentinel.exists(),
        "no file may be written after worker panic"
    );
}

#[tokio::test]
#[allow(clippy::expect_used, reason = "worker poison propagation test")]
async fn worker_partial_commit_poisons_parent_group_store() {
    let dir = TestDir::new("mls-worker-poison");
    let state_path = dir.path().join("mls-state.enc");
    let pass = b"worker-poison-passphrase";
    let origin = "https://hg.example";

    let alice_raw = 41_001u64;
    let alice_dev_raw = 42_001u64;
    let alice_id = format_typed_id(IdKind::Agent, alice_raw);
    let alice_dev = format_typed_id(IdKind::Device, alice_dev_raw);
    let chn_a = format_typed_id(IdKind::Channel, 43_001);
    let canon_a = canonical_group_id(&chn_a).expect("canon a");

    let alice_signer = RootIdentity::generate().expect("alice signer");
    let lock = acquire_mls_state_lock(&state_path).expect("lock init");
    let mut loaded = load_or_init_mls_state(
        &state_path,
        pass,
        &alice_id,
        &alice_dev,
        origin,
        &alice_signer,
        20_000,
        &lock,
    )
    .expect("init fresh");

    let mut grp = loaded.client.create_group_for_ds().expect("create group");
    let mut gmap = BTreeMap::new();
    gmap.insert(canon_a.clone(), grp.group_id().as_slice().to_vec());
    loaded
        .persist_self_groups_locked(&gmap, pass, 20_010, &lock)
        .expect("initial persist");

    // Mutate message secrets and plan a secrets-only update.
    let _ct = loaded
        .client
        .encrypt_application_bytes(&mut grp, b"trigger-phase2-failure")
        .expect("encrypt");
    let plan = loaded
        .group_store
        .plan_dirty_group_writes(&loaded.group_index, &loaded.client, &gmap, 20_020)
        .expect("plan secrets write");

    // Place a directory at `<canon>.secrets.enc` so Phase 1 writes `core-tx.enc` and latches the
    // poison flag, then Phase 2 fails on rename into place.
    let dev_dir = loaded.group_store.device_dir().to_path_buf();
    let blocking_dir = dev_dir.join(format!("{canon_a}.secrets.enc"));
    std::fs::create_dir(&blocking_dir).expect("create blocking dir");

    let mut lock_slot = Some(lock);
    let worker_store = loaded.group_store.for_worker();
    let payload = (
        worker_store,
        std::mem::take(&mut loaded.state),
        std::mem::take(&mut loaded.group_index),
        false,
    );
    let (res, (_, state_back, index_back, _)) = run_with_mls_lock(
        &mut lock_slot,
        payload,
        "poisoning persist",
        move |p, lk| {
            let (store, state, index, index_dirty) = p;
            let (commit_res, _cleared) =
                store.commit_planned_writes(state, index, index_dirty, plan, &[], pass, 20_020, lk);
            commit_res.map_err(Into::into)
        },
    )
    .await
    .expect("worker returned cleanly");
    loaded.state = state_back;
    loaded.group_index = index_back;
    assert!(res.is_err(), "Phase 2 write into blocking dir must fail");
    assert!(
        dev_dir.join("core-tx.enc").exists(),
        "Phase 1 must have staged core-tx.enc before Phase 2 failed"
    );

    // Even if `core-tx.enc` were not checked on disk yet, the parent store's in-memory poison latch
    // must already be set (distinguished by its exact in-memory refusal text).
    let poison_err = loaded
        .group_store
        .ensure_not_poisoned()
        .expect_err("parent store must share worker poison latch");
    assert!(
        poison_err.message.contains("local MLS session is poisoned"),
        "expected in-memory poison latch refusal, got: {}",
        poison_err.message
    );
}
