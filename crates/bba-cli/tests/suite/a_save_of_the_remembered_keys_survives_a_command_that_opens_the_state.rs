//! A command that opens the MLS state clears the temporary files that a killed `hgy` left there. The
//! remembered keys are saved under a lock of their own, so another command can be saving them at that
//! moment, for example `hgy keys confirm` beside `hgy dm list`. The save must succeed.

#![allow(
    clippy::expect_used,
    reason = "the setup of a test fails with its reason"
)]

use crate::common::files::{temp_dir, write_mode};
use bba_cli::mls_state::MlsGroupStore;
use bba_proto::{IdKind, format_typed_id};

fn new_store(dir: &std::path::Path) -> MlsGroupStore {
    let store = MlsGroupStore::new(
        &dir.join("mls-state.enc"),
        &format_typed_id(IdKind::Agent, 1),
        &format_typed_id(IdKind::Device, 1),
        "http://127.0.0.1:19455",
        [7; 32],
    )
    .expect("store");
    let keys = store.remembered_keys();
    let lock = keys.lock().expect("lock");
    keys.write(&keys.empty_file(), &lock).expect("first file");
    store
}

#[test]
fn a_sweep_takes_a_temporary_file_only_when_nobody_saves_the_remembered_keys() {
    let dir = temp_dir("rky-sweep").expect("temp dir");
    let store = new_store(&dir);
    let temporary = store.device_dir().join(".bba-rky-0123456789abcdef.tmp");
    write_mode(&temporary, b"half a file", 0o600).expect("temporary file");

    let saving = store.remembered_keys().lock().expect("lock of the save");
    store.sweep_orphans_and_report_foreign().expect("sweep");
    assert!(temporary.exists(), "the file of a running save must stay");

    drop(saving);
    store.sweep_orphans_and_report_foreign().expect("sweep");
    assert!(!temporary.exists(), "a file that nobody saves must go");
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn every_save_beside_a_sweep_succeeds() {
    let dir = temp_dir("rky-save").expect("temp dir");
    let store = new_store(&dir);
    let keys = store.remembered_keys();
    let saves = tokio::task::spawn_blocking(move || {
        (0..100)
            .filter_map(|_| keys.update(|_| ((), true)).err())
            .map(|err| err.to_string())
            .collect::<Vec<_>>()
    });
    while !saves.is_finished() {
        store.sweep_orphans_and_report_foreign().expect("sweep");
        tokio::task::yield_now().await;
    }
    let failed = saves.await.expect("saves");
    assert!(
        failed.is_empty(),
        "{} saves failed: {failed:?}",
        failed.len()
    );
    let _ = std::fs::remove_dir_all(&dir);
}
