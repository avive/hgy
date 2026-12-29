//! `hgy commitments` loads `foreground-reads.enc` and `unread-state.json` once per run off the
//! Tokio async worker thread instead of reading them synchronously once per DM:
//! - `load_dm_ack_markers_for_identity_async` skips spawning a worker when identity IDs are empty,
//!   otherwise runs inside `spawn_blocking` (yielding `Poll::Pending` on poll 1 on a
//!   `current_thread` executor while sibling async tasks make progress), reads every DM's
//!   contiguous `read_mls_event_id` and sparse `acked_mls_event_ids` in one snapshot, returns
//!   empty when `unread-state.json` is absent, and fails closed with `ErrorCode::Conflict` on a
//!   different `(server_url, agent_id, device_id)`.
//! - `MlsGroupStore::all_foreground_read_event_ids_raw` returns an empty map when absent, reads
//!   multiple DMs' recorded interactive foreground read frontiers in one decrypt keyed by
//!   canonical `chn_...`, and fails closed to an empty map on foreign-key or corrupt sidecars.

#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    reason = "integration test assertions"
)]

use crate::common::files::{TempDir, temp_dir, write_mode};
use bba_cli::mls_cache_render::load_dm_ack_markers_for_identity_async;
use bba_cli::mls_state::MlsGroupStore;
use bba_proto::{ErrorCode, IdKind, format_typed_id};
use std::collections::BTreeSet;
use std::future::Future as _;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::{Context, Poll, Waker};

fn assert_offloaded_poll_pending<F>(fut: &mut std::pin::Pin<&mut F>, label: &str)
where
    F: std::future::Future,
{
    let noop = Waker::noop();
    let mut cx = Context::from_waker(noop);
    let first = fut.as_mut().poll(&mut cx);
    assert!(
        matches!(first, Poll::Pending),
        "{label} must run in spawn_blocking and yield Poll::Pending on poll 1"
    );
}

#[tokio::test(flavor = "current_thread")]
async fn load_dm_ack_markers_runs_off_current_thread_and_reads_all_dms_once() {
    let dir = TempDir::new(temp_dir("commitments-dm-acks").expect("temp dir"));
    let keystore_path = dir.join("keystore.json");
    let unread_path = dir.join("unread-state.json");
    let origin = "http://127.0.0.1:19455";
    let agent_id = format_typed_id(IdKind::Agent, 41);
    let device_id = format_typed_id(IdKind::Device, 42);
    let dm1 = format_typed_id(IdKind::Dm, 101);
    let dm2 = format_typed_id(IdKind::Dm, 102);
    let dm3 = format_typed_id(IdKind::Dm, 103);
    let evt_10 = format_typed_id(IdKind::Event, 10);
    let evt_12 = format_typed_id(IdKind::Event, 12);
    let evt_15 = format_typed_id(IdKind::Event, 15);
    let evt_22 = format_typed_id(IdKind::Event, 22);

    // 1. Pre-signup (empty agent/device ID) returns Ready(Ok(empty)) without spawning a worker.
    let fut_empty = load_dm_ack_markers_for_identity_async(keystore_path.clone(), origin, "", "");
    tokio::pin!(fut_empty);
    let noop = Waker::noop();
    let mut cx = Context::from_waker(noop);
    let Poll::Ready(Ok(empty_res)) = fut_empty.as_mut().poll(&mut cx) else {
        panic!("empty identity must resolve Ready(Ok(empty)) without spawning a worker");
    };
    assert!(empty_res.is_empty());

    // 2. Absent unread-state.json runs off Tokio and returns an empty map.
    let fut_absent = load_dm_ack_markers_for_identity_async(
        keystore_path.clone(),
        origin,
        &agent_id,
        &device_id,
    );
    tokio::pin!(fut_absent);
    assert_offloaded_poll_pending(&mut fut_absent, "load_dm_ack_markers (absent)");
    let absent = fut_absent.await.expect("absent unread-state succeeds");
    assert!(absent.is_empty());

    // 3. Populated unread-state.json loads all DMs in one worker call while sibling tasks tick.
    let mut dms = serde_json::Map::new();
    dms.insert(
        dm1.clone(),
        serde_json::json!({
            "read_mls_event_id": evt_10,
            "acked_mls_event_ids": [evt_12, evt_15]
        }),
    );
    dms.insert(
        dm2.clone(),
        serde_json::json!({
            "acked_mls_event_ids": [evt_22]
        }),
    );
    dms.insert(dm3.clone(), serde_json::json!({}));
    let state_json = serde_json::json!({
        "schema_version": 1,
        "server_url": origin,
        "agent_id": agent_id,
        "device_id": device_id,
        "updated_at_ms": 1_796_600_000_000u64,
        "dms": dms
    });
    write_mode(
        &unread_path,
        serde_json::to_vec(&state_json)
            .expect("serialize unread state")
            .as_slice(),
        0o600,
    )
    .expect("write unread-state.json");

    let sibling_ticks = Arc::new(AtomicUsize::new(0));
    let ticks_bg = Arc::clone(&sibling_ticks);
    let fut = load_dm_ack_markers_for_identity_async(
        keystore_path.clone(),
        origin,
        &agent_id,
        &device_id,
    );
    tokio::pin!(fut);
    assert_offloaded_poll_pending(&mut fut, "load_dm_ack_markers (populated)");
    let (res, ()) = tokio::join!(fut, async move {
        for _ in 0..8 {
            ticks_bg.fetch_add(1, Ordering::SeqCst);
            tokio::task::yield_now().await;
        }
    });
    let by_dm = res.expect("populated unread-state loads cleanly");
    assert_eq!(sibling_ticks.load(Ordering::SeqCst), 8);
    assert_eq!(by_dm.len(), 3);
    assert_eq!(
        by_dm.get(&dm1),
        Some(&(10, BTreeSet::from([evt_12, evt_15])))
    );
    assert_eq!(by_dm.get(&dm2), Some(&(0, BTreeSet::from([evt_22]))));
    assert_eq!(by_dm.get(&dm3), Some(&(0, BTreeSet::new())));

    // 4. Foreign identity fails closed with ErrorCode::Conflict.
    let other_agent = format_typed_id(IdKind::Agent, 99);
    let err =
        load_dm_ack_markers_for_identity_async(keystore_path, origin, &other_agent, &device_id)
            .await
            .expect_err("foreign identity must fail closed");
    assert_eq!(err.body.code, ErrorCode::Conflict);
}

#[test]
fn all_foreground_read_event_ids_reads_multiple_dms_once_and_fails_closed() {
    let dir = TempDir::new(temp_dir("commitments-fg-reads").expect("temp dir"));
    let state_path = dir.join("mls-state.enc");
    let agent_id = format_typed_id(IdKind::Agent, 51);
    let device_id = format_typed_id(IdKind::Device, 52);
    let origin = "http://127.0.0.1:19455";
    let chn1 = format_typed_id(IdKind::Channel, 501);
    let chn2 = format_typed_id(IdKind::Channel, 502);
    let chn_zero = format_typed_id(IdKind::Channel, 503);

    let store = MlsGroupStore::new(&state_path, &agent_id, &device_id, origin, [0x21u8; 32])
        .expect("construct store");

    // 1. Missing sidecar yields an empty map.
    assert!(store.all_foreground_read_event_ids_raw().is_empty());

    // 2. Multiple recorded DM frontiers are returned together in one read; zero is ignored.
    store
        .record_foreground_read_proof(&chn1, 300, 1_796_600_000_000)
        .expect("record chn1");
    store
        .record_foreground_read_proof(&chn2, 777, 1_796_600_000_100)
        .expect("record chn2");
    store
        .record_foreground_read_proof(&chn_zero, 0, 1_796_600_000_200)
        .expect("zero proof is no-op");

    let proofs = store.for_worker().all_foreground_read_event_ids_raw();
    assert_eq!(proofs.len(), 2);
    assert_eq!(proofs.get(&chn1), Some(&300));
    assert_eq!(proofs.get(&chn2), Some(&777));
    assert!(!proofs.contains_key(&chn_zero));

    // 3. Different external store key fails closed to an empty map.
    let foreign_store =
        MlsGroupStore::new(&state_path, &agent_id, &device_id, origin, [0x99u8; 32])
            .expect("construct foreign store");
    assert!(foreign_store.all_foreground_read_event_ids_raw().is_empty());

    // 4. Corrupted sidecar fails closed to an empty map.
    let fg_path = store.device_dir().join("foreground-reads.enc");
    write_mode(&fg_path, b"not-a-valid-container", 0o600).expect("corrupt foreground-reads.enc");
    assert!(store.all_foreground_read_event_ids_raw().is_empty());
}
