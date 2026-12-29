//! `dm_id_of_group_for_identity_async` (used by `hgy group read --latest` / `hgy dm read --latest`
//! when reporting a skipped-message holder) reads `unread-state.json` inside `run_blocking` off
//! the Tokio async worker thread, skips spawning a worker on empty identity or channel ID, returns
//! the matching `dm_id` for a recorded `group_id`, and returns `None` for unmatched channels or
//! foreign `(server_url, agent_id, device_id)` state files.

#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    reason = "integration test assertions"
)]

use crate::common::files::{TempDir, temp_dir, write_mode};
use bba_cli::mls_cache_render::dm_id_of_group_for_identity_async;
use bba_proto::{IdKind, format_typed_id};
use std::future::Future as _;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::{Context, Poll, Waker};

#[tokio::test(flavor = "current_thread")]
async fn dm_id_of_group_runs_off_current_thread_and_resolves_recorded_group() {
    let dir = TempDir::new(temp_dir("dm-id-of-group").expect("temp dir"));
    let keystore_path = dir.join("keystore.json");
    let unread_path = dir.join("unread-state.json");
    let origin = "http://127.0.0.1:19455";
    let agent_id = format_typed_id(IdKind::Agent, 61);
    let device_id = format_typed_id(IdKind::Device, 62);
    let dm1 = format_typed_id(IdKind::Dm, 601);
    let grp1 = format_typed_id(IdKind::Channel, 701);
    let grp_other = format_typed_id(IdKind::Channel, 702);

    // 1. Empty identity or channel_id resolves Ready(None) immediately without spawning a worker.
    let fut_empty = dm_id_of_group_for_identity_async(keystore_path.clone(), origin, "", "", &grp1);
    tokio::pin!(fut_empty);
    let noop = Waker::noop();
    let mut cx = Context::from_waker(noop);
    assert!(
        matches!(fut_empty.as_mut().poll(&mut cx), Poll::Ready(None)),
        "empty identity must resolve Ready(None) without spawning a worker"
    );

    // 2. Populated unread-state.json runs in spawn_blocking (Poll::Pending on poll 1) and matches
    //    `group_id -> dm_id` while sibling async tasks make progress.
    let mut dms = serde_json::Map::new();
    dms.insert(dm1.clone(), serde_json::json!({ "group_id": grp1 }));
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
    let fut = dm_id_of_group_for_identity_async(
        keystore_path.clone(),
        origin,
        &agent_id,
        &device_id,
        &grp1,
    );
    tokio::pin!(fut);
    let first = fut.as_mut().poll(&mut cx);
    assert!(
        matches!(first, Poll::Pending),
        "dm_id_of_group_for_identity_async must run in spawn_blocking and yield Poll::Pending"
    );
    let (found, ()) = tokio::join!(fut, async move {
        for _ in 0..8 {
            ticks_bg.fetch_add(1, Ordering::SeqCst);
            tokio::task::yield_now().await;
        }
    });
    assert_eq!(sibling_ticks.load(Ordering::SeqCst), 8);
    assert_eq!(found.as_deref(), Some(dm1.as_str()));

    // 3. Unknown group returns None, and foreign identity fails closed to None.
    assert_eq!(
        dm_id_of_group_for_identity_async(
            keystore_path.clone(),
            origin,
            &agent_id,
            &device_id,
            &grp_other,
        )
        .await,
        None
    );
    let other_agent = format_typed_id(IdKind::Agent, 99);
    assert_eq!(
        dm_id_of_group_for_identity_async(keystore_path, origin, &other_agent, &device_id, &grp1)
            .await,
        None
    );
}
