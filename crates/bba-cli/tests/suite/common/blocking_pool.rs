//! Checks that a future does its blocking work on Tokio's blocking pool, whatever the speed of the
//! worker or the load of the machine.

#![allow(clippy::expect_used, reason = "test assertions")]

use std::future::Future;
use std::sync::mpsc;
use std::task::{Context, Waker};

/// Runs `fut` to its end, and fails when its first poll does the blocking work on the async thread.
///
/// The first poll runs against a pool whose only thread is busy until the poll is over. Work that
/// was sent to the pool can't be finished by then, so only work done on the async thread is ready.
pub async fn run_on_blocking_pool<F: Future>(fut: F, label: &str) -> F::Output {
    let pool = tokio::runtime::Builder::new_current_thread()
        .max_blocking_threads(1)
        .build()
        .expect("build a runtime with one blocking thread");
    let (release, busy) = mpsc::channel::<()>();
    pool.spawn_blocking(move || busy.recv());

    tokio::pin!(fut);
    let first = {
        let _entered = pool.enter();
        fut.as_mut().poll(&mut Context::from_waker(Waker::noop()))
    };
    assert!(
        first.is_pending(),
        "{label} must send its blocking work to the blocking pool, not do it on the async thread"
    );
    drop(release);

    let output = fut.await;
    // Dropping a runtime waits for its threads, which an async context doesn't allow.
    pool.shutdown_background();
    output
}
