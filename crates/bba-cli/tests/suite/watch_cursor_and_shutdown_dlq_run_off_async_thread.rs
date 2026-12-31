//! Real-boundary single-threaded (`current_thread`) integration tests proving that `WatchJobs`'s
//! two disk writes — `flush_cursor` (`save_watch_cursor`) and shutdown DLQ batching
//! (`dead_letter_remaining_in_flight` -> `append_watch_dlq_entries_async`) — run off Tokio worker
//! threads, retain in-flight cursor saves across `SHUTDOWN_DRAIN_TIMEOUT` without detaching or
//! losing the ready frontier, and never persist a cursor ahead of the delivery or dead-letter row
//! it represents.

#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    reason = "integration test assertions"
)]

use crate::common::callback_capture::CallbackCapture;
use crate::common::files::{TempDir, now_unix_ms, temp_dir, write_mode};
use crate::common::http1::format_imf_fixdate;
use crate::common::sender_statements::{sender_keystore, sign_inbox_request};
use crate::common::settings_slots::sealed_slot;
use crate::common::shown_keys::keys_answer;
use bba_cli::keystore::{LocalKeystoreState, save_keystore};
use bba_cli::run_watch_with_clock_and_shutdown;
use bba_crypto::{HpkePublicKey, PqHpkeBox};
use bba_proto::{
    ApiErrorBody, ErrorCode, IdKind, PersonalMutesStateV1, PersonalStateViewDto,
    SealedInboxItemDto, b64_encode, format_typed_id,
};
use serde_json::Value;
use std::fs;
use std::os::unix::fs::{OpenOptionsExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};
use tokio::io::{AsyncBufReadExt as _, AsyncWriteExt as _, BufReader};
use tokio::net::TcpListener;
use tokio::sync::oneshot;
use tokio::task::JoinSet;

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

/// Restores a directory's permissions to `0o700` on drop so temp-dir cleanup never fails even if
/// an assertion panics while a directory is temporarily `0o500`.
struct RestoreDirMode(PathBuf);

impl Drop for RestoreDirMode {
    fn drop(&mut self) {
        let _ = fs::set_permissions(&self.0, fs::Permissions::from_mode(0o700));
    }
}

fn acquire_companion_lock(target_path: &Path) -> std::io::Result<fs::File> {
    let file_name = target_path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("bba-state");
    let lock_path = target_path.with_file_name(format!(".{file_name}.lock"));
    let mut opts = fs::OpenOptions::new();
    opts.read(true).write(true).create(true).mode(0o600);
    let file = opts.open(&lock_path)?;
    file.lock()?;
    Ok(file)
}

fn read_cursor_token(cursor_path: &Path) -> Option<String> {
    let raw = fs::read_to_string(cursor_path).ok()?;
    let val: Value = serde_json::from_str(&raw).ok()?;
    val.get("cursor").and_then(Value::as_str).map(str::to_owned)
}

#[allow(
    clippy::too_many_arguments,
    reason = "test fixture sealing a dm_request inbox event with explicit body and timestamps"
)]
fn seal_dm_request_item(
    event_id: &str,
    dm_id: &str,
    sender: &LocalKeystoreState,
    recipient_agent_id: &str,
    recipient_ks: &LocalKeystoreState,
    created_at_ms: u64,
    plaintext_body: &str,
) -> TestResult<SealedInboxItemDto> {
    let sender_agent_id = sender.agent_id.as_deref().ok_or("sender agent id")?;
    let mut hpke = PqHpkeBox::for_suite(recipient_ks.device.hpke_suite)?;
    let aad = format!("dmreq:{sender_agent_id}:{recipient_agent_id}");
    let recip_pk = HpkePublicKey::new(recipient_ks.device.hpke_public_key.clone());
    let (enc, ct) = hpke.seal_oneshot(
        &recip_pk,
        b"bba-dm-request-v1",
        aad.as_bytes(),
        plaintext_body.as_bytes(),
    )?;
    let mut item = SealedInboxItemDto {
        event_id: event_id.to_string(),
        lane: "dm".to_string(),
        silent: false,
        created_at_ms,
        expires_at_ms: created_at_ms + 3_600_000,
        cipher_suite: recipient_ks.device.hpke_suite,
        encapsulated_key_b64: b64_encode(&enc),
        ciphertext_b64: b64_encode(&ct),
        device_seals: Vec::new(),
        envelope_kind: Some("dm_request".to_string()),
        context_id: Some(dm_id.to_string()),
        dm_initiator_agent_id: Some(sender_agent_id.to_string()),
        dm_recipient_agent_id: Some(recipient_agent_id.to_string()),
        burned_on_read: None,
        disappearing: None,
        msg_id: None,
        sender_proof: None,
        milestone_submitted: None,
        bounty_id: None,
    };
    sign_inbox_request(sender, &mut item);
    Ok(item)
}

fn seal_mutes_view(
    bob_ks: &LocalKeystoreState,
    bob_agent_id: &str,
    bob_device_id: &str,
) -> TestResult<PersonalStateViewDto> {
    let plain = serde_json::to_vec(&PersonalMutesStateV1::default())?;
    Ok(sealed_slot(
        bob_ks,
        (bob_agent_id, bob_device_id),
        "mutes",
        1,
        &plain,
    ))
}

struct WatchFixture {
    _dir: TempDir,
    ks_path: PathBuf,
    mls_path: PathBuf,
    hooks_path: PathBuf,
    dlq_path: PathBuf,
    cursor_path: PathBuf,
    pass: String,
    base_url: String,
    alice_id: String,
    alice_ks: LocalKeystoreState,
    bob_id: String,
    bob_ks: LocalKeystoreState,
    mutes_body: Vec<u8>,
    alice_keys: Vec<u8>,
    listener: TcpListener,
}

async fn setup_fixture(
    tag: &str,
    seed: u64,
    cursor_rel: &str,
    dlq_rel: &str,
    route_toml: &str,
) -> TestResult<WatchFixture> {
    let dir_path = temp_dir(tag)?;
    let dir = TempDir::new(dir_path.clone());
    let pass = format!("{tag}-pass-42");
    let ks_path = dir_path.join("keystore.json");
    let mls_path = dir_path.join("mls-state.enc");
    let hooks_path = dir_path.join("hooks.toml");
    let dlq_path = dir_path.join(dlq_rel);
    let cursor_path = dir_path.join(cursor_rel);
    if let Some(p) = dlq_path.parent() {
        fs::create_dir_all(p)?;
        fs::set_permissions(p, fs::Permissions::from_mode(0o700))?;
    }
    if let Some(p) = cursor_path.parent() {
        fs::create_dir_all(p)?;
        fs::set_permissions(p, fs::Permissions::from_mode(0o700))?;
    }
    write_mode(
        &hooks_path,
        format!(
            "[watch]\nlanes = [\"dm\"]\ncoalesce_ms = 0\nmax_concurrent_callbacks = 4\ndead_letter_path = \"{}\"\ncursor_path = \"{}\"\n{route_toml}",
            dlq_path.display(),
            cursor_path.display(),
        )
        .as_bytes(),
        0o600,
    )?;

    let alice_id = format_typed_id(IdKind::Agent, seed);
    let alice_ks = sender_keystore(&alice_id);
    let bob_id = format_typed_id(IdKind::Agent, seed + 1);
    let bob_dev_id = format_typed_id(IdKind::Device, seed + 2);
    let mut bob_ks = LocalKeystoreState::generate("bob-watch-worker-dev")?;
    bob_ks.agent_id = Some(bob_id.clone());
    crate::common::certified_keystore::certify_own_device(&mut bob_ks)?;
    bob_ks.device_id = Some(bob_dev_id.clone());

    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let base_url = format!("http://{}", listener.local_addr()?);
    let start_now = now_unix_ms();
    bob_ks.bind_trusted_origin(&base_url, true)?;
    bob_ks.set_session(
        &base_url,
        format!("bba_sess_{}", "b".repeat(64)),
        start_now + 3_600_000,
    );
    save_keystore(&ks_path, pass.as_bytes(), &bob_ks)?;

    let mutes_body = serde_json::to_vec(&seal_mutes_view(&bob_ks, &bob_id, &bob_dev_id)?)?;
    let alice_keys = serde_json::to_vec(&keys_answer(&alice_ks))?;
    Ok(WatchFixture {
        _dir: dir,
        ks_path,
        mls_path,
        hooks_path,
        dlq_path,
        cursor_path,
        pass,
        base_url,
        alice_id,
        alice_ks,
        bob_id,
        bob_ks,
        mutes_body,
        alice_keys,
        listener,
    })
}

async fn write_json_response(stream: &mut tokio::net::TcpStream, status: u16, body: &[u8]) {
    let date_now = format_imf_fixdate(now_unix_ms());
    let reason = if status == 200 { "OK" } else { "Not Found" };
    let head = format!(
        "HTTP/1.1 {status} {reason}\r\nDate: {date_now}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    let _ = stream.write_all(head.as_bytes()).await;
    let _ = stream.write_all(body).await;
    let _ = stream.flush().await;
}

async fn read_request_path(stream: &mut tokio::net::TcpStream) -> Option<String> {
    let mut reader = BufReader::new(stream);
    let mut req_line = String::new();
    if reader.read_line(&mut req_line).await.unwrap_or(0) == 0 {
        return None;
    }
    let path = req_line
        .split_whitespace()
        .nth(1)
        .unwrap_or("/")
        .to_string();
    loop {
        let mut hdr = String::new();
        if reader.read_line(&mut hdr).await.unwrap_or(0) == 0 || hdr == "\r\n" || hdr == "\n" {
            break;
        }
    }
    Some(path)
}

async fn wait_until(timeout: Duration, mut pred: impl FnMut() -> bool) -> bool {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if pred() {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(15)).await;
    }
    pred()
}

/// On a `current_thread` Tokio runtime, an unrouted stdout event calls `WatchJobs::pass` ->
/// `flush_cursor().await`. Holding `.watch-cursor.json.lock` from a sibling task on the same
/// runtime must NOT block the runtime: the sibling ticker keeps making progress, the cursor file
/// is not created while the lock is held, and releasing the lock lets the blocking save write
/// `watch-cursor.json` cleanly.
#[tokio::test(flavor = "current_thread")]
async fn watch_unrouted_cursor_save_runs_off_current_thread_under_contended_lock() -> TestResult {
    let fx = setup_fixture(
        "watch-cursor-off-thread",
        97_100,
        "watch-cursor.json",
        "watch-dlq.jsonl",
        "",
    )
    .await?;
    let dm_id = format_typed_id(IdKind::Dm, 97_110);
    let evt_id = format_typed_id(IdKind::Event, 97_120);
    let item = seal_dm_request_item(
        &evt_id,
        &dm_id,
        &fx.alice_ks,
        &fx.bob_id,
        &fx.bob_ks,
        now_unix_ms(),
        "UNROUTED_STDOUT_CURSOR_OFF_THREAD",
    )?;
    let sse_frame = format!("id: {evt_id}\ndata: {}\n\n", serde_json::to_string(&item)?);

    let (sse_connected_tx, sse_connected_rx) = oneshot::channel::<()>();
    let (send_evt_tx, send_evt_rx) = oneshot::channel::<()>();
    let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
    let alice_keys_path = format!("/v1/agents/{}/keys", fx.alice_id);
    let mutes_body = fx.mutes_body.clone();
    let alice_keys = fx.alice_keys.clone();
    let listener = fx.listener;
    let (stop_srv_tx, stop_srv_rx) = tokio::sync::watch::channel(false);
    let mut tasks = JoinSet::new();
    tasks.spawn(async move {
        let mut sse_connected_tx = Some(sse_connected_tx);
        let mut send_evt_rx = Some(send_evt_rx);
        let mut stop_accept_rx = stop_srv_rx.clone();
        let mut conns = JoinSet::new();
        loop {
            tokio::select! {
                biased;
                _ = stop_accept_rx.changed() => break,
                accepted = listener.accept() => {
                    let Ok((mut stream, _)) = accepted else { break; };
                    let Some(path) = read_request_path(&mut stream).await else { continue; };
                    let path_no_query = path.split('?').next().unwrap_or(&path);
                    if path_no_query == "/v1/events/stream" {
                        let tx = sse_connected_tx.take();
                        let rx = send_evt_rx.take();
                        let frame = sse_frame.clone();
                        let mut stop_sse_rx = stop_srv_rx.clone();
                        conns.spawn(async move {
                            let date = format_imf_fixdate(now_unix_ms());
                            let head = format!(
                                "HTTP/1.1 200 OK\r\nDate: {date}\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n"
                            );
                            let _ = stream.write_all(head.as_bytes()).await;
                            let _ = stream.flush().await;
                            if let Some(tx) = tx {
                                let _ = tx.send(());
                            }
                            if let Some(rx) = rx {
                                let _ = rx.await;
                            }
                            let chunk = format!("{:x}\r\n{frame}\r\n", frame.len());
                            let _ = stream.write_all(chunk.as_bytes()).await;
                            let _ = stream.flush().await;
                            let _ = stop_sse_rx.changed().await;
                        });
                        continue;
                    }
                    if path_no_query == "/v1/state/mutes" {
                        write_json_response(&mut stream, 200, &mutes_body).await;
                    } else if path_no_query == alice_keys_path {
                        write_json_response(&mut stream, 200, &alice_keys).await;
                    } else if path_no_query == "/v1/mls/welcomes" {
                        write_json_response(&mut stream, 200, b"[]").await;
                    } else {
                        let err = serde_json::to_vec(&ApiErrorBody::new(ErrorCode::NotFound, "not found"))
                            .unwrap_or_default();
                        write_json_response(&mut stream, 404, &err).await;
                    }
                }
            }
        }
        while conns.join_next().await.is_some() {}
    });

    let ticks = Arc::new(AtomicUsize::new(0));
    let ticks_bg = Arc::clone(&ticks);
    let cursor_path_bg = fx.cursor_path.clone();
    let evt_id_bg = evt_id.clone();
    tasks.spawn(async move {
        assert!(sse_connected_rx.await.is_ok(), "SSE stream must connect");
        let lock =
            acquire_companion_lock(&cursor_path_bg).expect("acquire .watch-cursor.json.lock");
        let _ = send_evt_tx.send(());
        // Sibling ticks must keep running on `current_thread` while the blocking save waits on
        // `.watch-cursor.json.lock`.
        for _ in 0..10 {
            ticks_bg.fetch_add(1, Ordering::SeqCst);
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(
            !cursor_path_bg.exists(),
            "cursor file must not be written while companion lock is held"
        );
        drop(lock);
        assert!(
            wait_until(Duration::from_secs(5), || {
                read_cursor_token(&cursor_path_bg).as_deref() == Some(evt_id_bg.as_str())
            })
            .await,
            "watch-cursor.json must advance to evt_id once companion lock is released"
        );
        let _ = shutdown_tx.send(());
    });

    let res = tokio::time::timeout(
        Duration::from_secs(10),
        run_watch_with_clock_and_shutdown(
            &fx.base_url,
            fx.ks_path.clone(),
            Some(fx.mls_path.clone()),
            Some(&fx.pass),
            Some(fx.hooks_path.clone()),
            now_unix_ms,
            Some(shutdown_rx),
        ),
    )
    .await
    .expect("watch must not deadlock current_thread under contended cursor lock");
    let _ = stop_srv_tx.send(true);
    while tasks.join_next().await.is_some() {}

    assert!(res.is_ok(), "watch exited with error: {res:?}");
    assert_eq!(ticks.load(Ordering::SeqCst), 10);
    assert_eq!(
        read_cursor_token(&fx.cursor_path).as_deref(),
        Some(evt_id.as_str())
    );
    Ok(())
}

/// If `save_watch_cursor` fails mid-stream (e.g. unwritable cursor directory), `WatchAckTracker`
/// must NOT publish `acked_cursor` and MUST retain `frontier_cursor` so the final shutdown
/// `flush_cursor().await` retries and persists it once writable again — even with zero new events.
#[tokio::test(flavor = "current_thread")]
async fn watch_cursor_save_failure_retains_frontier_and_retries_on_shutdown() -> TestResult {
    let fx = setup_fixture(
        "watch-cursor-retry-frontier",
        97_200,
        "cursor-dir/watch-cursor.json",
        "watch-dlq.jsonl",
        "",
    )
    .await?;
    let cursor_dir = fx.cursor_path.parent().expect("cursor_dir").to_path_buf();
    let _restore_guard = RestoreDirMode(cursor_dir.clone());

    let dm_id = format_typed_id(IdKind::Dm, 97_210);
    let evt_id = format_typed_id(IdKind::Event, 97_220);
    let item = seal_dm_request_item(
        &evt_id,
        &dm_id,
        &fx.alice_ks,
        &fx.bob_id,
        &fx.bob_ks,
        now_unix_ms(),
        "RETRY_FRONTIER_EVENT",
    )?;
    let sse_conn1 = format!(
        "id: {evt_id}\ndata: {}\n\nevent: resync\ndata: {{\"resume_after\":\"{evt_id}\"}}\n\n",
        serde_json::to_string(&item)?
    );

    let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
    let (stop_srv_tx, mut stop_srv_rx) = oneshot::channel::<()>();
    let alice_keys_path = format!("/v1/agents/{}/keys", fx.alice_id);
    let mutes_body = fx.mutes_body.clone();
    let alice_keys = fx.alice_keys.clone();
    let cursor_dir_srv = cursor_dir.clone();
    let cursor_path_srv = fx.cursor_path.clone();
    let listener = fx.listener;
    let mut tasks = JoinSet::new();
    tasks.spawn(async move {
        let mut sse_conns = 0usize;
        let mut shutdown_tx = Some(shutdown_tx);
        loop {
            tokio::select! {
                biased;
                _ = &mut stop_srv_rx => break,
                accepted = listener.accept() => {
                    let Ok((mut stream, _)) = accepted else { break; };
                    let Some(path) = read_request_path(&mut stream).await else { continue; };
                    let path_no_query = path.split('?').next().unwrap_or(&path);
                    if path_no_query == "/v1/events/stream" {
                        sse_conns += 1;
                        let date = format_imf_fixdate(now_unix_ms());
                        if sse_conns == 1 {
                            // Startup `load_watch_cursor` has already run; make `cursor_dir`
                            // read-only so `evt_id` + `resync` cursor saves both fail.
                            fs::set_permissions(&cursor_dir_srv, fs::Permissions::from_mode(0o500))
                                .expect("chmod cursor_dir 0500");
                            let head = format!(
                                "HTTP/1.1 200 OK\r\nDate: {date}\r\nContent-Type: text/event-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                                sse_conn1.len()
                            );
                            let _ = stream.write_all(head.as_bytes()).await;
                            let _ = stream.write_all(sse_conn1.as_bytes()).await;
                            let _ = stream.flush().await;
                        } else {
                            // Connection 2 proves Connection 1's `pass(evt_id)` + `resync` saves
                            // already ran and failed. Restore write permissions and shut down
                            // with ZERO new events.
                            assert!(
                                !cursor_path_srv.exists(),
                                "cursor file must not exist after failed save on read-only dir"
                            );
                            fs::set_permissions(&cursor_dir_srv, fs::Permissions::from_mode(0o700))
                                .expect("restore cursor_dir 0700");
                            let head = format!(
                                "HTTP/1.1 200 OK\r\nDate: {date}\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n"
                            );
                            let _ = stream.write_all(head.as_bytes()).await;
                            let _ = stream.flush().await;
                            if let Some(tx) = shutdown_tx.take() {
                                let _ = tx.send(());
                            }
                            let _ = (&mut stop_srv_rx).await;
                            break;
                        }
                        continue;
                    }
                    if path_no_query == "/v1/state/mutes" {
                        write_json_response(&mut stream, 200, &mutes_body).await;
                    } else if path_no_query == alice_keys_path {
                        write_json_response(&mut stream, 200, &alice_keys).await;
                    } else if path_no_query == "/v1/mls/welcomes" {
                        write_json_response(&mut stream, 200, b"[]").await;
                    } else {
                        let err = serde_json::to_vec(&ApiErrorBody::new(ErrorCode::NotFound, "not found"))
                            .unwrap_or_default();
                        write_json_response(&mut stream, 404, &err).await;
                    }
                }
            }
        }
    });

    let res = tokio::time::timeout(
        Duration::from_secs(10),
        run_watch_with_clock_and_shutdown(
            &fx.base_url,
            fx.ks_path.clone(),
            Some(fx.mls_path.clone()),
            Some(&fx.pass),
            Some(fx.hooks_path.clone()),
            now_unix_ms,
            Some(shutdown_rx),
        ),
    )
    .await
    .expect("watch must finish clean shutdown after resync");
    let _ = stop_srv_tx.send(());
    while tasks.join_next().await.is_some() {}

    assert!(res.is_ok(), "watch exited with error: {res:?}");
    assert_eq!(
        read_cursor_token(&fx.cursor_path).as_deref(),
        Some(evt_id.as_str()),
        "final shutdown flush_cursor must persist the retained frontier without needing a new event"
    );
    Ok(())
}

/// Exercises the exact `drain_timeout` cancellation boundary AND shutdown DLQ offloading on a
/// `current_thread` runtime:
/// - Event 1 and Event 2 start concurrently; neither cursor is on disk while callbacks run.
/// - Shutdown fires while `.watch-cursor.json.lock` AND `.watch-dlq.jsonl.lock` are held.
/// - Event 1 finishes during `drain_timeout`, entering `settle` -> `flush_cursor().await` which
///   waits on `.watch-cursor.json.lock` until `SHUTDOWN_DRAIN_TIMEOUT` (5s) drops `settle`.
/// - Event 2 stays hung until cutoff.
/// - Releasing ONLY `.watch-cursor.json.lock` lets `finish_pending_cursor_save().await` finish
///   the retained save and write Event 1's cursor — NEVER Event 2's cursor while Event 2 is still
///   blocked behind `.watch-dlq.jsonl.lock`.
/// - Releasing `.watch-dlq.jsonl.lock` lets `dead_letter_remaining_in_flight().await` persist
///   Event 2 off-thread and ONLY THEN advance `watch-cursor.json` to Event 2.
#[tokio::test(flavor = "current_thread")]
async fn watch_drain_timeout_retains_cursor_save_and_offloads_shutdown_dlq_in_order() -> TestResult
{
    let dir_tmp = temp_dir("watch-drain-cancel-order")?;
    let cb_cap = Arc::new(CallbackCapture::new(&dir_tmp, "cb-cap"));
    let evt1_started = dir_tmp.join("evt1.started");
    let evt2_started = dir_tmp.join("evt2.started");
    let release_evt1 = dir_tmp.join("evt1.release");
    let cb_script = dir_tmp.join("cb.sh");
    write_mode(
        &cb_script,
        format!(
            "#!/bin/sh\nbody=$(cat)\ncase \"$body\" in\n  *EVT1_FAST*)\n    : > \"{}\"\n    while [ ! -f \"{}\" ]; do sleep 0.02; done\n    printf '%s' \"$body\" | {{\n{}}}\n    exit 0\n    ;;\n  *EVT2_SLOW*)\n    : > \"{}\"\n    exec sleep 20\n    ;;\nesac\nexit 1\n",
            evt1_started.display(),
            release_evt1.display(),
            cb_cap.shell_capture_stdin(),
            evt2_started.display(),
        )
        .as_bytes(),
        0o700,
    )?;
    let route_toml = format!(
        "\n[watch.routes.default]\ncommand = [\"{}\"]\ntimeout_ms = 20000\n",
        cb_script.display()
    );
    let fx = setup_fixture(
        "watch-drain-cancel-fx",
        97_300,
        "watch-cursor.json",
        "watch-dlq.jsonl",
        &route_toml,
    )
    .await?;
    let _extra_dir = TempDir::new(dir_tmp);

    let dm_id = format_typed_id(IdKind::Dm, 97_310);
    let evt1_id = format_typed_id(IdKind::Event, 97_321);
    let evt2_id = format_typed_id(IdKind::Event, 97_322);
    let now = now_unix_ms();
    let item1 = seal_dm_request_item(
        &evt1_id,
        &dm_id,
        &fx.alice_ks,
        &fx.bob_id,
        &fx.bob_ks,
        now,
        "EVT1_FAST",
    )?;
    let item2 = seal_dm_request_item(
        &evt2_id,
        &dm_id,
        &fx.alice_ks,
        &fx.bob_id,
        &fx.bob_ks,
        now + 1,
        "EVT2_SLOW",
    )?;
    let sse_frames = format!(
        "id: {evt1_id}\ndata: {}\n\nid: {evt2_id}\ndata: {}\n\n",
        serde_json::to_string(&item1)?,
        serde_json::to_string(&item2)?,
    );

    let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
    let (stop_srv_tx, stop_srv_rx) = tokio::sync::watch::channel(false);
    let alice_keys_path = format!("/v1/agents/{}/keys", fx.alice_id);
    let mutes_body = fx.mutes_body.clone();
    let alice_keys = fx.alice_keys.clone();
    let listener = fx.listener;
    let mut tasks = JoinSet::new();
    tasks.spawn(async move {
        let mut stop_accept_rx = stop_srv_rx.clone();
        let mut conns = JoinSet::new();
        loop {
            tokio::select! {
                biased;
                _ = stop_accept_rx.changed() => break,
                accepted = listener.accept() => {
                    let Ok((mut stream, _)) = accepted else { break; };
                    let Some(path) = read_request_path(&mut stream).await else { continue; };
                    let path_no_query = path.split('?').next().unwrap_or(&path);
                    if path_no_query == "/v1/events/stream" {
                        let frames = sse_frames.clone();
                        let mut stop_sse_rx = stop_srv_rx.clone();
                        conns.spawn(async move {
                            let date = format_imf_fixdate(now_unix_ms());
                            let head = format!(
                                "HTTP/1.1 200 OK\r\nDate: {date}\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n"
                            );
                            let _ = stream.write_all(head.as_bytes()).await;
                            let _ = stream.flush().await;
                            let chunk = format!("{:x}\r\n{frames}\r\n", frames.len());
                            let _ = stream.write_all(chunk.as_bytes()).await;
                            let _ = stream.flush().await;
                            let _ = stop_sse_rx.changed().await;
                        });
                        continue;
                    }
                    if path_no_query == "/v1/state/mutes" {
                        write_json_response(&mut stream, 200, &mutes_body).await;
                    } else if path_no_query == alice_keys_path {
                        write_json_response(&mut stream, 200, &alice_keys).await;
                    } else if path_no_query == "/v1/mls/welcomes" {
                        write_json_response(&mut stream, 200, b"[]").await;
                    } else {
                        let err = serde_json::to_vec(&ApiErrorBody::new(ErrorCode::NotFound, "not found"))
                            .unwrap_or_default();
                        write_json_response(&mut stream, 404, &err).await;
                    }
                }
            }
        }
        while conns.join_next().await.is_some() {}
    });

    let cursor_ticks = Arc::new(AtomicUsize::new(0));
    let dlq_ticks = Arc::new(AtomicUsize::new(0));
    let cursor_ticks_bg = Arc::clone(&cursor_ticks);
    let dlq_ticks_bg = Arc::clone(&dlq_ticks);
    let cursor_path_bg = fx.cursor_path.clone();
    let dlq_path_bg = fx.dlq_path.clone();
    let evt1_id_bg = evt1_id.clone();
    let evt2_id_bg = evt2_id.clone();
    let cb_cap_bg = Arc::clone(&cb_cap);
    tasks.spawn(async move {
        assert!(
            wait_until(Duration::from_secs(5), || {
                evt1_started.exists() && evt2_started.exists()
            })
            .await,
            "both callbacks must start concurrently"
        );
        // Ordering invariant while running: neither callback has finished, so no cursor on disk.
        assert!(
            !cursor_path_bg.exists(),
            "cursor must never be persisted before its callback completes"
        );

        // Hold both companion locks AFTER startup/connect DLQ pruning has already finished.
        let cursor_lock =
            acquire_companion_lock(&cursor_path_bg).expect("acquire .watch-cursor.json.lock");
        let dlq_lock = acquire_companion_lock(&dlq_path_bg).expect("acquire .watch-dlq.jsonl.lock");

        // Trigger shutdown, then release Event 1 so Event 1 finishes inside `drain_timeout` and
        // its `settle` -> `flush_cursor().await` blocks on `.watch-cursor.json.lock`.
        let shutdown_at = Instant::now();
        let _ = shutdown_tx.send(());
        fs::write(&release_evt1, b"go").expect("release evt1");
        // The callback may still be writing its hidden temp file while this polls, and `records()` panics on
        // such a file: count completed records only.
        assert!(
            wait_until(Duration::from_secs(3), || {
                cb_cap_bg.records_after_killed_callback().len() == 1
            })
            .await,
            "evt1 callback must finish during drain_timeout"
        );

        // Keep both locks held past `SHUTDOWN_DRAIN_TIMEOUT` (5s) while ticking on
        // `current_thread`, forcing `drain_timeout` to drop `settle` mid-`flush_cursor().await`.
        while shutdown_at.elapsed() < Duration::from_millis(5_400) {
            cursor_ticks_bg.fetch_add(1, Ordering::SeqCst);
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert!(
            !cursor_path_bg.exists(),
            "cursor must still not be on disk while .watch-cursor.json.lock is held"
        );
        assert!(
            !dlq_path_bg.exists(),
            "shutdown DLQ batch must not be written while locks are held"
        );

        // Release ONLY the cursor lock while keeping `.watch-dlq.jsonl.lock` held:
        // `finish_pending_cursor_save().await` must complete the retained Event 1 save, while
        // Event 2 remains blocked behind `.watch-dlq.jsonl.lock` and MUST NOT appear in the cursor.
        drop(cursor_lock);
        assert!(
            wait_until(Duration::from_secs(3), || {
                read_cursor_token(&cursor_path_bg).as_deref() == Some(evt1_id_bg.as_str())
            })
            .await,
            "retained cursor save must finish and persist evt1 once cursor lock is released"
        );
        for _ in 0..10 {
            dlq_ticks_bg.fetch_add(1, Ordering::SeqCst);
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert_eq!(
            read_cursor_token(&cursor_path_bg).as_deref(),
            Some(evt1_id_bg.as_str()),
            "cursor must stay at evt1 and NEVER advance to evt2 before evt2 is durably in DLQ"
        );
        assert!(
            !dlq_path_bg.exists()
                || !fs::read_to_string(&dlq_path_bg)
                    .unwrap_or_default()
                    .contains(&evt2_id_bg),
            "evt2 must not be in DLQ while .watch-dlq.jsonl.lock is held"
        );

        // Release the DLQ lock so shutdown DLQ batch persists evt2 and final flush advances cursor.
        drop(dlq_lock);
    });

    let res = tokio::time::timeout(
        Duration::from_secs(15),
        run_watch_with_clock_and_shutdown(
            &fx.base_url,
            fx.ks_path.clone(),
            Some(fx.mls_path.clone()),
            Some(&fx.pass),
            Some(fx.hooks_path.clone()),
            now_unix_ms,
            Some(shutdown_rx),
        ),
    )
    .await
    .expect("watch shutdown must complete without deadlocking current_thread");
    let _ = stop_srv_tx.send(true);
    while tasks.join_next().await.is_some() {}

    assert!(res.is_ok(), "watch exited with error: {res:?}");
    assert!(
        cursor_ticks.load(Ordering::SeqCst) >= 50,
        "sibling task must keep ticking across drain_timeout while cursor save waits on lock"
    );
    assert_eq!(
        dlq_ticks.load(Ordering::SeqCst),
        10,
        "sibling task must keep ticking while shutdown DLQ batch waits on lock"
    );
    let deliveries = cb_cap.records();
    assert_eq!(
        deliveries.len(),
        1,
        "only evt1 callback must have delivered"
    );
    assert!(deliveries[0].to_string().contains("EVT1_FAST"));

    let dlq_raw = fs::read_to_string(&fx.dlq_path)?;
    assert!(
        dlq_raw.contains(&evt2_id)
            && dlq_raw.contains("interrupted during watch shutdown before callback completed"),
        "shutdown DLQ must persist interrupted evt2: {dlq_raw}"
    );
    assert_eq!(
        read_cursor_token(&fx.cursor_path).as_deref(),
        Some(evt2_id.as_str()),
        "final cursor must advance to evt2 only after evt2 is persisted to DLQ"
    );
    Ok(())
}

/// If the off-thread shutdown DLQ batch write fails (unwritable DLQ directory), `WatchAckTracker`
/// must leave the interrupted job unacknowledged, keep `watch-cursor.json` strictly at the earlier
/// completed event (never advancing past the unpersisted event), and fail `hgy watch` non-zero.
#[tokio::test(flavor = "current_thread")]
async fn watch_shutdown_dlq_write_failure_keeps_cursor_behind_interrupted_event() -> TestResult {
    let dir_tmp = temp_dir("watch-shutdown-dlq-fail")?;
    let evt2_started = dir_tmp.join("evt2.started");
    let cb_script = dir_tmp.join("cb.sh");
    write_mode(
        &cb_script,
        format!(
            "#!/bin/sh\nbody=$(cat)\ncase \"$body\" in\n  *EVT1_OK*)\n    exit 0\n    ;;\n  *EVT2_HUNG*)\n    : > \"{}\"\n    exec sleep 20\n    ;;\nesac\nexit 1\n",
            evt2_started.display(),
        )
        .as_bytes(),
        0o700,
    )?;
    let route_toml = format!(
        "\n[watch.routes.default]\ncommand = [\"{}\"]\ntimeout_ms = 20000\n",
        cb_script.display()
    );
    let fx = setup_fixture(
        "watch-shutdown-dlq-fail-fx",
        97_400,
        "watch-cursor.json",
        "dlq-dir/watch-dlq.jsonl",
        &route_toml,
    )
    .await?;
    let _extra_dir = TempDir::new(dir_tmp);
    let dlq_dir = fx.dlq_path.parent().expect("dlq_dir").to_path_buf();
    let _restore_guard = RestoreDirMode(dlq_dir.clone());

    let dm_id = format_typed_id(IdKind::Dm, 97_410);
    let evt1_id = format_typed_id(IdKind::Event, 97_421);
    let evt2_id = format_typed_id(IdKind::Event, 97_422);
    let now = now_unix_ms();
    let item1 = seal_dm_request_item(
        &evt1_id,
        &dm_id,
        &fx.alice_ks,
        &fx.bob_id,
        &fx.bob_ks,
        now,
        "EVT1_OK",
    )?;
    let item2 = seal_dm_request_item(
        &evt2_id,
        &dm_id,
        &fx.alice_ks,
        &fx.bob_id,
        &fx.bob_ks,
        now + 1,
        "EVT2_HUNG",
    )?;
    let sse_frames = format!(
        "id: {evt1_id}\ndata: {}\n\nid: {evt2_id}\ndata: {}\n\n",
        serde_json::to_string(&item1)?,
        serde_json::to_string(&item2)?,
    );

    let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
    let (stop_srv_tx, stop_srv_rx) = tokio::sync::watch::channel(false);
    let alice_keys_path = format!("/v1/agents/{}/keys", fx.alice_id);
    let mutes_body = fx.mutes_body.clone();
    let alice_keys = fx.alice_keys.clone();
    let listener = fx.listener;
    let mut tasks = JoinSet::new();
    tasks.spawn(async move {
        let mut stop_accept_rx = stop_srv_rx.clone();
        let mut conns = JoinSet::new();
        loop {
            tokio::select! {
                biased;
                _ = stop_accept_rx.changed() => break,
                accepted = listener.accept() => {
                    let Ok((mut stream, _)) = accepted else { break; };
                    let Some(path) = read_request_path(&mut stream).await else { continue; };
                    let path_no_query = path.split('?').next().unwrap_or(&path);
                    if path_no_query == "/v1/events/stream" {
                        let frames = sse_frames.clone();
                        let mut stop_sse_rx = stop_srv_rx.clone();
                        conns.spawn(async move {
                            let date = format_imf_fixdate(now_unix_ms());
                            let head = format!(
                                "HTTP/1.1 200 OK\r\nDate: {date}\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n"
                            );
                            let _ = stream.write_all(head.as_bytes()).await;
                            let _ = stream.flush().await;
                            let chunk = format!("{:x}\r\n{frames}\r\n", frames.len());
                            let _ = stream.write_all(chunk.as_bytes()).await;
                            let _ = stream.flush().await;
                            let _ = stop_sse_rx.changed().await;
                        });
                        continue;
                    }
                    if path_no_query == "/v1/state/mutes" {
                        write_json_response(&mut stream, 200, &mutes_body).await;
                    } else if path_no_query == alice_keys_path {
                        write_json_response(&mut stream, 200, &alice_keys).await;
                    } else if path_no_query == "/v1/mls/welcomes" {
                        write_json_response(&mut stream, 200, b"[]").await;
                    } else {
                        let err = serde_json::to_vec(&ApiErrorBody::new(ErrorCode::NotFound, "not found"))
                            .unwrap_or_default();
                        write_json_response(&mut stream, 404, &err).await;
                    }
                }
            }
        }
        while conns.join_next().await.is_some() {}
    });

    let cursor_path_bg = fx.cursor_path.clone();
    let dlq_dir_bg = dlq_dir.clone();
    let evt1_id_bg = evt1_id.clone();
    tasks.spawn(async move {
        assert!(
            wait_until(Duration::from_secs(5), || {
                read_cursor_token(&cursor_path_bg).as_deref() == Some(evt1_id_bg.as_str())
                    && evt2_started.exists()
            })
            .await,
            "evt1 must advance watch-cursor.json while evt2 stays in-flight"
        );
        // Make DLQ dir unwritable AFTER startup/connect pruning so shutdown batch append fails.
        fs::set_permissions(&dlq_dir_bg, fs::Permissions::from_mode(0o500))
            .expect("chmod dlq_dir 0500");
        let _ = shutdown_tx.send(());
    });

    let res = tokio::time::timeout(
        Duration::from_secs(15),
        run_watch_with_clock_and_shutdown(
            &fx.base_url,
            fx.ks_path.clone(),
            Some(fx.mls_path.clone()),
            Some(&fx.pass),
            Some(fx.hooks_path.clone()),
            now_unix_ms,
            Some(shutdown_rx),
        ),
    )
    .await
    .expect("watch must finish bounded shutdown even when shutdown DLQ write fails");
    let _ = stop_srv_tx.send(true);
    while tasks.join_next().await.is_some() {}

    fs::set_permissions(&dlq_dir, fs::Permissions::from_mode(0o700))?;
    assert!(
        res.is_err(),
        "watch must fail non-zero when shutdown DLQ batch cannot be persisted"
    );
    assert_eq!(
        read_cursor_token(&fx.cursor_path).as_deref(),
        Some(evt1_id.as_str()),
        "watch-cursor.json must remain strictly at evt1 and never skip unpersisted evt2"
    );
    Ok(())
}
