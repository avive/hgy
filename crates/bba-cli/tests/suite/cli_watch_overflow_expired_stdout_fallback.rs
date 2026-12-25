//! End-to-end SSE and unit tests for watch overflow/rate-limit first-receipt delivery when a
//! disappearing message expires locally before entering the callback queue, plus metadata-only
//! stderr reporting when failed callbacks expire before DLQ persistence.

use crate::common::callback_capture::{CallbackCapture, json_lines_strict};
use bba_cli::hooks_state::{
    WatchDlqAppendOutcome, WatchDlqEntry, WatchDlqEntryKind, append_watch_dlq_entry,
};
use bba_cli::keystore::{LocalKeystoreState, save_keystore};
use bba_crypto::{HpkePublicKey, PqHpkeBox};
use bba_proto::{
    ApiErrorBody, DEFAULT_RELAY_RETENTION_MS, ErrorCode, IdKind, SealedInboxItemDto, b64_encode,
    format_typed_id,
};
use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use tokio::io::{AsyncBufReadExt as _, AsyncReadExt as _, AsyncWriteExt as _, BufReader};
use tokio::net::TcpListener;
use tokio::process::Command;
use tokio::sync::{Notify, mpsc, oneshot, watch};
use tokio::task::JoinSet;

fn hgy_bin() -> &'static str {
    env!("CARGO_BIN_EXE_hgy")
}

fn now_unix_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

fn temp_dir(tag: &str) -> Result<PathBuf, std::io::Error> {
    let dir = std::env::temp_dir().join(format!(
        "bba-watch-overflow-{tag}-{}-{}",
        std::process::id(),
        now_unix_ms()
    ));
    fs::create_dir_all(&dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700))?;
    }
    Ok(dir)
}

fn write_mode(path: &Path, bytes: &[u8], mode: u32) -> Result<(), std::io::Error> {
    fs::write(path, bytes)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(path, fs::Permissions::from_mode(mode))?;
    }
    #[cfg(not(unix))]
    let _ = mode;
    Ok(())
}

#[allow(
    clippy::too_many_arguments,
    reason = "test helper constructs a valid PQ-HPKE inbox_alert SealedInboxItemDto with explicit metadata"
)]
fn seal_inbox_alert_item(
    event_id: &str,
    lane: &str,
    recipient_agent_id: &str,
    recipient_ks: &LocalKeystoreState,
    created_at_ms: u64,
    expires_at_ms: u64,
    burned_on_read: Option<bool>,
    plaintext: &str,
) -> Result<SealedInboxItemDto, Box<dyn std::error::Error>> {
    let aad = format!("bba:inbox:{recipient_agent_id}:{lane}:{event_id}");
    let mut hpke = PqHpkeBox::for_suite(recipient_ks.device.hpke_suite)?;
    let (enc, ct) = hpke.seal_oneshot(
        &HpkePublicKey::new(recipient_ks.device.hpke_public_key.clone()),
        b"bba-inbox-alert-v1",
        aad.as_bytes(),
        plaintext.as_bytes(),
    )?;
    Ok(SealedInboxItemDto {
        event_id: event_id.to_string(),
        lane: lane.to_string(),
        silent: false,
        created_at_ms,
        expires_at_ms,
        cipher_suite: recipient_ks.device.hpke_suite,
        encapsulated_key_b64: b64_encode(&enc),
        ciphertext_b64: b64_encode(&ct),
        device_seals: Vec::new(),
        envelope_kind: Some("inbox_alert".to_string()),
        context_id: None,
        dm_initiator_agent_id: None,
        dm_recipient_agent_id: None,
        burned_on_read,
        disappearing: None,
        msg_id: None,
    })
}

fn format_sse_item(item: &SealedInboxItemDto) -> Result<String, serde_json::Error> {
    let data = serde_json::to_string(item)?;
    Ok(format!(
        "id: {}\nevent: inbox\ndata: {data}\n\n",
        item.event_id
    ))
}

async fn start_static_sse_and_inbox_server(
    sse_rx: watch::Receiver<Vec<u8>>,
    inbox_rx: watch::Receiver<Vec<u8>>,
) -> Result<(String, oneshot::Sender<()>, JoinSet<()>), std::io::Error> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let port = listener.local_addr()?.port();
    let base_url = format!("http://127.0.0.1:{port}");
    let (stop_tx, mut stop_rx) = oneshot::channel::<()>();
    let mut tasks = JoinSet::new();
    tasks.spawn(async move {
        let mut conn_tasks = JoinSet::new();
        loop {
            tokio::select! {
                biased;
                _ = &mut stop_rx => break,
                accepted = listener.accept() => {
                    let Ok((mut stream, _)) = accepted else {
                        break;
                    };
                    let sse_bytes = sse_rx.borrow().clone();
                    let inbox_bytes = inbox_rx.borrow().clone();
                    conn_tasks.spawn(async move {
                        let mut reader = BufReader::new(&mut stream);
                        let mut req_line = String::new();
                        if reader.read_line(&mut req_line).await.unwrap_or(0) == 0 {
                            return;
                        }
                        let path = req_line
                            .split_whitespace()
                            .nth(1)
                            .unwrap_or("/")
                            .to_string();
                        loop {
                            let mut hdr = String::new();
                            if reader.read_line(&mut hdr).await.unwrap_or(0) == 0
                                || hdr == "\r\n"
                                || hdr == "\n"
                            {
                                break;
                            }
                        }
                        let path_no_query = path.split('?').next().unwrap_or(&path);
                        if path_no_query == "/v1/events/stream" {
                            let head = "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nCache-Control: no-cache\r\nConnection: close\r\n\r\n";
                            let _ = stream.write_all(head.as_bytes()).await;
                            let _ = stream.write_all(&sse_bytes).await;
                            let _ = stream.flush().await;
                        } else if path_no_query == "/v1/inbox" {
                            let head = format!(
                                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                                inbox_bytes.len()
                            );
                            let _ = stream.write_all(head.as_bytes()).await;
                            let _ = stream.write_all(&inbox_bytes).await;
                            let _ = stream.flush().await;
                        } else {
                            let err = ApiErrorBody::new(ErrorCode::NotFound, "mock route not found");
                            let body = serde_json::to_vec(&err).unwrap_or_default();
                            let head = format!(
                                "HTTP/1.1 404 Not Found\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                                body.len()
                            );
                            let _ = stream.write_all(head.as_bytes()).await;
                            let _ = stream.write_all(&body).await;
                            let _ = stream.flush().await;
                        }
                    });
                }
            }
        }
        conn_tasks.abort_all();
        while conn_tasks.join_next().await.is_some() {}
    });
    Ok((base_url, stop_tx, tasks))
}

#[tokio::test]
async fn watch_sse_rate_limit_overflow_expired_delivers_once_on_stdout_without_dlq()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = temp_dir("rate-limit-sse")?;
    let pass = "watch-overflow-passphrase-1";
    let bob_id = format_typed_id(IdKind::Agent, 97_001);
    let bob_dev = format_typed_id(IdKind::Device, 97_002);
    let mut bob_ks = LocalKeystoreState::generate("bob-rl").map_err(std::io::Error::other)?;
    bob_ks.agent_id = Some(bob_id.clone());
    bob_ks.device_id = Some(bob_dev.clone());

    let (sse_tx, sse_rx) = watch::channel(Vec::<u8>::new());
    let (_inbox_tx, inbox_rx) = watch::channel(b"[]".to_vec());
    let (base_url, stop_tx, mut tasks) =
        start_static_sse_and_inbox_server(sse_rx, inbox_rx).await?;

    let ks_path = dir.join("keystore.json");
    bob_ks
        .bind_trusted_origin(&base_url, true)
        .map_err(std::io::Error::other)?;
    bob_ks.set_session(
        &base_url,
        format!("bba_sess_{}", "b".repeat(64)),
        now_unix_ms() + 3_600_000,
    );
    save_keystore(&ks_path, pass.as_bytes(), &bob_ks).map_err(std::io::Error::other)?;

    let post_decrypt_cap = CallbackCapture::new(&dir, "post-decrypt-capture");
    let post_decrypt_sh = dir.join("slow_post_decrypt.sh");
    write_mode(
        &post_decrypt_sh,
        format!(
            "#!/bin/sh\n{cap}if grep -Fq 'SSE_RATE_LIMIT_FIRST_SLOT' \"$__cap_file\"; then\n  sleep 0.6\nelif grep -Fq 'SSE_RATE_LIMIT_SECOND_EXPIRED' \"$__cap_file\"; then\n  sleep 1.2\nfi\nprintf '{{\"allow\":true,\"quarantine\":false}}\\n'\nexit 0\n",
            cap = post_decrypt_cap.shell_capture_stdin()
        )
        .as_bytes(),
        0o700,
    )?;

    let cb_cap = CallbackCapture::new(&dir, "cb-capture");
    let cb_sh = dir.join("cb.sh");
    write_mode(
        &cb_sh,
        format!("#!/bin/sh\n{}exit 0\n", cb_cap.shell_capture_stdin()).as_bytes(),
        0o700,
    )?;

    let dlq_path = dir.join("watch-dlq.jsonl");
    let cursor_path = dir.join("watch-cursor.json");
    let hooks_path = dir.join("hooks.toml");
    write_mode(
        &hooks_path,
        format!(
            "[post_decrypt]\ncommand = [\"{}\"]\ntimeout_ms = 5000\n\n[watch]\nlanes = [\"dm\"]\nmax_callbacks_per_min = 1\ndebounce_ms = 0\ndead_letter_path = \"{}\"\ncursor_path = \"{}\"\n\n[watch.routes.default]\ncommand = [\"{}\"]\ntimeout_ms = 5000\n",
            post_decrypt_sh.display(),
            dlq_path.display(),
            cursor_path.display(),
            cb_sh.display(),
        )
        .as_bytes(),
        0o600,
    )?;

    // Sub-case A: Routed-only `hgy watch --once` (NO `--stdout`), `max_callbacks_per_min = 1`,
    // and two timely SSE events. Event 1 consumes the 1/min slot; the slow `[post_decrypt]` hook
    // pushes event 2 past its short disappearing expiry before the rate-limit branch.
    let evt1_id = format_typed_id(IdKind::Event, 97_101);
    let evt2_id = format_typed_id(IdKind::Event, 97_102);
    let t0 = now_unix_ms();
    let item1 = seal_inbox_alert_item(
        &evt1_id,
        "dm",
        &bob_id,
        &bob_ks,
        t0,
        t0 + DEFAULT_RELAY_RETENTION_MS,
        Some(false),
        "SSE_RATE_LIMIT_FIRST_SLOT",
    )?;
    let item2 = seal_inbox_alert_item(
        &evt2_id,
        "dm",
        &bob_id,
        &bob_ks,
        t0,
        t0 + 1_300,
        Some(false),
        "SSE_RATE_LIMIT_SECOND_EXPIRED",
    )?;
    let mut sse_bytes = Vec::new();
    sse_bytes.extend_from_slice(format_sse_item(&item1)?.as_bytes());
    sse_bytes.extend_from_slice(format_sse_item(&item2)?.as_bytes());
    let _ = sse_tx.send(sse_bytes);

    let watch_out = Command::new(hgy_bin())
        .env_clear()
        .env("PATH", std::env::var("PATH").unwrap_or_default())
        .env("HGY_PASSPHRASE", pass)
        .env("HOME", &dir)
        .args([
            "--server",
            &base_url,
            "--keystore",
            ks_path.to_str().unwrap_or_default(),
            "--hooks-config",
            hooks_path.to_str().unwrap_or_default(),
            "watch",
            "--once",
        ])
        .output()
        .await?;
    assert_eq!(
        watch_out.status.code(),
        Some(0),
        "routed watch --once failed: {}",
        String::from_utf8_lossy(&watch_out.stderr)
    );

    let _ = post_decrypt_cap.records();
    let cb_lines = cb_cap.records();
    assert_eq!(
        cb_lines.len(),
        1,
        "max_callbacks_per_min = 1 must be strictly respected (cb_lines={cb_lines:?})"
    );
    assert_eq!(cb_lines[0]["event_id"].as_str(), Some(evt1_id.as_str()));

    let stdout_raw = String::from_utf8_lossy(&watch_out.stdout);
    let stdout_lines: Vec<serde_json::Value> = stdout_raw
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(serde_json::from_str)
        .collect::<Result<Vec<_>, _>>()?;
    assert_eq!(
        stdout_lines.len(),
        1,
        "routed-only watch must emit ONLY the overflowed expired first-receipt event once on stdout:\n{stdout_raw}"
    );
    assert_eq!(stdout_lines[0]["event_id"].as_str(), Some(evt2_id.as_str()));
    assert!(
        stdout_lines[0]["fenced_body"]
            .as_str()
            .unwrap_or_default()
            .contains("SSE_RATE_LIMIT_SECOND_EXPIRED"),
        "stdout fallback must carry the fenced body:\n{stdout_raw}"
    );

    let mut delivered_counts: HashMap<String, usize> = HashMap::new();
    for entry in cb_lines.iter().chain(stdout_lines.iter()) {
        let id = entry["event_id"]
            .as_str()
            .expect("delivered JSON must carry event_id")
            .to_string();
        *delivered_counts.entry(id).or_insert(0) += 1;
    }
    assert_eq!(delivered_counts.len(), 2);
    assert_eq!(delivered_counts.get(&evt1_id).copied(), Some(1));
    assert_eq!(delivered_counts.get(&evt2_id).copied(), Some(1));

    assert!(
        !dlq_path.exists(),
        "expired overflow event MUST NOT be written to DLQ (dlq={:?})",
        fs::read_to_string(&dlq_path).ok()
    );
    let cursor_raw = fs::read_to_string(&cursor_path)?;
    assert!(
        cursor_raw.contains(&evt2_id),
        "cursor must advance to evt2 after deliver-once stdout fallback:\n{cursor_raw}"
    );
    let watch_stderr = String::from_utf8_lossy(&watch_out.stderr);
    assert!(
        watch_stderr.contains(&evt2_id)
            && watch_stderr.contains("omitted from DLQ and delivering once on stdout"),
        "stderr must report metadata-only fallback notice:\n{watch_stderr}"
    );
    assert!(
        !watch_stderr.contains("SSE_RATE_LIMIT_SECOND_EXPIRED"),
        "stderr notice must never leak message plaintext:\n{watch_stderr}"
    );

    assert!(json_lines_strict(&dlq_path).is_empty());
    // Sub-case B: Same rate-limit scenario WITH `--stdout`: event 2 must STILL appear on stdout
    // only ONCE (never double-emitted by both the fallback branch and the `--stdout` mirror).
    cb_cap.clear();
    post_decrypt_cap.clear();
    let _ = fs::remove_file(&cursor_path);
    let evt3_id = format_typed_id(IdKind::Event, 97_103);
    let evt4_id = format_typed_id(IdKind::Event, 97_104);
    let t1 = now_unix_ms();
    let item3 = seal_inbox_alert_item(
        &evt3_id,
        "dm",
        &bob_id,
        &bob_ks,
        t1,
        t1 + DEFAULT_RELAY_RETENTION_MS,
        Some(false),
        "SSE_RATE_LIMIT_FIRST_SLOT",
    )?;
    let item4 = seal_inbox_alert_item(
        &evt4_id,
        "dm",
        &bob_id,
        &bob_ks,
        t1,
        t1 + 1_300,
        Some(false),
        "SSE_RATE_LIMIT_SECOND_EXPIRED",
    )?;
    let mut sse_bytes_b = Vec::new();
    sse_bytes_b.extend_from_slice(format_sse_item(&item3)?.as_bytes());
    sse_bytes_b.extend_from_slice(format_sse_item(&item4)?.as_bytes());
    let _ = sse_tx.send(sse_bytes_b);

    let watch_stdout_out = Command::new(hgy_bin())
        .env_clear()
        .env("PATH", std::env::var("PATH").unwrap_or_default())
        .env("HGY_PASSPHRASE", pass)
        .env("HOME", &dir)
        .args([
            "--server",
            &base_url,
            "--keystore",
            ks_path.to_str().unwrap_or_default(),
            "--hooks-config",
            hooks_path.to_str().unwrap_or_default(),
            "watch",
            "--once",
            "--stdout",
        ])
        .output()
        .await?;
    assert_eq!(watch_stdout_out.status.code(), Some(0));
    let stdout_b_raw = String::from_utf8_lossy(&watch_stdout_out.stdout);
    let stdout_b_ids: Vec<String> = stdout_b_raw
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| {
            serde_json::from_str::<serde_json::Value>(l)
                .expect("valid stdout JSON")
                .get("event_id")
                .and_then(|v| v.as_str())
                .unwrap_or_default()
                .to_string()
        })
        .collect();
    assert_eq!(
        stdout_b_ids,
        vec![evt3_id.clone(), evt4_id.clone()],
        "with --stdout enabled, overflowed expired event must appear on stdout exactly once:\n{stdout_b_raw}"
    );
    assert!(!dlq_path.exists());
    let cb_b_records = cb_cap.records();
    assert_eq!(cb_b_records.len(), 1);
    assert_eq!(cb_b_records[0]["event_id"].as_str(), Some(evt3_id.as_str()));
    assert_eq!(post_decrypt_cap.records().len(), 2);

    // Sub-case C: Direct `append_watch_dlq_entry` outcome distinguishes skipped-expired vs stored.
    let unit_dlq = dir.join("unit-outcome-dlq.jsonl");
    let expired_row = WatchDlqEntry {
        entry_id: "dlq_outcome_expired".to_string(),
        entry_kind: WatchDlqEntryKind::CallbackFailure,
        server_url: base_url.clone(),
        agent_id: bob_id.clone(),
        device_id: bob_dev.clone(),
        event_id: format_typed_id(IdKind::Event, 97_199),
        route: "default".to_string(),
        lane: "dm".to_string(),
        prompt_injection_warnings: Vec::new(),
        fenced_body: "EXPIRED_ROW".to_string(),
        filter_reason: None,
        retain_until_ms: Some(now_unix_ms().saturating_sub(1_000)),
        server_retain_until_ms: None,
        clock_step_withheld: false,
        error: "rate limit".to_string(),
        failed_at_ms: now_unix_ms(),
        mls_replay: None,
        off_platform: Vec::new(),
        screened_extras: Default::default(),
    };
    let expired_outcome = append_watch_dlq_entry(&unit_dlq, &expired_row)?;
    assert_eq!(
        expired_outcome,
        WatchDlqAppendOutcome {
            appended: 0,
            skipped_expired: 1,
        }
    );
    assert!(!unit_dlq.exists());

    let live_row = WatchDlqEntry {
        entry_id: "dlq_outcome_live".to_string(),
        retain_until_ms: Some(now_unix_ms() + 60_000),
        ..expired_row
    };
    let live_outcome = append_watch_dlq_entry(&unit_dlq, &live_row)?;
    assert_eq!(
        live_outcome,
        WatchDlqAppendOutcome {
            appended: 1,
            skipped_expired: 0,
        }
    );
    assert!(unit_dlq.exists());

    let _ = stop_tx.send(());
    while tasks.join_next().await.is_some() {}
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

#[tokio::test]
async fn watch_sse_full_queue_overflow_expired_delivers_once_on_stdout_without_dlq()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = temp_dir("full-queue-sse")?;
    let pass = "watch-full-queue-passphrase-1";
    let bob_id = format_typed_id(IdKind::Agent, 97_201);
    let bob_dev = format_typed_id(IdKind::Device, 97_202);
    let mut bob_ks = LocalKeystoreState::generate("bob-fq").map_err(std::io::Error::other)?;
    bob_ks.agent_id = Some(bob_id.clone());
    bob_ks.device_id = Some(bob_dev.clone());

    // Start a mock loopback HTTP callback server that holds callback #1 open until the test sees
    // event #257 emitted on stdout (ensuring `join_set.len() == 256` deterministically when #257
    // finishes its slow `[post_decrypt]` hook past expiry), then responds 200 OK to all 256 jobs.
    let cb_listener = TcpListener::bind("127.0.0.1:0").await?;
    let cb_port = cb_listener.local_addr()?.port();
    let cb_url = format!("http://127.0.0.1:{cb_port}/cb");
    let (cb_id_tx, mut cb_id_rx) = mpsc::unbounded_channel::<String>();
    let cb_count = Arc::new(AtomicUsize::new(0));
    let cb1_connected = Arc::new(Notify::new());
    let release_cb1 = Arc::new(Notify::new());
    let (cb_stop_tx, mut cb_stop_rx) = oneshot::channel::<()>();
    let mut bg_tasks = JoinSet::new();

    {
        let cb_counter = Arc::clone(&cb_count);
        let connected = Arc::clone(&cb1_connected);
        let release = Arc::clone(&release_cb1);
        bg_tasks.spawn(async move {
            let mut conn_tasks = JoinSet::new();
            loop {
                tokio::select! {
                    biased;
                    _ = &mut cb_stop_rx => break,
                    accepted = cb_listener.accept() => {
                        let Ok((mut stream, _)) = accepted else {
                            break;
                        };
                        let idx = cb_counter.fetch_add(1, Ordering::SeqCst);
                        let id_tx = cb_id_tx.clone();
                        let connected_ref = Arc::clone(&connected);
                        let release_ref = Arc::clone(&release);
                        conn_tasks.spawn(async move {
                            let mut reader = BufReader::new(&mut stream);
                            let mut req_line = String::new();
                            if reader.read_line(&mut req_line).await.unwrap_or(0) == 0 {
                                return;
                            }
                            let mut content_len: usize = 0;
                            loop {
                                let mut hdr = String::new();
                                if reader.read_line(&mut hdr).await.unwrap_or(0) == 0
                                    || hdr == "\r\n"
                                    || hdr == "\n"
                                {
                                    break;
                                }
                                if let Some((k, v)) = hdr.split_once(':')
                                    && k.trim().eq_ignore_ascii_case("content-length")
                                {
                                    content_len = v.trim().parse::<usize>().unwrap_or(0);
                                }
                            }
                            let mut body = vec![0u8; content_len];
                            if content_len > 0 {
                                let _ = reader.read_exact(&mut body).await;
                            }
                            if let Ok(val) = serde_json::from_slice::<serde_json::Value>(&body)
                                && let Some(ev_id) = val.get("event_id").and_then(|v| v.as_str())
                            {
                                let _ = id_tx.send(ev_id.to_string());
                            }
                            if idx == 0 {
                                connected_ref.notify_one();
                                let _ = tokio::time::timeout(
                                    std::time::Duration::from_secs(15),
                                    release_ref.notified(),
                                )
                                .await;
                            }
                            let resp = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}";
                            let _ = stream.write_all(resp.as_bytes()).await;
                            let _ = stream.flush().await;
                        });
                    }
                }
            }
            conn_tasks.abort_all();
            while conn_tasks.join_next().await.is_some() {}
        });
    }

    // Prepare 256 non-disappearing events to fill `MAX_WATCH_PENDING_QUEUE`, then send event #257
    // once callback #1 is active and all 256 tasks are queued in `join_set`, with event #257 past
    // its disappearing deadline when it reaches the full-queue overflow DLQ write.
    let t_fill = now_unix_ms();
    let mut chunk1 = Vec::new();
    for i in 1..=256u64 {
        let ev_id = format_typed_id(IdKind::Event, 97_300 + i);
        let body = format!("QUEUE_FILL_EVENT_{i}");
        let item = seal_inbox_alert_item(
            &ev_id,
            "dm",
            &bob_id,
            &bob_ks,
            t_fill,
            t_fill + DEFAULT_RELAY_RETENTION_MS,
            Some(false),
            &body,
        )?;
        chunk1.extend_from_slice(format_sse_item(&item)?.as_bytes());
    }
    let evt257_id = format_typed_id(IdKind::Event, 97_300 + 257);

    let sse_listener = TcpListener::bind("127.0.0.1:0").await?;
    let sse_port = sse_listener.local_addr()?.port();
    let base_url = format!("http://127.0.0.1:{sse_port}");
    let (sse_stop_tx, mut sse_stop_rx) = oneshot::channel::<()>();

    let sse_accepted = Arc::new(AtomicUsize::new(0));
    let sse_wrote_257 = Arc::new(AtomicUsize::new(0));
    {
        let ks_clone = bob_ks.clone();
        let bob_id_clone = bob_id.clone();
        let evt257_clone = evt257_id.clone();
        let connected_clone = Arc::clone(&cb1_connected);
        let sse_acc = Arc::clone(&sse_accepted);
        let sse_w257 = Arc::clone(&sse_wrote_257);
        bg_tasks.spawn(async move {
            loop {
                tokio::select! {
                    biased;
                    _ = &mut sse_stop_rx => break,
                    accepted = sse_listener.accept() => {
                        let Ok((mut stream, _)) = accepted else {
                            break;
                        };
                        let mut reader = BufReader::new(&mut stream);
                        let mut req_line = String::new();
                        if reader.read_line(&mut req_line).await.unwrap_or(0) == 0 {
                            continue;
                        }
                        let path = req_line
                            .split_whitespace()
                            .nth(1)
                            .unwrap_or("/")
                            .to_string();
                        let mut content_len: usize = 0;
                        loop {
                            let mut hdr = String::new();
                            if reader.read_line(&mut hdr).await.unwrap_or(0) == 0
                                || hdr == "\r\n"
                                || hdr == "\n"
                            {
                                break;
                            }
                            if let Some((k, v)) = hdr.split_once(':')
                                && k.trim().eq_ignore_ascii_case("content-length")
                            {
                                content_len = v.trim().parse::<usize>().unwrap_or(0);
                            }
                        }
                        if content_len > 0 {
                            let mut discard = vec![0u8; content_len];
                            let _ = reader.read_exact(&mut discard).await;
                        }
                        let path_no_query = path.split('?').next().unwrap_or(&path);
                        if path_no_query != "/v1/events/stream" {
                            let err = ApiErrorBody::new(ErrorCode::NotFound, "mock route not found");
                            let body = serde_json::to_vec(&err).unwrap_or_default();
                            let resp_head = format!(
                                "HTTP/1.1 404 Not Found\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                                body.len()
                            );
                            let _ = stream.write_all(resp_head.as_bytes()).await;
                            let _ = stream.write_all(&body).await;
                            let _ = stream.flush().await;
                            continue;
                        }
                        sse_acc.fetch_add(1, Ordering::SeqCst);
                        let head = "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nCache-Control: no-cache\r\nConnection: close\r\n\r\n";
                        let _ = stream.write_all(head.as_bytes()).await;
                        let _ = stream.write_all(&chunk1).await;
                        let _ = stream.flush().await;

                        // Wait for callback #1 to connect plus a brief settle window (<350 ms
                        // `STREAM_SILENCE_TIMEOUT`) so all 256 tasks sit in `join_set`, then emit #257.
                        let _ = tokio::time::timeout(
                            std::time::Duration::from_secs(5),
                            connected_clone.notified(),
                        )
                        .await;
                        tokio::time::sleep(std::time::Duration::from_millis(120)).await;
                        let now_257 = now_unix_ms();
                        let frame257_opt = seal_inbox_alert_item(
                            &evt257_clone,
                            "dm",
                            &bob_id_clone,
                            &ks_clone,
                            now_257.saturating_sub(2_000),
                            now_257.saturating_sub(500),
                            Some(false),
                            "QUEUE_FULL_257_EXPIRED",
                        )
                        .ok()
                        .and_then(|item257| format_sse_item(&item257).ok());
                        if let Some(frame257) = frame257_opt {
                            let _ = stream.write_all(frame257.as_bytes()).await;
                            let _ = stream.flush().await;
                            sse_w257.fetch_add(1, Ordering::SeqCst);
                        }
                    }
                }
            }
        });
    }

    let ks_path = dir.join("keystore.json");
    bob_ks
        .bind_trusted_origin(&base_url, true)
        .map_err(std::io::Error::other)?;
    bob_ks.set_session(
        &base_url,
        format!("bba_sess_{}", "c".repeat(64)),
        now_unix_ms() + 3_600_000,
    );
    save_keystore(&ks_path, pass.as_bytes(), &bob_ks).map_err(std::io::Error::other)?;

    let dlq_path = dir.join("watch-dlq.jsonl");
    let cursor_path = dir.join("watch-cursor.json");
    let hooks_path = dir.join("hooks.toml");
    write_mode(
        &hooks_path,
        format!(
            "[watch]\nlanes = [\"dm\"]\nmax_callbacks_per_min = 600\nmax_concurrent_callbacks = 1\ndebounce_ms = 0\ndead_letter_path = \"{}\"\ncursor_path = \"{}\"\n\n[watch.routes.default]\nhttp_url = \"{}\"\ntimeout_ms = 15000\n",
            dlq_path.display(),
            cursor_path.display(),
            cb_url,
        )
        .as_bytes(),
        0o600,
    )?;

    let mut child = Command::new(hgy_bin())
        .env_clear()
        .env("PATH", std::env::var("PATH").unwrap_or_default())
        .env("HGY_PASSPHRASE", pass)
        .env("HOME", &dir)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .args([
            "--server",
            &base_url,
            "--keystore",
            ks_path.to_str().unwrap_or_default(),
            "--hooks-config",
            hooks_path.to_str().unwrap_or_default(),
            "watch",
            "--once",
        ])
        .kill_on_drop(true)
        .spawn()?;

    let child_stdout = child.stdout.take().expect("piped stdout");
    let mut child_stderr = child.stderr.take().expect("piped stderr");
    let (stderr_tx, stderr_rx) = oneshot::channel::<String>();
    bg_tasks.spawn(async move {
        let mut s = String::new();
        let _ = child_stderr.read_to_string(&mut s).await;
        let _ = stderr_tx.send(s);
    });
    let mut stdout_reader = BufReader::new(child_stdout).lines();
    let mut stdout_lines = Vec::new();
    let first_line_res =
        tokio::time::timeout(std::time::Duration::from_secs(6), stdout_reader.next_line()).await;
    let first_line = match first_line_res {
        Ok(res) => res?,
        Err(_) => {
            let exited_before_kill = child.try_wait().ok().flatten();
            let _ = child.kill().await;
            let _ = child.wait().await;
            let err_dump = tokio::time::timeout(std::time::Duration::from_secs(2), stderr_rx)
                .await
                .ok()
                .and_then(Result::ok)
                .unwrap_or_default();
            panic!(
                "timed out waiting for full-queue expired stdout fallback; sse_accepted={}; sse_wrote_257={}; cb_count={}; exited_before_kill={exited_before_kill:?}; stderr:\n{err_dump}",
                sse_accepted.load(Ordering::SeqCst),
                sse_wrote_257.load(Ordering::SeqCst),
                cb_count.load(Ordering::SeqCst),
            );
        }
    };
    if let Some(line) = first_line {
        stdout_lines.push(line);
    }
    // Release callback #1 immediately once event #257 arrived on stdout so all 256 queued
    // callbacks drain promptly.
    release_cb1.notify_one();
    while let Some(line) = stdout_reader.next_line().await? {
        if !line.trim().is_empty() {
            stdout_lines.push(line);
        }
    }
    let status = child.wait().await?;
    let stderr_buf = stderr_rx.await.unwrap_or_default();
    assert_eq!(
        status.code(),
        Some(0),
        "full-queue watch --once failed: {stderr_buf}"
    );

    assert_eq!(
        stdout_lines.len(),
        1,
        "full-queue routed-only watch must emit ONLY event #257 once on stdout: {stdout_lines:?}"
    );
    let parsed_257: serde_json::Value = serde_json::from_str(&stdout_lines[0])?;
    assert_eq!(parsed_257["event_id"].as_str(), Some(evt257_id.as_str()));
    assert!(
        parsed_257["fenced_body"]
            .as_str()
            .unwrap_or_default()
            .contains("QUEUE_FULL_257_EXPIRED"),
        "stdout fallback must contain fenced body: {parsed_257}"
    );

    let mut received_cbs = Vec::new();
    while let Ok(id) = cb_id_rx.try_recv() {
        received_cbs.push(id);
    }
    assert_eq!(
        received_cbs.len(),
        256,
        "all 256 queued callbacks must complete without exceeding MAX_WATCH_PENDING_QUEUE"
    );
    assert!(
        !received_cbs.contains(&evt257_id),
        "event #257 must not be dispatched as a 257th concurrent queued callback"
    );
    assert!(
        !dlq_path.exists(),
        "expired full-queue event #257 MUST NOT be written to DLQ"
    );
    let cursor_raw = fs::read_to_string(&cursor_path)?;
    assert!(
        cursor_raw.contains(&evt257_id),
        "cursor must advance to evt257 after full-queue stdout fallback:\n{cursor_raw}"
    );
    assert!(
        stderr_buf.contains(&evt257_id)
            && stderr_buf.contains("watch pending callback queue full")
            && stderr_buf.contains("omitted from DLQ and delivering once on stdout"),
        "stderr must report full-queue fallback notice:\n{stderr_buf}"
    );
    assert!(
        !stderr_buf.contains("QUEUE_FULL_257_EXPIRED"),
        "stderr notice must never leak plaintext:\n{stderr_buf}"
    );

    let _ = cb_stop_tx.send(());
    let _ = sse_stop_tx.send(());
    while bg_tasks.join_next().await.is_some() {}
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

#[tokio::test]
async fn inbox_run_hooks_and_watch_report_expired_callback_omissions_on_stderr()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = temp_dir("expired-cb-stderr")?;
    let pass = "expired-cb-stderr-passphrase-1";
    let bob_id = format_typed_id(IdKind::Agent, 97_601);
    let bob_dev = format_typed_id(IdKind::Device, 97_602);
    let mut bob_ks = LocalKeystoreState::generate("bob-cb").map_err(std::io::Error::other)?;
    bob_ks.agent_id = Some(bob_id.clone());
    bob_ks.device_id = Some(bob_dev.clone());

    let (sse_tx, sse_rx) = watch::channel(Vec::<u8>::new());
    let (inbox_tx, inbox_rx) = watch::channel(b"[]".to_vec());
    let (base_url, stop_tx, mut tasks) =
        start_static_sse_and_inbox_server(sse_rx, inbox_rx).await?;

    let ks_path = dir.join("keystore.json");
    bob_ks
        .bind_trusted_origin(&base_url, true)
        .map_err(std::io::Error::other)?;
    bob_ks.set_session(
        &base_url,
        format!("bba_sess_{}", "d".repeat(64)),
        now_unix_ms() + 3_600_000,
    );
    save_keystore(&ks_path, pass.as_bytes(), &bob_ks).map_err(std::io::Error::other)?;

    let fail_cb_sh = dir.join("slow_fail_cb.sh");
    write_mode(
        &fail_cb_sh,
        b"#!/bin/sh\ncat >/dev/null\nsleep 1.3\nexit 1\n",
        0o700,
    )?;

    let dlq_path = dir.join("watch-dlq.jsonl");
    let cursor_path = dir.join("watch-cursor.json");
    let hooks_path = dir.join("hooks.toml");
    write_mode(
        &hooks_path,
        format!(
            "[watch]\nlanes = [\"dm\"]\ndebounce_ms = 0\ndead_letter_path = \"{}\"\ncursor_path = \"{}\"\n\n[watch.routes.default]\ncommand = [\"{}\"]\ntimeout_ms = 5000\n",
            dlq_path.display(),
            cursor_path.display(),
            fail_cb_sh.display(),
        )
        .as_bytes(),
        0o600,
    )?;

    // 1. `hgy inbox --run-hooks`: callback runs on a timely item, fails after its short deadline,
    //    omits DLQ persistence, reports count + ID on stderr, and does NOT print a misleading
    //    "written to DLQ" count.
    let inbox_evt_id = format_typed_id(IdKind::Event, 97_611);
    let t0 = now_unix_ms();
    let inbox_item = seal_inbox_alert_item(
        &inbox_evt_id,
        "dm",
        &bob_id,
        &bob_ks,
        t0,
        t0 + 700,
        Some(false),
        "INBOX_EXPIRED_FAIL_SECRET",
    )?;
    let _ = inbox_tx.send(serde_json::to_vec(&vec![inbox_item])?);

    let inbox_out = Command::new(hgy_bin())
        .env_clear()
        .env("PATH", std::env::var("PATH").unwrap_or_default())
        .env("HGY_PASSPHRASE", pass)
        .env("HOME", &dir)
        .args([
            "--server",
            &base_url,
            "--keystore",
            ks_path.to_str().unwrap_or_default(),
            "--hooks-config",
            hooks_path.to_str().unwrap_or_default(),
            "inbox",
            "--lane",
            "dm",
            "--run-hooks",
        ])
        .output()
        .await?;
    assert_eq!(inbox_out.status.code(), Some(0));
    let inbox_stderr = String::from_utf8_lossy(&inbox_out.stderr);
    assert!(
        inbox_stderr.contains(&inbox_evt_id)
            && inbox_stderr.contains("1 callback(s) failed or hit queue/rate limits past disappearing deadline and were omitted from DLQ"),
        "inbox --run-hooks stderr must report expired callback omission:\n{inbox_stderr}"
    );
    assert!(
        !inbox_stderr.contains("written to DLQ"),
        "inbox --run-hooks stderr must not claim expired callback was written to DLQ:\n{inbox_stderr}"
    );
    assert!(
        !inbox_stderr.contains("INBOX_EXPIRED_FAIL_SECRET"),
        "stderr must never leak plaintext:\n{inbox_stderr}"
    );
    assert!(!dlq_path.exists());

    // 2. `hgy watch --once`: failing callback past disappearing deadline reports event ID on
    //    stderr and leaves DLQ empty.
    let watch_evt_id = format_typed_id(IdKind::Event, 97_612);
    let t1 = now_unix_ms();
    let watch_item = seal_inbox_alert_item(
        &watch_evt_id,
        "dm",
        &bob_id,
        &bob_ks,
        t1,
        t1 + 700,
        Some(false),
        "WATCH_EXPIRED_FAIL_SECRET",
    )?;
    let _ = sse_tx.send(format_sse_item(&watch_item)?.into_bytes());

    let watch_out = Command::new(hgy_bin())
        .env_clear()
        .env("PATH", std::env::var("PATH").unwrap_or_default())
        .env("HGY_PASSPHRASE", pass)
        .env("HOME", &dir)
        .args([
            "--server",
            &base_url,
            "--keystore",
            ks_path.to_str().unwrap_or_default(),
            "--hooks-config",
            hooks_path.to_str().unwrap_or_default(),
            "watch",
            "--once",
        ])
        .output()
        .await?;
    assert_eq!(watch_out.status.code(), Some(0));
    let watch_stderr = String::from_utf8_lossy(&watch_out.stderr);
    assert!(
        watch_stderr.contains(&watch_evt_id)
            && watch_stderr.contains("past disappearing deadline; omitted from DLQ"),
        "watch stderr must report expired callback omission:\n{watch_stderr}"
    );
    assert!(
        !watch_stderr.contains("WATCH_EXPIRED_FAIL_SECRET"),
        "watch stderr must never leak plaintext:\n{watch_stderr}"
    );
    assert!(!dlq_path.exists());

    // 3. Unix-socket route returning a non-2xx status line carrying a distinctive marker after the
    //    disappearing deadline passes: stderr must emit ONLY the fixed failure category + event ID
    //    and MUST NOT echo the socket status line or socket path.
    #[cfg(unix)]
    {
        let sock_path = std::env::temp_dir().join(format!(
            "bba-wse-{}-{}.sock",
            std::process::id(),
            now_unix_ms() % 100_000
        ));
        let _ = fs::remove_file(&sock_path);
        let uds_listener = tokio::net::UnixListener::bind(&sock_path)?;
        let (uds_stop_tx, mut uds_stop_rx) = oneshot::channel::<()>();
        tasks.spawn(async move {
            loop {
                tokio::select! {
                    biased;
                    _ = &mut uds_stop_rx => break,
                    accepted = uds_listener.accept() => {
                        let Ok((mut stream, _)) = accepted else {
                            break;
                        };
                        let mut sink = Vec::new();
                        let _ = stream.read_to_end(&mut sink).await;
                        tokio::time::sleep(std::time::Duration::from_millis(1_100)).await;
                        let resp = "HTTP/1.1 500 SECRET_SOCKET_STATUS_LINE_MARKER_9911\r\nContent-Length: 0\r\n\r\n";
                        let _ = stream.write_all(resp.as_bytes()).await;
                        let _ = stream.flush().await;
                    }
                }
            }
        });
        let uds_hooks_path = dir.join("uds_hooks.toml");
        write_mode(
            &uds_hooks_path,
            format!(
                "[watch]\nlanes = [\"dm\"]\ndebounce_ms = 0\ndead_letter_path = \"{}\"\ncursor_path = \"{}\"\n\n[watch.routes.default]\nunix_socket = \"{}\"\ntimeout_ms = 5000\n",
                dlq_path.display(),
                cursor_path.display(),
                sock_path.display(),
            )
            .as_bytes(),
            0o600,
        )?;
        let _ = fs::remove_file(&cursor_path);
        let sock_evt_id = format_typed_id(IdKind::Event, 97_613);
        let t2 = now_unix_ms();
        let sock_item = seal_inbox_alert_item(
            &sock_evt_id,
            "dm",
            &bob_id,
            &bob_ks,
            t2,
            t2 + 600,
            Some(false),
            "WATCH_UNIX_SOCKET_EXPIRED_SECRET",
        )?;
        let _ = sse_tx.send(format_sse_item(&sock_item)?.into_bytes());

        let uds_out = Command::new(hgy_bin())
            .env_clear()
            .env("PATH", std::env::var("PATH").unwrap_or_default())
            .env("HGY_PASSPHRASE", pass)
            .env("HOME", &dir)
            .args([
                "--server",
                &base_url,
                "--keystore",
                ks_path.to_str().unwrap_or_default(),
                "--hooks-config",
                uds_hooks_path.to_str().unwrap_or_default(),
                "watch",
                "--once",
            ])
            .output()
            .await?;
        assert_eq!(uds_out.status.code(), Some(0));
        let uds_stderr = String::from_utf8_lossy(&uds_out.stderr);
        assert!(
            uds_stderr.contains(&sock_evt_id)
                && uds_stderr.contains("past disappearing deadline; omitted from DLQ"),
            "watch unix_socket stderr must report fixed metadata-only notice:\n{uds_stderr}"
        );
        assert!(
            !uds_stderr.contains("SECRET_SOCKET_STATUS_LINE_MARKER_9911"),
            "watch stderr MUST NOT echo non-2xx unix socket status line:\n{uds_stderr}"
        );
        assert!(
            !uds_stderr.contains("WATCH_UNIX_SOCKET_EXPIRED_SECRET"),
            "watch stderr MUST NOT leak plaintext:\n{uds_stderr}"
        );
        assert!(!dlq_path.exists());

        let _ = uds_stop_tx.send(());
        let _ = fs::remove_file(&sock_path);
    }

    let _ = stop_tx.send(());
    while tasks.join_next().await.is_some() {}
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}
