//! An `unstaged_burned` recovery row (a burned MLS inbox item `hgy inbox` saved because this device
//! couldn't stage it) honors the burned 15-minute clamp at read time: a default `hgy inbox --json`
//! against a server with nothing waiting shows a row saved a minute ago (unfiltered, with its group
//! message ID), while a row saved 20 minutes ago is neither shown nor kept in the store.

#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    reason = "E2E test assertions"
)]

use bba_cli::inbox_recovery::{
    InboxRecoveryContext, UNSTAGED_BURNED_REASON, load_recovered_inbox_items_for_lane,
    save_suppressed_inbox_items_with_cursors_cached,
};
use bba_cli::keystore::{LocalKeystoreState, save_keystore};
use bba_proto::{
    ApiErrorBody, CipherSuiteId, DmListResponseDto, ErrorCode, IdKind, SealedInboxItemDto,
    b64_encode, format_typed_id,
};
use serde_json::Value;
use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;
use tokio::io::{AsyncBufReadExt as _, AsyncWriteExt as _, BufReader};
use tokio::net::TcpListener;
use tokio::process::Command;
use tokio::sync::oneshot;
use tokio::task::JoinSet;

const MINUTE_MS: u64 = 60_000;

fn hgy_bin() -> &'static str {
    env!("CARGO_BIN_EXE_hgy")
}

fn now_unix_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

fn temp_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "bba-unstaged-burned-{tag}-{}-{}",
        std::process::id(),
        now_unix_ms()
    ));
    fs::create_dir_all(&dir).expect("temp dir");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).expect("chmod temp dir");
    }
    dir
}

fn format_imf_fixdate(unix_ms: u64) -> String {
    let secs = unix_ms / 1_000;
    let days = i64::try_from(secs / 86_400).unwrap();
    let rem = secs % 86_400;
    let hour = rem / 3_600;
    let min = (rem % 3_600) / 60;
    let sec = rem % 60;
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = u64::try_from(z - era * 146_097).unwrap();
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = i64::try_from(yoe).unwrap() + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + i64::from(month <= 2);
    let dow_idx = usize::try_from((days + 4).rem_euclid(7)).unwrap();
    const DOW: [&str; 7] = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"];
    const MON: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    format!(
        "{}, {:02} {} {:04} {:02}:{:02}:{:02} GMT",
        DOW[dow_idx],
        day,
        MON[usize::try_from(month - 1).unwrap()],
        year,
        hour,
        min,
        sec
    )
}

/// A mock hg server: `HEAD /v1` answers with a `Date`, `GET /v1/inbox` returns `[]`, a path in
/// `routes` returns its answer, and any other path `404 NOT_FOUND`.
async fn start_mock_server(
    listener: TcpListener,
    routes: BTreeMap<String, (u16, Vec<u8>)>,
) -> (oneshot::Sender<()>, JoinSet<()>) {
    let (stop_tx, mut stop_rx) = oneshot::channel::<()>();
    let mut tasks = JoinSet::new();
    tasks.spawn(async move {
        loop {
            tokio::select! {
                biased;
                _ = &mut stop_rx => break,
                accepted = listener.accept() => {
                    let Ok((mut stream, _)) = accepted else {
                        break;
                    };
                    let mut reader = BufReader::new(&mut stream);
                    let mut req_line = String::new();
                    if reader.read_line(&mut req_line).await.unwrap_or(0) == 0 {
                        continue;
                    }
                    let mut req_parts = req_line.split_whitespace();
                    let method = req_parts.next().unwrap_or("GET").to_string();
                    let path = req_parts.next().unwrap_or("/").to_string();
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
                    let date_hdr = format_imf_fixdate(now_unix_ms());
                    if method == "HEAD" && path_no_query == "/v1" {
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nDate: {date_hdr}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                        );
                        let _ = stream.write_all(resp.as_bytes()).await;
                        let _ = stream.flush().await;
                        continue;
                    }
                    let (status, body) = if path_no_query == "/v1/inbox" {
                        (200, b"[]".to_vec())
                    } else {
                        routes
                            .get(&path)
                            .or_else(|| routes.get(path_no_query))
                            .cloned()
                            .unwrap_or_else(|| {
                                let err = ApiErrorBody::new(ErrorCode::NotFound, "mock route not found");
                                (404, serde_json::to_vec(&err).unwrap_or_default())
                            })
                    };
                    let reason = match status {
                        200 => "OK",
                        404 => "Not Found",
                        _ => "Error",
                    };
                    let resp_head = format!(
                        "HTTP/1.1 {status} {reason}\r\nDate: {date_hdr}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        body.len()
                    );
                    let _ = stream.write_all(resp_head.as_bytes()).await;
                    let _ = stream.write_all(&body).await;
                    let _ = stream.flush().await;
                }
            }
        }
    });
    (stop_tx, tasks)
}

#[tokio::test]
async fn unstaged_burned_recovery_row_honors_the_burned_clamp_at_read_time() {
    let dir = temp_dir("clamp");
    let pass = "unstaged-burned-clamp-pass-77";
    let ks_path = dir.join("keystore.json");
    // This device holds no MLS state: nothing can be staged or decrypted.
    let mls_path = dir.join("mls-state.enc");

    let bob_id = format_typed_id(IdKind::Agent, 5_701);
    let bob_dev = format_typed_id(IdKind::Device, 6_701);
    let chn_id = format_typed_id(IdKind::Channel, 8_701);

    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let base_url = format!("http://{}", listener.local_addr().expect("local addr"));
    let mut routes: BTreeMap<String, (u16, Vec<u8>)> = BTreeMap::new();
    routes.insert(
        "/v1/dms".to_string(),
        (
            200,
            serde_json::to_vec(&DmListResponseDto {
                dms: Vec::new(),
                next_cursor: None,
            })
            .unwrap(),
        ),
    );
    let (stop_tx, mut tasks) = start_mock_server(listener, routes).await;

    let now = now_unix_ms();
    let mut bob_ks = LocalKeystoreState::generate("bob-dev").expect("generate keystore");
    bob_ks.agent_id = Some(bob_id.clone());
    bob_ks.device_id = Some(bob_dev.clone());
    bob_ks
        .bind_trusted_origin(&base_url, true)
        .expect("bind origin");
    bob_ks.set_session(
        &base_url,
        format!("bba_sess_{}", "d".repeat(64)),
        now + 3_600_000,
    );
    save_keystore(&ks_path, pass.as_bytes(), &bob_ks).expect("save keystore");

    let burned_item = |event_raw: u64, msg_raw: u64, at_ms: u64| SealedInboxItemDto {
        event_id: format_typed_id(IdKind::Event, event_raw),
        lane: "dm".to_string(),
        silent: false,
        created_at_ms: at_ms,
        expires_at_ms: at_ms,
        cipher_suite: CipherSuiteId::MlsPqCnsa2Level5,
        encapsulated_key_b64: String::new(),
        ciphertext_b64: b64_encode(format!("opaque-burned-mls-{event_raw}").as_bytes()),
        device_seals: Vec::new(),
        envelope_kind: Some("mls_group".to_string()),
        context_id: Some(chn_id.clone()),
        dm_initiator_agent_id: None,
        dm_recipient_agent_id: None,
        burned_on_read: Some(true),
        disappearing: Some(true),
        msg_id: Some(format_typed_id(IdKind::Event, msg_raw)),
    };
    let ctx_at = |now_ms: u64| InboxRecoveryContext {
        keystore_path: &ks_path,
        passphrase: pass.as_bytes(),
        agent_id: &bob_id,
        device_id: &bob_dev,
        trusted_origin: &base_url,
        now_ms,
    };
    let save = |item: SealedInboxItemDto, saved_at_ms: u64| {
        save_suppressed_inbox_items_with_cursors_cached(
            &ctx_at(saved_at_ms),
            &[(item, UNSTAGED_BURNED_REASON.to_string(), Vec::new())],
            None,
            None,
        )
        .expect("save unstaged burned row");
    };

    // The fresh row first: saving the old one at its own (earlier) time keeps both on disk.
    let fresh_at = now - MINUTE_MS;
    let old_at = now - 20 * MINUTE_MS;
    let fresh = burned_item(97_002, 97_102, fresh_at);
    let old = burned_item(97_001, 97_101, old_at);
    let fresh_id = fresh.event_id.clone();
    let fresh_msg_id = fresh.msg_id.clone().unwrap();
    let old_id = old.event_id.clone();
    save(fresh, fresh_at);
    save(old, old_at);
    // Seen from just after the old row was saved, both rows are on disk.
    let stored_ids = |rows: Vec<bba_cli::inbox_recovery::RecoveredSuppressedInboxItem>| {
        let mut ids: Vec<String> = rows.into_iter().map(|r| r.item.event_id).collect();
        ids.sort();
        ids
    };
    let mut both = vec![old_id.clone(), fresh_id.clone()];
    both.sort();
    assert_eq!(
        stored_ids(
            load_recovered_inbox_items_for_lane(&ctx_at(old_at + MINUTE_MS), "dm", None)
                .expect("load rows")
        ),
        both,
        "both rows are stored before the read"
    );

    // A default read with nothing waiting on the server.
    let out = Command::new(hgy_bin())
        .env_clear()
        .env("HGY_PASSPHRASE", pass)
        .env("HOME", &dir)
        .env("PATH", std::env::var("PATH").unwrap_or_default())
        .args([
            "--server",
            &base_url,
            "--keystore",
            ks_path.to_str().unwrap(),
            "--mls-state",
            mls_path.to_str().unwrap(),
            "--json",
            "inbox",
            "--lane",
            "dm",
        ])
        .output()
        .await
        .expect("spawn hgy");
    assert_eq!(
        out.status.code(),
        Some(0),
        "hgy inbox failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let items: Vec<Value> = serde_json::from_slice(&out.stdout)
        .unwrap_or_else(|e| panic!("inbox JSON ({e}): {}", String::from_utf8_lossy(&out.stdout)));
    assert!(
        !items
            .iter()
            .any(|i| i["event_id"].as_str() == Some(old_id.as_str())),
        "a row past its burned 15-minute clamp is not shown: {items:?}"
    );
    let shown = items
        .iter()
        .find(|i| i["event_id"].as_str() == Some(fresh_id.as_str()))
        .unwrap_or_else(|| panic!("the fresh row shows on a default read: {items:?}"));
    assert!(
        shown.get("filtered").is_none(),
        "a delivery retry is not filtered: {shown}"
    );
    assert_eq!(shown["burned_on_read"], Value::Bool(true), "{shown}");
    assert_eq!(
        shown["msg_id"].as_str(),
        Some(fresh_msg_id.as_str()),
        "the recovered row keeps its group message ID: {shown}"
    );

    // The read pruned the old row from disk: seen from just after it was saved, it is gone, and
    // the fresh row (never shown with text here) is still kept.
    assert_eq!(
        stored_ids(
            load_recovered_inbox_items_for_lane(&ctx_at(old_at + MINUTE_MS), "dm", None)
                .expect("load rows")
        ),
        vec![fresh_id.clone()],
        "the expired row is gone from the store; the fresh one stays"
    );

    let _ = stop_tx.send(());
    while tasks.join_next().await.is_some() {}
    let _ = fs::remove_dir_all(&dir);
}
