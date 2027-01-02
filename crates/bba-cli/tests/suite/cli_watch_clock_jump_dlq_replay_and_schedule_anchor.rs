//! Integration and mock-HTTP CLI tests for:
//! 1. Deferred clock-jump SSE reconnect across split-frame events (`cmd_watch`): simulating a
//!    `+10 min` wall-clock jump at Frame 1 while `SseStreamParser` holds the first half of a
//!    burned `burned_on_read = true` event must complete and deliver the event ONCE on Frame 2
//!    before reconnecting with `Last-Event-ID` onto an empty backlog.
//! 2. Fast-clock NTP correction on `watch-dlq.jsonl` (`--replay-dlq` and `hgy watch` SSE connect):
//!    persisting `server_retain_until_ms` prunes expired disappearing callbacks (zero delivery)
//!    while replaying live disappearing and ordinary untimed controls; when offline with
//!    `now < failed_at_ms`, expiring rows are withheld fail-closed while ordinary untimed rows
//!    still replay.
//! 3. Header-arrival HTTP `Date` anchoring on `hgy dm schedule` (`POST /v1/dms/{id}/scheduled`):
//!    a 4.5-second delayed JSON body does not stretch the cached scheduled-DM local expiry cutoff.

use crate::common::callback_capture::CallbackCapture;
use crate::common::files::{now_unix_ms, temp_dir, write_mode};
use crate::common::http1::format_imf_fixdate;
use crate::common::run::hgy_bin;
#[cfg(all(unix, feature = "test-doubles"))]
use crate::common::sender_statements::{sender_keystore, sign_inbox_request};
use crate::common::settings_slots::sealed_slot;
use crate::common::shown_keys::keys_answer;
use bba_cli::hooks_state::{
    WatchDlqEntry, WatchDlqEntryKind, callback_failure_retain_deadlines_for_item_at_server_time,
    claim_watch_dlq_batch_at_server_time, commit_watch_dlq_replay_at_server_time,
};
use bba_cli::keystore::{LocalKeystoreState, save_keystore};
use bba_cli::mls_state::{acquire_mls_state_lock, load_or_init_mls_state};
#[cfg(all(unix, feature = "test-doubles"))]
use bba_cli::run_watch_with_clock_and_shutdown;
use bba_crypto::{ExpectedMlsDeviceIdentity, MlsAgentClient};
#[cfg(all(unix, feature = "test-doubles"))]
use bba_crypto::{HpkePublicKey, PqHpkeBox};
use bba_proto::{
    ApiErrorBody, DmListResponseDto, DmStatus, DmViewDto, ErrorCode, IdKind, PersonalMutesStateV1,
    PersonalStateViewDto, ScheduledDmViewDto, format_typed_id,
};
#[cfg(all(unix, feature = "test-doubles"))]
use bba_proto::{SealedInboxItemDto, b64_encode};
use serde_json::Value;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::sync::Arc;
#[cfg(all(unix, feature = "test-doubles"))]
use std::sync::atomic::AtomicU64;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;
use tokio::io::{AsyncBufReadExt as _, AsyncReadExt as _, AsyncWriteExt as _, BufReader};
use tokio::net::TcpListener;
use tokio::process::Command;
use tokio::sync::oneshot;
use tokio::task::JoinSet;

#[cfg(all(unix, feature = "test-doubles"))]
#[allow(
    clippy::too_many_arguments,
    reason = "test helper building a sealed dm_request inbox envelope with explicit expiry and burned_on_read"
)]
fn seal_dm_request_item(
    event_id: &str,
    dm_id: &str,
    sender: &LocalKeystoreState,
    recipient_agent_id: &str,
    recipient_ks: &LocalKeystoreState,
    created_at_ms: u64,
    expires_at_ms: u64,
    burned_on_read: Option<bool>,
    plaintext_body: &str,
) -> Result<SealedInboxItemDto, Box<dyn std::error::Error>> {
    let sender_agent_id = sender.agent_id.as_deref().ok_or("the sender's ID")?;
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
        expires_at_ms,
        cipher_suite: recipient_ks.device.hpke_suite,
        encapsulated_key_b64: b64_encode(&enc),
        ciphertext_b64: b64_encode(&ct),
        device_seals: Vec::new(),
        envelope_kind: Some("dm_request".to_string()),
        context_id: Some(dm_id.to_string()),
        dm_initiator_agent_id: Some(sender_agent_id.to_string()),
        dm_recipient_agent_id: Some(recipient_agent_id.to_string()),
        burned_on_read,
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
    mutes: &PersonalMutesStateV1,
) -> Result<PersonalStateViewDto, Box<dyn std::error::Error>> {
    let plain = serde_json::to_vec(mutes)?;
    Ok(sealed_slot(
        bob_ks,
        (bob_agent_id, bob_device_id),
        "mutes",
        1,
        &plain,
    ))
}

/// Simulates a `+10 min` wall-clock jump at Frame 1 while `SseStreamParser` holds only the first
/// half of a burned `burned_on_read = true` SSE event:
/// - `cmd_watch` MUST NOT break or discard the partial buffer on Frame 1.
/// - Frame 2 completes the event, delivers it ONCE to the callback, flushes the cursor, and THEN
///   triggers the deferred clock reconnect carrying `Last-Event-ID: <evt_id>` against an empty
///   backlog on Connection 2.
#[cfg(all(unix, feature = "test-doubles"))]
#[tokio::test]
async fn watch_sse_split_frame_clock_jump_delivers_once_before_deferred_reconnect()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = temp_dir("split-sse-jump")?;
    let pass = "split-sse-jump-pass-42";
    let ks_path = dir.join("keystore.json");
    let mls_path = dir.join("mls-state.enc");
    let hooks_path = dir.join("hooks.toml");
    let dlq_path = dir.join("watch-dlq.jsonl");
    let cursor_path = dir.join("watch-cursor.json");
    let cb_cap = CallbackCapture::new(&dir, "cb-deliveries-capture");
    let cb_script = dir.join("cb.sh");
    write_mode(
        &cb_script,
        format!("#!/bin/sh\n{}", cb_cap.shell_capture_stdin()).as_bytes(),
        0o700,
    )?;
    write_mode(
        &hooks_path,
        format!(
            "[watch]\nlanes = [\"dm\"]\ndead_letter_path = \"{}\"\ncursor_path = \"{}\"\n\n[watch.routes.default]\ncommand = [\"{}\"]\ntimeout_ms = 5000\n",
            dlq_path.display(),
            cursor_path.display(),
            cb_script.display(),
        )
        .as_bytes(),
        0o600,
    )?;

    let alice_id = format_typed_id(IdKind::Agent, 94_101);
    let alice_ks = sender_keystore(&alice_id);
    let bob_id = format_typed_id(IdKind::Agent, 94_102);
    let bob_dev_id = format_typed_id(IdKind::Device, 94_202);
    let dm_id = format_typed_id(IdKind::Dm, 94_301);
    let evt_id = format_typed_id(IdKind::Event, 94_901);

    let mut bob_ks =
        LocalKeystoreState::generate("bob-split-sse-dev").map_err(std::io::Error::other)?;
    bob_ks.agent_id = Some(bob_id.clone());
    crate::common::certified_keystore::certify_own_device(&mut bob_ks)?;
    bob_ks.device_id = Some(bob_dev_id.clone());

    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let base_url = format!("http://{}", listener.local_addr()?);
    let start_now = now_unix_ms();
    bob_ks
        .bind_trusted_origin(&base_url, true)
        .map_err(std::io::Error::other)?;
    bob_ks.set_session(
        &base_url,
        format!("bba_sess_{}", "a".repeat(64)),
        start_now + 3_600_000,
    );
    save_keystore(&ks_path, pass.as_bytes(), &bob_ks).map_err(std::io::Error::other)?;

    let mutes_body = serde_json::to_vec(&seal_mutes_view(
        &bob_ks,
        &bob_id,
        &bob_dev_id,
        &PersonalMutesStateV1::default(),
    )?)?;
    let burned_item = seal_dm_request_item(
        &evt_id,
        &dm_id,
        &alice_ks,
        &bob_id,
        &bob_ks,
        start_now,
        start_now,
        Some(true),
        "SPLIT_FRAME_BURNED_EVENT_BODY",
    )?;
    let alice_keys_path = format!("/v1/agents/{alice_id}/keys");
    let alice_keys = serde_json::to_vec(&keys_answer(&alice_ks))?;
    let full_sse_event = format!(
        "id: {evt_id}\ndata: {}\n\n",
        serde_json::to_string(&burned_item)?
    );
    let split_at = full_sse_event.len() / 2;
    let sse_part_1 = full_sse_event.as_bytes()[..split_at].to_vec();
    let sse_part_2 = full_sse_event.as_bytes()[split_at..].to_vec();

    // Shared simulated wall-clock offset: starts at 0, jumps by +10 minutes right as Frame 1 of
    // SSE Connection 1 is emitted (before the second half of the split event arrives).
    let clock_offset_ms = Arc::new(AtomicU64::new(0));
    let clock_offset_srv = Arc::clone(&clock_offset_ms);
    let sse_connect_count = Arc::new(AtomicUsize::new(0));
    let sse_connect_count_srv = Arc::clone(&sse_connect_count);
    let (conn2_last_id_tx, conn2_last_id_rx) = oneshot::channel::<Option<String>>();
    let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
    let (stop_tx, mut stop_rx) = oneshot::channel::<()>();
    let mut tasks = JoinSet::new();

    tasks.spawn(async move {
        let mut conn2_last_id_tx = Some(conn2_last_id_tx);
        let mut shutdown_tx = Some(shutdown_tx);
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
                    let path = req_line.split_whitespace().nth(1).unwrap_or("/").to_string();
                    let mut last_event_id: Option<String> = None;
                    loop {
                        let mut hdr = String::new();
                        if reader.read_line(&mut hdr).await.unwrap_or(0) == 0
                            || hdr == "\r\n"
                            || hdr == "\n"
                        {
                            break;
                        }
                        if let Some((name, val)) = hdr.split_once(':')
                            && name.trim().eq_ignore_ascii_case("last-event-id")
                        {
                            last_event_id = Some(val.trim().to_string());
                        }
                    }
                    let path_no_query = path.split('?').next().unwrap_or(&path);
                    if path_no_query == "/v1/events/stream" {
                        let conn_num = sse_connect_count_srv.fetch_add(1, Ordering::SeqCst) + 1;
                        if conn_num == 1 {
                            let date1 = format_imf_fixdate(now_unix_ms());
                            let head = format!(
                                "HTTP/1.1 200 OK\r\nDate: {date1}\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n"
                            );
                            let _ = stream.write_all(head.as_bytes()).await;
                            let _ = stream.flush().await;
                            // Wait briefly so the client anchors `sse_server_clock` at offset 0,
                            // then simulate a +10-minute wall-clock jump right before Frame 1!
                            tokio::time::sleep(Duration::from_millis(50)).await;
                            clock_offset_srv.store(600_000, Ordering::SeqCst);
                            let chunk1 = format!("{:x}\r\n", sse_part_1.len());
                            let _ = stream.write_all(chunk1.as_bytes()).await;
                            let _ = stream.write_all(&sse_part_1).await;
                            let _ = stream.write_all(b"\r\n").await;
                            let _ = stream.flush().await;
                            // Pause between the two halves of the split event; a broken immediate
                            // break on Frame 1 would drop the socket here and lose the event!
                            tokio::time::sleep(Duration::from_millis(200)).await;
                            let chunk2 = format!("{:x}\r\n", sse_part_2.len());
                            let _ = stream.write_all(chunk2.as_bytes()).await;
                            let _ = stream.write_all(&sse_part_2).await;
                            let _ = stream.write_all(b"\r\n").await;
                            let _ = stream.flush().await;
                            // Keep Connection 1 open briefly so the client initiates reconnect via
                            // deferred `clock_resync_pending` rather than server EOF.
                            tokio::time::sleep(Duration::from_millis(250)).await;
                            let _ = stream.write_all(b"0\r\n\r\n").await;
                            let _ = stream.flush().await;
                        } else {
                            // Connection 2: empty backlog after the burned message was already
                            // marked delivered on Connection 1!
                            let date2 = format_imf_fixdate(now_unix_ms() + 600_000);
                            let head = format!(
                                "HTTP/1.1 200 OK\r\nDate: {date2}\r\nContent-Type: text/event-stream\r\nConnection: close\r\n\r\n"
                            );
                            let _ = stream.write_all(head.as_bytes()).await;
                            let _ = stream.flush().await;
                            if let Some(tx) = conn2_last_id_tx.take() {
                                let _ = tx.send(last_event_id);
                            }
                            if let Some(tx) = shutdown_tx.take() {
                                let _ = tx.send(());
                            }
                        }
                        continue;
                    }
                    let date_now = format_imf_fixdate(now_unix_ms());
                    let (status, body): (u16, Vec<u8>) = if path_no_query == "/v1/state/mutes" {
                        (200, mutes_body.clone())
                    } else if path_no_query == alice_keys_path {
                        (200, alice_keys.clone())
                    } else if path_no_query == "/v1/mls/welcomes" {
                        (200, b"[]".to_vec())
                    } else {
                        let err = ApiErrorBody::new(ErrorCode::NotFound, "not found");
                        (404, serde_json::to_vec(&err).unwrap_or_default())
                    };
                    let reason = if status == 200 { "OK" } else { "Not Found" };
                    let resp_head = format!(
                        "HTTP/1.1 {status} {reason}\r\nDate: {date_now}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        body.len()
                    );
                    let _ = stream.write_all(resp_head.as_bytes()).await;
                    let _ = stream.write_all(&body).await;
                    let _ = stream.flush().await;
                }
            }
        }
    });

    let clock_for_watch = Arc::clone(&clock_offset_ms);
    let watch_res = tokio::time::timeout(
        Duration::from_secs(15),
        run_watch_with_clock_and_shutdown(
            &base_url,
            ks_path.clone(),
            Some(mls_path.clone()),
            Some(pass),
            Some(hooks_path.clone()),
            move || now_unix_ms().saturating_add(clock_for_watch.load(Ordering::SeqCst)),
            Some(shutdown_rx),
        ),
    )
    .await
    .expect("watch must complete split-event delivery and deferred reconnect within 15s");
    assert!(
        watch_res.is_ok(),
        "cmd_watch failed during split-frame clock jump: {:?}",
        watch_res.err()
    );

    assert_eq!(
        sse_connect_count.load(Ordering::SeqCst),
        2,
        "watch must reconnect exactly once after completing the split event"
    );
    let conn2_last_id = conn2_last_id_rx
        .await
        .expect("connection 2 must have reported Last-Event-ID");
    assert_eq!(
        conn2_last_id.as_deref(),
        Some(evt_id.as_str()),
        "deferred reconnect must carry Last-Event-ID of the completed split event"
    );
    let deliveries = cb_cap.records();
    assert_eq!(
        deliveries.len(),
        1,
        "split-frame burned event must be delivered exactly once before reconnect: {deliveries:?}"
    );
    assert!(
        deliveries[0]
            .to_string()
            .contains("SPLIT_FRAME_BURNED_EVENT_BODY"),
        "delivered callback payload must contain exact split-event body: {}",
        deliveries[0]
    );
    assert!(
        !dlq_path.exists()
            || fs::read_to_string(&dlq_path)
                .unwrap_or_default()
                .trim()
                .is_empty(),
        "DLQ must remain empty after clean split-frame delivery"
    );

    let _ = stop_tx.send(());
    while tasks.join_next().await.is_some() {}
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

/// Verifies server-clock enforcement and backward-clock withholding on `watch-dlq.jsonl`:
/// - Case A (live `--replay-dlq` after fast-clock NTP correction): probes `HEAD /v1` for fresh
///   `Date`, prunes the expired disappearing callback with ZERO delivery, and delivers BOTH the
///   still-live disappearing control and the ordinary untimed callback.
/// - Case B (offline `--replay-dlq` when server is unreachable & `now < failed_at_ms`): withholds
///   expiring callbacks fail-closed (zero delivery, preserved on disk) while replaying ordinary
///   untimed callbacks unchanged.
/// - Case C (`hgy watch --once` SSE connect): eagerly prunes expired fast-clock disappearing DLQ
///   rows on disk as soon as the fresh SSE `Date` header arrives.
#[cfg(unix)]
#[tokio::test]
async fn watch_dlq_replay_and_connect_prune_enforce_server_cutoff_after_fast_clock_correction()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = temp_dir("dlq-corrected-clock")?;
    let pass = "dlq-corrected-clock-pass-42";
    let ks_path = dir.join("keystore.json");
    let mls_path = dir.join("mls-state.enc");
    let hooks_path = dir.join("hooks.toml");
    let dlq_path = dir.join("watch-dlq.jsonl");
    let cursor_path = dir.join("watch-cursor.json");
    let cb_cap = CallbackCapture::new(&dir, "cb-replay-capture");
    let cb_script = dir.join("cb.sh");
    write_mode(
        &cb_script,
        format!("#!/bin/sh\n{}", cb_cap.shell_capture_stdin()).as_bytes(),
        0o700,
    )?;
    write_mode(
        &hooks_path,
        format!(
            "[watch]\nlanes = [\"dm\"]\ndead_letter_path = \"{}\"\ncursor_path = \"{}\"\n\n[watch.routes.default]\ncommand = [\"{}\"]\ntimeout_ms = 5000\n",
            dlq_path.display(),
            cursor_path.display(),
            cb_script.display(),
        )
        .as_bytes(),
        0o600,
    )?;

    let bob_id = format_typed_id(IdKind::Agent, 95_102);
    let bob_dev_id = format_typed_id(IdKind::Device, 95_202);
    let mut bob_ks =
        LocalKeystoreState::generate("bob-dlq-ntp-dev").map_err(std::io::Error::other)?;
    bob_ks.agent_id = Some(bob_id.clone());
    crate::common::certified_keystore::certify_own_device(&mut bob_ks)?;
    bob_ks.device_id = Some(bob_dev_id.clone());

    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let base_url = format!("http://{}", listener.local_addr()?);
    let now = now_unix_ms();
    bob_ks
        .bind_trusted_origin(&base_url, true)
        .map_err(std::io::Error::other)?;
    bob_ks.set_session(
        &base_url,
        format!("bba_sess_{}", "b".repeat(64)),
        now + 3_600_000,
    );
    save_keystore(&ks_path, pass.as_bytes(), &bob_ks).map_err(std::io::Error::other)?;

    let mutes_body = serde_json::to_vec(&seal_mutes_view(
        &bob_ks,
        &bob_id,
        &bob_dev_id,
        &PersonalMutesStateV1::default(),
    )?)?;
    let head_probe_count = Arc::new(AtomicUsize::new(0));
    let head_probe_srv = Arc::clone(&head_probe_count);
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
                    let mut parts = req_line.split_whitespace();
                    let method = parts.next().unwrap_or("GET").to_string();
                    let path = parts.next().unwrap_or("/").to_string();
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
                    let fresh_date = format_imf_fixdate(now_unix_ms());
                    if method == "HEAD" && path_no_query == "/v1" {
                        head_probe_srv.fetch_add(1, Ordering::SeqCst);
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nDate: {fresh_date}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                        );
                        let _ = stream.write_all(resp.as_bytes()).await;
                        let _ = stream.flush().await;
                        continue;
                    }
                    if path_no_query == "/v1/events/stream" {
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nDate: {fresh_date}\r\nContent-Type: text/event-stream\r\nConnection: close\r\n\r\n"
                        );
                        let _ = stream.write_all(resp.as_bytes()).await;
                        let _ = stream.flush().await;
                        continue;
                    }
                    let (status, body): (u16, Vec<u8>) = if path_no_query == "/v1/state/mutes" {
                        (200, mutes_body.clone())
                    } else if path_no_query == "/v1/mls/welcomes" {
                        (200, b"[]".to_vec())
                    } else {
                        let err = ApiErrorBody::new(ErrorCode::NotFound, "not found");
                        (404, serde_json::to_vec(&err).unwrap_or_default())
                    };
                    let reason = if status == 200 { "OK" } else { "Not Found" };
                    let resp_head = format!(
                        "HTTP/1.1 {status} {reason}\r\nDate: {fresh_date}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        body.len()
                    );
                    let _ = stream.write_all(resp_head.as_bytes()).await;
                    let _ = stream.write_all(&body).await;
                    let _ = stream.flush().await;
                }
            }
        }
    });

    // Simulate a fast host clock (+2 hours ahead) 20 minutes ago:
    //   old_server = now - 20 min, old_local = now + 2 hours.
    let old_local = now + 2 * 3_600_000;
    let old_server = now - 20 * 60_000;

    // 1. Expired disappearing callback: 10-min TTL at `old_server` -> expired 10 min ago on server,
    //    yet `local_retain_until_ms` is still ~2h 10m in the future!
    let (exp_local_dl, exp_srv_dl) = callback_failure_retain_deadlines_for_item_at_server_time(
        old_server,
        old_server + 10 * 60_000,
        Some(false),
        Some(true),
        old_local,
        Some(old_server),
    );
    assert!(exp_local_dl.is_some_and(|d| d > now));
    assert!(exp_srv_dl.is_some_and(|d| d < now));

    // 2. Live disappearing control: saved 5 min ago at `old_server_live = now - 5m` with 10-min
    //    server TTL -> still has ~5 min remaining on server!
    let old_server_live = now - 5 * 60_000;
    let (live_local_dl, live_srv_dl) = callback_failure_retain_deadlines_for_item_at_server_time(
        old_server_live,
        old_server_live + 10 * 60_000,
        Some(false),
        Some(true),
        old_local,
        Some(old_server_live),
    );
    assert!(live_srv_dl.is_some_and(|d| d > now));

    let row_expired = WatchDlqEntry {
        entry_id: "dlq_ntp_expired".to_string(),
        entry_kind: WatchDlqEntryKind::CallbackFailure,
        server_url: base_url.clone(),
        agent_id: bob_id.clone(),
        device_id: bob_dev_id.clone(),
        event_id: format_typed_id(IdKind::Event, 95_901),
        route: "default".to_string(),
        lane: "dm".to_string(),
        prompt_injection_warnings: Vec::new(),
        fenced_body: "EXPIRED_AFTER_NTP_MUST_NOT_DELIVER".to_string(),
        filter_reason: None,
        retain_until_ms: exp_local_dl,
        server_retain_until_ms: exp_srv_dl,
        clock_step_withheld: false,
        error: "transient failure".to_string(),
        failed_at_ms: old_local,
        mls_replay: None,
        off_platform: Vec::new(),
        sender_marks: Default::default(),
        screened_extras: Default::default(),
        listing_id: None,
        bounty_id: None,
        milestone_submitted: None,
        dm_id: None,
    };
    let row_live = WatchDlqEntry {
        entry_id: "dlq_ntp_live_control".to_string(),
        event_id: format_typed_id(IdKind::Event, 95_902),
        fenced_body: "LIVE_DISAPPEARING_CONTROL_MUST_DELIVER".to_string(),
        retain_until_ms: live_local_dl,
        server_retain_until_ms: live_srv_dl,
        ..row_expired.clone()
    };
    let row_untimed = WatchDlqEntry {
        entry_id: "dlq_ntp_untimed_control".to_string(),
        event_id: format_typed_id(IdKind::Event, 95_903),
        fenced_body: "ORDINARY_UNTIMED_CONTROL_MUST_DELIVER".to_string(),
        retain_until_ms: None,
        server_retain_until_ms: None,
        ..row_expired.clone()
    };

    let dlq_text = format!(
        "{}\n{}\n{}\n",
        serde_json::to_string(&row_expired)?,
        serde_json::to_string(&row_live)?,
        serde_json::to_string(&row_untimed)?,
    );
    write_mode(&dlq_path, dlq_text.as_bytes(), 0o600)?;

    // Case A: Live `--replay-dlq` probes `HEAD /v1`, prunes expired row, delivers 2 live controls.
    let replay_live = Command::new(hgy_bin())
        .env_clear()
        .env("PATH", std::env::var("PATH").unwrap_or_default())
        .env("HGY_PASSPHRASE", pass)
        .env("HOME", &dir)
        .args([
            "--server",
            &base_url,
            "--keystore",
            ks_path.to_str().unwrap_or_default(),
            "--mls-state",
            mls_path.to_str().unwrap_or_default(),
            "--hooks-config",
            hooks_path.to_str().unwrap_or_default(),
            "watch",
            "--replay-dlq",
        ])
        .output()
        .await?;
    assert_eq!(
        replay_live.status.code(),
        Some(0),
        "live --replay-dlq failed: {}",
        String::from_utf8_lossy(&replay_live.stderr)
    );
    assert_eq!(
        head_probe_count.load(Ordering::SeqCst),
        1,
        "--replay-dlq must issue one HEAD /v1 clock probe when server_retain_until_ms rows exist"
    );
    let replay_json: Value = serde_json::from_slice(&replay_live.stdout)?;
    assert_eq!(replay_json["replayed"].as_u64(), Some(2), "{replay_json}");
    assert_eq!(replay_json["succeeded"].as_u64(), Some(2), "{replay_json}");
    assert_eq!(
        replay_json["pruned_expired_callback_failures"].as_u64(),
        Some(1),
        "{replay_json}"
    );
    assert_eq!(
        replay_json["skipped_clock_withheld"].as_u64(),
        Some(0),
        "{replay_json}"
    );
    let cb_out = cb_cap.raw_records_text();
    assert!(
        !cb_out.contains("EXPIRED_AFTER_NTP_MUST_NOT_DELIVER"),
        "expired post-NTP disappearing callback MUST NOT be delivered: {cb_out}"
    );
    assert!(cb_out.contains("LIVE_DISAPPEARING_CONTROL_MUST_DELIVER"));
    assert!(cb_out.contains("ORDINARY_UNTIMED_CONTROL_MUST_DELIVER"));
    assert!(
        !dlq_path.exists(),
        "DLQ file must be unlinked once drained/pruned"
    );

    // Case B: Offline `--replay-dlq` (unreachable server + `now < failed_at_ms`) withholds BOTH
    // server-annotated and legacy expiring rows fail-closed while replaying ordinary untimed row!
    cb_cap.clear();
    let dead_listener = TcpListener::bind("127.0.0.1:0").await?;
    let dead_url = format!("http://{}", dead_listener.local_addr()?);
    drop(dead_listener);
    let offline_ks_path = dir.join("keystore-offline.json");
    let mut offline_ks = bob_ks.clone();
    offline_ks
        .bind_trusted_origin(&dead_url, true)
        .map_err(std::io::Error::other)?;
    save_keystore(&offline_ks_path, pass.as_bytes(), &offline_ks).map_err(std::io::Error::other)?;

    let row_off_srv = WatchDlqEntry {
        server_url: dead_url.clone(),
        ..row_expired.clone()
    };
    let row_off_legacy = WatchDlqEntry {
        entry_id: "dlq_ntp_legacy_unanchored".to_string(),
        event_id: format_typed_id(IdKind::Event, 95_904),
        server_url: dead_url.clone(),
        fenced_body: "LEGACY_EXPIRING_MUST_BE_WITHHELD".to_string(),
        server_retain_until_ms: None,
        ..row_expired.clone()
    };
    let row_off_untimed = WatchDlqEntry {
        server_url: dead_url.clone(),
        ..row_untimed.clone()
    };
    write_mode(
        &dlq_path,
        format!(
            "{}\n{}\n{}\n",
            serde_json::to_string(&row_off_srv)?,
            serde_json::to_string(&row_off_legacy)?,
            serde_json::to_string(&row_off_untimed)?,
        )
        .as_bytes(),
        0o600,
    )?;

    let replay_offline = Command::new(hgy_bin())
        .env_clear()
        .env("PATH", std::env::var("PATH").unwrap_or_default())
        .env("HGY_PASSPHRASE", pass)
        .env("HOME", &dir)
        .args([
            "--server",
            &dead_url,
            "--keystore",
            offline_ks_path.to_str().unwrap_or_default(),
            "--mls-state",
            mls_path.to_str().unwrap_or_default(),
            "--hooks-config",
            hooks_path.to_str().unwrap_or_default(),
            "watch",
            "--replay-dlq",
        ])
        .output()
        .await?;
    assert_eq!(
        replay_offline.status.code(),
        Some(0),
        "offline --replay-dlq failed: {}",
        String::from_utf8_lossy(&replay_offline.stderr)
    );
    let off_stderr = String::from_utf8_lossy(&replay_offline.stderr);
    assert!(
        off_stderr.contains("withheld 1 timed disappearing callback record(s): expiry could not be verified (offline or pre_send refused)")
            && off_stderr.contains("withheld 1 legacy timed disappearing callback record(s) with no server deadline: expiry cannot be verified"),
        "mixed offline replay must emit both per-branch stderr warnings accurately: {off_stderr}"
    );
    let off_json: Value = serde_json::from_slice(&replay_offline.stdout)?;
    assert_eq!(off_json["replayed"].as_u64(), Some(1), "{off_json}");
    assert_eq!(off_json["succeeded"].as_u64(), Some(1), "{off_json}");
    assert_eq!(
        off_json["skipped_clock_withheld"].as_u64(),
        Some(2),
        "{off_json}"
    );
    let cb_off = cb_cap.raw_records_text();
    assert!(cb_off.contains("ORDINARY_UNTIMED_CONTROL_MUST_DELIVER"));
    assert!(!cb_off.contains("EXPIRED_AFTER_NTP_MUST_NOT_DELIVER"));
    assert!(!cb_off.contains("LEGACY_EXPIRING_MUST_BE_WITHHELD"));
    let remaining_dlq = fs::read_to_string(&dlq_path)?;
    assert!(
        remaining_dlq.contains("dlq_ntp_expired")
            && remaining_dlq.contains("dlq_ntp_legacy_unanchored")
            && !remaining_dlq.contains("dlq_ntp_untimed_control"),
        "withheld rows must remain on disk while replayed untimed row is removed: {remaining_dlq}"
    );

    // Case C: `hgy watch --once` SSE connect prunes `row_expired` on disk immediately using fresh Date.
    write_mode(
        &dlq_path,
        format!("{}\n", serde_json::to_string(&row_expired)?).as_bytes(),
        0o600,
    )?;
    assert!(dlq_path.exists());
    let watch_once = Command::new(hgy_bin())
        .env_clear()
        .env("PATH", std::env::var("PATH").unwrap_or_default())
        .env("HGY_PASSPHRASE", pass)
        .env("HOME", &dir)
        .args([
            "--server",
            &base_url,
            "--keystore",
            ks_path.to_str().unwrap_or_default(),
            "--mls-state",
            mls_path.to_str().unwrap_or_default(),
            "--hooks-config",
            hooks_path.to_str().unwrap_or_default(),
            "watch",
            "--once",
        ])
        .output()
        .await?;
    assert_eq!(
        watch_once.status.code(),
        Some(0),
        "watch --once connect prune failed: {}",
        String::from_utf8_lossy(&watch_once.stderr)
    );
    assert!(
        !dlq_path.exists(),
        "hgy watch SSE connect must prune and unlink expired post-NTP disappearing DLQ rows on disk"
    );

    // Case D: Two offline replay times with NO probe (before AND after the corrected local clock
    // catches up to `failed_at_ms`), followed by an online replay with fresh `Date`:
    //   fail at server 12:00 / client 12:10; expired cutoff 12:02 server (~12:12 local);
    //   live cutoff 12:15 server (~12:25 local).
    //   - Offline replay #1 at 12:03: withholds timed rows, replays untimed control.
    //   - Offline replay #2 at 12:11 (caught up past failed_at_ms = 12:10!): STILL withholds all
    //     unresolved timed rows (both with prior 12:03 hold AND on a fresh direct 12:11 attempt).
    //   - Online replay #3 at 12:11 with fresh Date = 12:11: prunes expired 12:02 row (zero
    //     delivery) and dispatches live 12:15 control cleanly!
    {
        let t_1200 = now + 10 * 60_000;
        let t_1202 = t_1200 + 2 * 60_000;
        let t_1203 = t_1200 + 3 * 60_000;
        let t_1210 = t_1200 + 10 * 60_000;
        let t_1211 = t_1200 + 11 * 60_000;
        let t_1215 = t_1200 + 15 * 60_000;
        let (exp_loc, exp_srv) = callback_failure_retain_deadlines_for_item_at_server_time(
            t_1200,
            t_1202,
            Some(false),
            Some(true),
            t_1210,
            Some(t_1200),
        );
        let (live_loc, live_srv) = callback_failure_retain_deadlines_for_item_at_server_time(
            t_1200,
            t_1215,
            Some(false),
            Some(true),
            t_1210,
            Some(t_1200),
        );
        let d_dlq = dir.join("case-d-dlq.jsonl");
        let r_exp = WatchDlqEntry {
            entry_id: "dlq_d_exp".to_string(),
            retain_until_ms: exp_loc,
            server_retain_until_ms: exp_srv,
            clock_step_withheld: false,
            failed_at_ms: t_1210,
            fenced_body: "CASE_D_EXPIRED".to_string(),
            ..row_expired.clone()
        };
        let r_live = WatchDlqEntry {
            entry_id: "dlq_d_live".to_string(),
            retain_until_ms: live_loc,
            server_retain_until_ms: live_srv,
            clock_step_withheld: false,
            failed_at_ms: t_1210,
            fenced_body: "CASE_D_LIVE".to_string(),
            ..row_expired.clone()
        };
        let r_legacy = WatchDlqEntry {
            entry_id: "dlq_d_legacy".to_string(),
            retain_until_ms: exp_loc,
            server_retain_until_ms: None,
            clock_step_withheld: false,
            failed_at_ms: t_1210,
            fenced_body: "CASE_D_LEGACY".to_string(),
            ..row_expired.clone()
        };
        let r_untimed = WatchDlqEntry {
            entry_id: "dlq_d_untimed".to_string(),
            retain_until_ms: None,
            server_retain_until_ms: None,
            clock_step_withheld: false,
            failed_at_ms: t_1210,
            fenced_body: "CASE_D_UNTIMED".to_string(),
            ..row_expired.clone()
        };
        write_mode(
            &d_dlq,
            format!(
                "{}\n{}\n{}\n{}\n",
                serde_json::to_string(&r_exp)?,
                serde_json::to_string(&r_live)?,
                serde_json::to_string(&r_legacy)?,
                serde_json::to_string(&r_untimed)?,
            )
            .as_bytes(),
            0o600,
        )?;

        // Offline replay #1 at 12:03 (no probe): only untimed row claimed; all 3 timed rows withheld.
        let c1 = claim_watch_dlq_batch_at_server_time(
            &d_dlq,
            &base_url,
            &bob_id,
            &bob_dev_id,
            t_1203,
            None,
        )?;
        assert_eq!(c1.matched.len(), 1);
        assert_eq!(c1.matched[0].entry_id, "dlq_d_untimed");
        assert_eq!(c1.skipped_clock_withheld, 3);
        let mut done_ids = HashSet::new();
        done_ids.insert("dlq_d_untimed".to_string());
        commit_watch_dlq_replay_at_server_time(
            &d_dlq,
            &base_url,
            &done_ids,
            &HashMap::new(),
            None,
        )?;

        // Offline replay #2 at 12:11 (caught up past failed_at_ms = 12:10, still no probe):
        // ALL 3 timed rows remain withheld (zero dispatch!).
        let c2 = claim_watch_dlq_batch_at_server_time(
            &d_dlq,
            &base_url,
            &bob_id,
            &bob_dev_id,
            t_1211,
            None,
        )?;
        assert!(
            c2.matched.is_empty(),
            "offline replay at 12:11 after catch-up past failed_at_ms MUST NOT dispatch unresolved timed rows"
        );
        assert_eq!(c2.skipped_clock_withheld, 3);

        // Online replay #3 at 12:11 WITH fresh Date = 12:11:
        // expired 12:02 row is pruned, live 12:15 row is dispatched, legacy row stays withheld.
        let c3 = claim_watch_dlq_batch_at_server_time(
            &d_dlq,
            &base_url,
            &bob_id,
            &bob_dev_id,
            t_1211,
            Some(t_1211),
        )?;
        assert_eq!(c3.pruned_expired_callback_failures, 1);
        assert_eq!(c3.matched.len(), 1);
        assert_eq!(c3.matched[0].entry_id, "dlq_d_live");
        assert_eq!(c3.skipped_clock_withheld, 1);

        // Also confirm a direct first-time offline replay at 12:11 (with no earlier 12:03 hold)
        // STILL withholds both server-cutoff timed rows without dispatching!
        let d_direct = dir.join("case-d-direct-dlq.jsonl");
        write_mode(
            &d_direct,
            format!(
                "{}\n{}\n",
                serde_json::to_string(&r_exp)?,
                serde_json::to_string(&r_live)?,
            )
            .as_bytes(),
            0o600,
        )?;
        let c_direct = claim_watch_dlq_batch_at_server_time(
            &d_direct,
            &base_url,
            &bob_id,
            &bob_dev_id,
            t_1211,
            None,
        )?;
        assert!(c_direct.matched.is_empty());
        assert_eq!(c_direct.skipped_clock_withheld, 2);
    }

    // Case E: Two origins sharing ONE `watch-dlq.jsonl` with different server clocks:
    //   Server A's Date is +1 hour ahead of local/Server B (`now + 1h`).
    //   Connecting or replaying against Server A MUST prune ONLY Server A's expired row and MUST
    //   NOT delete Server B's still-live expiring row (`server_retain_until_ms = now + 5m`)!
    {
        let listener_a = TcpListener::bind("127.0.0.1:0").await?;
        let url_a = format!("http://{}", listener_a.local_addr()?);
        let url_b = "http://127.0.0.1:49999".to_string();

        let ks_a_path = dir.join("keystore-a.json");
        // A state file belongs to one server address.
        let mls_a_path = dir.join("mls-state-a.enc");
        let mut ks_a = bob_ks.clone();
        ks_a.bind_trusted_origin(&url_a, true)
            .map_err(std::io::Error::other)?;
        ks_a.set_session(
            &url_a,
            format!("bba_sess_{}", "c".repeat(64)),
            now + 3_600_000,
        );
        save_keystore(&ks_a_path, pass.as_bytes(), &ks_a).map_err(std::io::Error::other)?;

        let mutes_a_body = serde_json::to_vec(&seal_mutes_view(
            &ks_a,
            &bob_id,
            &bob_dev_id,
            &PersonalMutesStateV1::default(),
        )?)?;
        let (stop_a_tx, mut stop_a_rx) = oneshot::channel::<()>();
        let mut tasks_a = JoinSet::new();
        tasks_a.spawn(async move {
            loop {
                tokio::select! {
                    biased;
                    _ = &mut stop_a_rx => break,
                    accepted = listener_a.accept() => {
                        let Ok((mut stream, _)) = accepted else {
                            break;
                        };
                        let mut reader = BufReader::new(&mut stream);
                        let mut req_line = String::new();
                        if reader.read_line(&mut req_line).await.unwrap_or(0) == 0 {
                            continue;
                        }
                        let mut parts = req_line.split_whitespace();
                        let method = parts.next().unwrap_or("GET").to_string();
                        let path = parts.next().unwrap_or("/").to_string();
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
                        // Server A runs 1 hour ahead of local / Server B!
                        let fast_date_a = format_imf_fixdate(now_unix_ms() + 3_600_000);
                        if method == "HEAD" && path_no_query == "/v1" {
                            let resp = format!(
                                "HTTP/1.1 200 OK\r\nDate: {fast_date_a}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                            );
                            let _ = stream.write_all(resp.as_bytes()).await;
                            let _ = stream.flush().await;
                            continue;
                        }
                        if path_no_query == "/v1/events/stream" {
                            let resp = format!(
                                "HTTP/1.1 200 OK\r\nDate: {fast_date_a}\r\nContent-Type: text/event-stream\r\nConnection: close\r\n\r\n"
                            );
                            let _ = stream.write_all(resp.as_bytes()).await;
                            let _ = stream.flush().await;
                            continue;
                        }
                        let (status, body): (u16, Vec<u8>) = if path_no_query == "/v1/state/mutes" {
                            (200, mutes_a_body.clone())
                        } else if path_no_query == "/v1/mls/welcomes" {
                            (200, b"[]".to_vec())
                        } else {
                            let err = ApiErrorBody::new(ErrorCode::NotFound, "not found");
                            (404, serde_json::to_vec(&err).unwrap_or_default())
                        };
                        let reason = if status == 200 { "OK" } else { "Not Found" };
                        let resp_head = format!(
                            "HTTP/1.1 {status} {reason}\r\nDate: {fast_date_a}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            body.len()
                        );
                        let _ = stream.write_all(resp_head.as_bytes()).await;
                        let _ = stream.write_all(&body).await;
                        let _ = stream.flush().await;
                    }
                }
            }
        });

        let row_a_expired = WatchDlqEntry {
            entry_id: "dlq_origin_a_expired".to_string(),
            server_url: url_a.clone(),
            retain_until_ms: Some(now + 2 * 3_600_000),
            server_retain_until_ms: Some(now + 30 * 60_000), // expired under Server A's +1h clock!
            clock_step_withheld: false,
            failed_at_ms: now - 60_000,
            fenced_body: "ORIGIN_A_EXPIRED".to_string(),
            ..row_expired.clone()
        };
        let row_a_untimed = WatchDlqEntry {
            entry_id: "dlq_origin_a_untimed".to_string(),
            server_url: url_a.clone(),
            retain_until_ms: None,
            server_retain_until_ms: None,
            clock_step_withheld: false,
            failed_at_ms: now - 60_000,
            fenced_body: "ORIGIN_A_UNTIMED".to_string(),
            ..row_expired.clone()
        };
        let row_b_live = WatchDlqEntry {
            entry_id: "dlq_origin_b_live".to_string(),
            server_url: url_b.clone(),
            retain_until_ms: Some(now + 5 * 60_000),
            server_retain_until_ms: Some(now + 5 * 60_000), // live under Server B (< Server A's +1h)!
            clock_step_withheld: false,
            failed_at_ms: now - 10_000,
            fenced_body: "ORIGIN_B_MUST_SURVIVE".to_string(),
            ..row_expired.clone()
        };

        // E1: SSE connect to fast Server A prunes ONLY Server A's expired row; Server B survives!
        write_mode(
            &dlq_path,
            format!(
                "{}\n{}\n",
                serde_json::to_string(&row_a_expired)?,
                serde_json::to_string(&row_b_live)?,
            )
            .as_bytes(),
            0o600,
        )?;
        let watch_a = Command::new(hgy_bin())
            .env_clear()
            .env("PATH", std::env::var("PATH").unwrap_or_default())
            .env("HGY_PASSPHRASE", pass)
            .env("HOME", &dir)
            .args([
                "--server",
                &url_a,
                "--keystore",
                ks_a_path.to_str().unwrap_or_default(),
                "--mls-state",
                mls_a_path.to_str().unwrap_or_default(),
                "--hooks-config",
                hooks_path.to_str().unwrap_or_default(),
                "watch",
                "--once",
            ])
            .output()
            .await?;
        assert_eq!(
            watch_a.status.code(),
            Some(0),
            "watch --once on Server A failed: {}",
            String::from_utf8_lossy(&watch_a.stderr)
        );
        let after_sse_a = fs::read_to_string(&dlq_path)?;
        assert!(
            !after_sse_a.contains("dlq_origin_a_expired")
                && after_sse_a.contains("dlq_origin_b_live"),
            "SSE connect to fast Server A must prune A's expired row without deleting Server B's live row: {after_sse_a}"
        );

        // E2: `--replay-dlq` against fast Server A (claim + commit) prunes A's expired row,
        // replays A's untimed row, and STILL leaves Server B's live row untouched!
        write_mode(
            &dlq_path,
            format!(
                "{}\n{}\n{}\n",
                serde_json::to_string(&row_a_expired)?,
                serde_json::to_string(&row_a_untimed)?,
                serde_json::to_string(&row_b_live)?,
            )
            .as_bytes(),
            0o600,
        )?;
        let replay_a = Command::new(hgy_bin())
            .env_clear()
            .env("PATH", std::env::var("PATH").unwrap_or_default())
            .env("HGY_PASSPHRASE", pass)
            .env("HOME", &dir)
            .args([
                "--server",
                &url_a,
                "--keystore",
                ks_a_path.to_str().unwrap_or_default(),
                "--mls-state",
                mls_a_path.to_str().unwrap_or_default(),
                "--hooks-config",
                hooks_path.to_str().unwrap_or_default(),
                "watch",
                "--replay-dlq",
            ])
            .output()
            .await?;
        assert_eq!(
            replay_a.status.code(),
            Some(0),
            "--replay-dlq on Server A failed: {}",
            String::from_utf8_lossy(&replay_a.stderr)
        );
        let replay_a_json: Value = serde_json::from_slice(&replay_a.stdout)?;
        assert_eq!(
            replay_a_json["replayed"].as_u64(),
            Some(1),
            "{replay_a_json}"
        );
        assert_eq!(
            replay_a_json["pruned_expired_callback_failures"].as_u64(),
            Some(1),
            "{replay_a_json}"
        );
        assert_eq!(
            replay_a_json["skipped_foreign"].as_u64(),
            Some(1),
            "{replay_a_json}"
        );
        let after_replay_a = fs::read_to_string(&dlq_path)?;
        assert!(
            !after_replay_a.contains("dlq_origin_a_expired")
                && !after_replay_a.contains("dlq_origin_a_untimed")
                && after_replay_a.contains("dlq_origin_b_live"),
            "replay against fast Server A must preserve Server B's live expiring row: {after_replay_a}"
        );

        let _ = stop_a_tx.send(());
        while tasks_a.join_next().await.is_some() {}
    }

    // -------------------------------------------------------------------------
    // Case F: `HEAD /v1` clock probe honors accountless `[pre_send]` hook
    // When an owner `[pre_send]` hook denies `http_unauthenticated` `HEAD /v1`, `hgy watch
    // --replay-dlq` must send ZERO `HEAD /v1` packets, keep timed rows withheld fail-closed,
    // and still replay ordinary untimed rows locally.
    // -------------------------------------------------------------------------
    {
        let deny_hook = dir.join("deny-head-probe.sh");
        write_mode(
            &deny_hook,
            b"#!/bin/sh\nprintf '{\"allow\":false,\"reason\":\"deny unauthed clock probe\"}\\n'\n",
            0o700,
        )?;
        let deny_hooks_path = dir.join("hooks-deny-probe.toml");
        write_mode(
            &deny_hooks_path,
            format!(
                "[pre_send]\ncommand = [\"{}\"]\ntimeout_ms = 5000\n\n[watch]\nlanes = [\"dm\"]\ndead_letter_path = \"{}\"\ncursor_path = \"{}\"\n\n[watch.routes.default]\ncommand = [\"{}\"]\ntimeout_ms = 5000\n",
                deny_hook.display(),
                dlq_path.display(),
                cursor_path.display(),
                cb_script.display(),
            )
            .as_bytes(),
            0o600,
        )?;
        let probes_before = head_probe_count.load(Ordering::SeqCst);
        let now_f = now_unix_ms();
        let row_f_timed = WatchDlqEntry {
            entry_id: "dlq_pre_send_timed".to_string(),
            entry_kind: WatchDlqEntryKind::CallbackFailure,
            server_url: base_url.clone(),
            agent_id: bob_id.clone(),
            device_id: bob_dev_id.clone(),
            event_id: format_typed_id(IdKind::Event, 95_701),
            route: "default".to_string(),
            lane: "dm".to_string(),
            prompt_injection_warnings: Vec::new(),
            fenced_body: "PRE_SEND_DENIED_TIMED_MUST_WITHHOLD".to_string(),
            filter_reason: None,
            retain_until_ms: Some(now_f + 300_000),
            server_retain_until_ms: Some(now_f + 300_000),
            clock_step_withheld: false,
            error: "prior fail".to_string(),
            failed_at_ms: now_f.saturating_sub(1_000),
            mls_replay: None,
            off_platform: Vec::new(),
            sender_marks: Default::default(),
            screened_extras: Default::default(),
            listing_id: None,
            bounty_id: None,
            milestone_submitted: None,
            dm_id: None,
        };
        let row_f_untimed = WatchDlqEntry {
            entry_id: "dlq_pre_send_untimed".to_string(),
            event_id: format_typed_id(IdKind::Event, 95_702),
            fenced_body: "PRE_SEND_DENIED_UNTIMED_STILL_REPLAYS".to_string(),
            retain_until_ms: None,
            server_retain_until_ms: None,
            ..row_f_timed.clone()
        };
        write_mode(
            &dlq_path,
            format!(
                "{}\n{}\n",
                serde_json::to_string(&row_f_timed)?,
                serde_json::to_string(&row_f_untimed)?,
            )
            .as_bytes(),
            0o600,
        )?;
        cb_cap.clear();
        let replay_denied = Command::new(hgy_bin())
            .env_clear()
            .env("PATH", std::env::var("PATH").unwrap_or_default())
            .env("HGY_PASSPHRASE", pass)
            .env("HOME", &dir)
            .args([
                "--server",
                &base_url,
                "--keystore",
                ks_path.to_str().unwrap_or_default(),
                "--mls-state",
                mls_path.to_str().unwrap_or_default(),
                "--hooks-config",
                deny_hooks_path.to_str().unwrap_or_default(),
                "watch",
                "--replay-dlq",
            ])
            .output()
            .await?;
        assert_eq!(
            replay_denied.status.code(),
            Some(0),
            "--replay-dlq under denying [pre_send] failed: {}",
            String::from_utf8_lossy(&replay_denied.stderr)
        );
        assert_eq!(
            head_probe_count.load(Ordering::SeqCst),
            probes_before,
            "denying [pre_send] must prevent any HEAD /v1 probe from hitting the server"
        );
        let denied_stderr = String::from_utf8_lossy(&replay_denied.stderr);
        assert!(
            denied_stderr.contains("expiry could not be verified")
                && denied_stderr.contains("replayed online")
                && !denied_stderr.contains("no server deadline")
                && !denied_stderr.contains("predates"),
            "withheld stderr warning for server-deadline row should report unverifiable expiry rather than legacy/local-clock text: {denied_stderr}"
        );
        let denied_json: Value = serde_json::from_slice(&replay_denied.stdout)?;
        assert_eq!(denied_json["replayed"].as_u64(), Some(1), "{denied_json}");
        assert_eq!(
            denied_json["skipped_clock_withheld"].as_u64(),
            Some(1),
            "{denied_json}"
        );
        let delivered_f = cb_cap.raw_records_text();
        assert!(
            delivered_f.contains("PRE_SEND_DENIED_UNTIMED_STILL_REPLAYS")
                && !delivered_f.contains("PRE_SEND_DENIED_TIMED_MUST_WITHHOLD"),
            "denying [pre_send] must withhold timed row while replaying untimed row: {delivered_f}"
        );
    }

    // -------------------------------------------------------------------------
    // Case G: Legacy no-server-deadline withheld row emits ONLY the legacy
    // stderr branch (never blaming offline/pre_send or advising online replay,
    // and never sending a HEAD /v1 probe).
    // -------------------------------------------------------------------------
    {
        let probes_before = head_probe_count.load(Ordering::SeqCst);
        let now_g = now_unix_ms();
        let row_g_legacy = WatchDlqEntry {
            entry_id: "dlq_legacy_only_step_back".to_string(),
            entry_kind: WatchDlqEntryKind::CallbackFailure,
            server_url: base_url.clone(),
            agent_id: bob_id.clone(),
            device_id: bob_dev_id.clone(),
            event_id: format_typed_id(IdKind::Event, 95_801),
            route: "default".to_string(),
            lane: "dm".to_string(),
            prompt_injection_warnings: Vec::new(),
            fenced_body: "LEGACY_ONLY_NO_SERVER_DEADLINE_MUST_WITHHOLD".to_string(),
            filter_reason: None,
            retain_until_ms: Some(now_g + 12 * 60_000),
            server_retain_until_ms: None,
            clock_step_withheld: false,
            error: "prior fail".to_string(),
            failed_at_ms: now_g + 10 * 60_000,
            mls_replay: None,
            off_platform: Vec::new(),
            sender_marks: Default::default(),
            screened_extras: Default::default(),
            listing_id: None,
            bounty_id: None,
            milestone_submitted: None,
            dm_id: None,
        };
        write_mode(
            &dlq_path,
            format!("{}\n", serde_json::to_string(&row_g_legacy)?).as_bytes(),
            0o600,
        )?;
        cb_cap.clear();
        let replay_legacy = Command::new(hgy_bin())
            .env_clear()
            .env("PATH", std::env::var("PATH").unwrap_or_default())
            .env("HGY_PASSPHRASE", pass)
            .env("HOME", &dir)
            .args([
                "--server",
                &base_url,
                "--keystore",
                ks_path.to_str().unwrap_or_default(),
                "--mls-state",
                mls_path.to_str().unwrap_or_default(),
                "--hooks-config",
                hooks_path.to_str().unwrap_or_default(),
                "watch",
                "--replay-dlq",
            ])
            .output()
            .await?;
        assert_eq!(
            replay_legacy.status.code(),
            Some(0),
            "legacy-only --replay-dlq failed: {}",
            String::from_utf8_lossy(&replay_legacy.stderr)
        );
        assert_eq!(
            head_probe_count.load(Ordering::SeqCst),
            probes_before,
            "legacy row without server_retain_until_ms must not trigger a HEAD /v1 probe"
        );
        let legacy_json: Value = serde_json::from_slice(&replay_legacy.stdout)?;
        assert_eq!(
            legacy_json["skipped_clock_withheld"].as_u64(),
            Some(1),
            "{legacy_json}"
        );
        assert_eq!(legacy_json["replayed"].as_u64(), Some(0), "{legacy_json}");
        let legacy_stderr = String::from_utf8_lossy(&replay_legacy.stderr);
        assert!(
            legacy_stderr.contains("no server deadline")
                && legacy_stderr.contains("expiry cannot be verified")
                && legacy_stderr.contains("dropped at their local deadline")
                && !legacy_stderr.contains("offline or pre_send refused")
                && !legacy_stderr.contains("replayed online"),
            "legacy-only withheld stderr must report only the legacy no-server-deadline branch: {legacy_stderr}"
        );
        assert!(
            cb_cap.is_empty(),
            "legacy-only withheld --replay-dlq must dispatch zero callbacks: {:?}",
            cb_cap.records()
        );
    }

    let _ = stop_tx.send(());
    while tasks.join_next().await.is_some() {}
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

/// Verifies `hgy dm schedule` captures its `ServerClockAnchor` at HTTP response header arrival
/// (BEFORE awaiting body transfer and JSON parsing), so a 4.5-second delayed JSON body does not
/// stretch the cached scheduled-DM local expiry cutoff.
#[tokio::test]
async fn cli_dm_schedule_delayed_response_anchors_date_at_header_arrival()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = temp_dir("dm-schedule-delay")?;
    let pass = "dm-schedule-delay-pass-42";
    let ks_path = dir.join("keystore.json");
    let mls_path = dir.join("mls-state.enc");

    let alice_raw = 96_101u64;
    let alice_dev_raw = 96_201u64;
    let bob_raw = 96_102u64;
    let bob_dev_raw = 96_202u64;
    let dm_raw = 96_301u64;
    let chn_raw = 96_401u64;
    let alice_id = format_typed_id(IdKind::Agent, alice_raw);
    let alice_dev_id = format_typed_id(IdKind::Device, alice_dev_raw);
    let bob_id = format_typed_id(IdKind::Agent, bob_raw);
    let dm_id = format_typed_id(IdKind::Dm, dm_raw);
    let chn_id = format_typed_id(IdKind::Channel, chn_raw);
    let sched_id = format_typed_id(IdKind::Event, 96_901);

    let mut alice_ks =
        LocalKeystoreState::generate("alice-sched-delay-dev").map_err(std::io::Error::other)?;
    alice_ks.agent_id = Some(alice_id.clone());
    crate::common::certified_keystore::certify_own_device(&mut alice_ks)?;
    alice_ks.device_id = Some(alice_dev_id.clone());
    let alice_signer = alice_ks.device_signer().map_err(std::io::Error::other)?;

    let mut bob_ks =
        LocalKeystoreState::generate("bob-sched-delay-dev").map_err(std::io::Error::other)?;
    bob_ks.agent_id = Some(bob_id.clone());
    crate::common::certified_keystore::certify_own_device(&mut bob_ks)?;
    bob_ks.device_id = Some(format_typed_id(IdKind::Device, bob_dev_raw));
    let bob_signer = bob_ks.device_signer().map_err(std::io::Error::other)?;
    let bob_sig_pk = bob_signer.public_key_bytes().to_vec();
    let mut alice_mls = MlsAgentClient::new_bound(alice_raw, alice_dev_raw, &alice_signer)?;
    let bob_mls = MlsAgentClient::new_bound(bob_raw, bob_dev_raw, &bob_signer)?;
    let bob_kp = bob_mls.create_key_package_bytes(false)?;
    let mut alice_grp = alice_mls.create_group_for_ds()?;
    let bob_expected = ExpectedMlsDeviceIdentity {
        agent_id: bob_raw,
        device_id: bob_dev_raw,
        device_signing_pubkey: bob_sig_pk,
    };
    let _ = alice_mls.stage_add_members_from_key_package_bytes(
        &mut alice_grp,
        &[(bob_kp.as_slice(), &bob_expected)],
    )?;
    alice_mls.merge_pending_commit(&mut alice_grp)?;
    let cur_epoch = alice_grp.epoch().as_u64();
    let gid = alice_grp.group_id().as_slice().to_vec();

    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let base_url = format!("http://{}", listener.local_addr()?);
    let start_now = now_unix_ms();
    alice_ks
        .bind_trusted_origin(&base_url, true)
        .map_err(std::io::Error::other)?;
    alice_ks.set_session(
        &base_url,
        format!("bba_sess_{}", "e".repeat(64)),
        start_now + 3_600_000,
    );
    save_keystore(&ks_path, pass.as_bytes(), &alice_ks).map_err(std::io::Error::other)?;

    let lock = acquire_mls_state_lock(&mls_path).map_err(std::io::Error::other)?;
    let mut loaded = load_or_init_mls_state(
        &mls_path,
        pass.as_bytes(),
        &alice_id,
        &alice_dev_id,
        &base_url,
        &alice_signer,
        start_now,
        &lock,
    )
    .map_err(std::io::Error::other)?;
    loaded.state.key_packages_uploaded = true;
    let mut gmap = BTreeMap::new();
    gmap.insert(chn_id.clone(), gid);
    loaded
        .persist_groups_with_client_locked(&alice_mls, &gmap, pass.as_bytes(), start_now, &lock)
        .map_err(std::io::Error::other)?;
    drop(lock);

    let deliver_at_ms = ((start_now / 1_000) * 1_000) + 120_000;
    let ttl_ms = 60_000u64;
    let expected_server_cache_exp = deliver_at_ms + ttl_ms;

    let dms_list_body = serde_json::to_vec(&DmListResponseDto {
        dms: vec![DmViewDto {
            dm_id: dm_id.clone(),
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
            created_at_ms: start_now,
            updated_at_ms: start_now,
            expires_at_ms: start_now + 86_400_000,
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
        }],
        next_cursor: None,
    })?;
    let sched_resp_body = serde_json::to_vec(&ScheduledDmViewDto {
        scheduled_id: sched_id.clone(),
        dm_id: dm_id.clone(),
        mls_epoch: cur_epoch,
        silent: false,
        expires_in_ms: Some(ttl_ms),
        effective_expires_in_ms: Some(ttl_ms),
        delete_after_read_ms: None,
        deliver_at_ms,
        created_at_ms: start_now,
    })?;

    let keys_bodies = [
        (
            alice_id.clone(),
            serde_json::to_vec(&keys_answer(&alice_ks))?,
        ),
        (bob_id.clone(), serde_json::to_vec(&keys_answer(&bob_ks))?),
    ];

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
                    let path = req_line.split_whitespace().nth(1).unwrap_or("/").to_string();
                    let mut content_len = 0usize;
                    loop {
                        let mut hdr = String::new();
                        if reader.read_line(&mut hdr).await.unwrap_or(0) == 0
                            || hdr == "\r\n"
                            || hdr == "\n"
                        {
                            break;
                        }
                        if let Some((name, val)) = hdr.split_once(':')
                            && name.trim().eq_ignore_ascii_case("content-length")
                        {
                            content_len = val.trim().parse().unwrap_or(0);
                        }
                    }
                    if content_len > 0 {
                        let mut body_buf = vec![0u8; content_len];
                        let _ = reader.read_exact(&mut body_buf).await;
                    }
                    let path_no_query = path.split('?').next().unwrap_or(&path);
                    let hdr_now = now_unix_ms();
                    let date_hdr = format_imf_fixdate(hdr_now);
                    if path_no_query.starts_with("/v1/dms/")
                        && path_no_query.ends_with("/scheduled")
                    {
                        // Flush HTTP headers immediately, then sleep 4.5 s before sending the JSON
                        // body so anchoring AFTER body read would stretch `cache_exp` by ~3.5 s!
                        let resp_head = format!(
                            "HTTP/1.1 201 Created\r\nDate: {date_hdr}\r\nX-BBA-Supported-Envelopes: bbasdm01, bbasdm01_ext, bbasdm02, mlspub1\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            sched_resp_body.len()
                        );
                        let _ = stream.write_all(resp_head.as_bytes()).await;
                        let _ = stream.flush().await;
                        tokio::time::sleep(Duration::from_millis(4_500)).await;
                        let _ = stream.write_all(&sched_resp_body).await;
                        let _ = stream.flush().await;
                        continue;
                    }
                    let (status, body): (u16, Vec<u8>) = if path_no_query == "/v1/dms" {
                        (200, dms_list_body.clone())
                    } else if let Some((_, keys)) = keys_bodies
                        .iter()
                        .find(|(id, _)| path_no_query == format!("/v1/agents/{id}/keys"))
                    {
                        (200, keys.clone())
                    } else if path_no_query == "/v1/mls/welcomes"
                        || (path_no_query.starts_with("/v1/groups/")
                            && path_no_query.ends_with("/mls/commits"))
                    {
                        (200, b"[]".to_vec())
                    } else {
                        let err = ApiErrorBody::new(ErrorCode::NotFound, "not found");
                        (404, serde_json::to_vec(&err).unwrap_or_default())
                    };
                    let reason = if status == 200 { "OK" } else { "Not Found" };
                    let resp_head = format!(
                        "HTTP/1.1 {status} {reason}\r\nDate: {date_hdr}\r\nX-BBA-Supported-Envelopes: bbasdm01, bbasdm01_ext, bbasdm02, mlspub1\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        body.len()
                    );
                    let _ = stream.write_all(resp_head.as_bytes()).await;
                    let _ = stream.write_all(&body).await;
                    let _ = stream.flush().await;
                }
            }
        }
    });

    let out = Command::new(hgy_bin())
        .env_clear()
        .env("PATH", std::env::var("PATH").unwrap_or_default())
        .env("HGY_PASSPHRASE", pass)
        .env("HOME", &dir)
        .args([
            "--server",
            &base_url,
            "--keystore",
            ks_path.to_str().unwrap_or_default(),
            "--mls-state",
            mls_path.to_str().unwrap_or_default(),
            "dm",
            "schedule",
            &dm_id,
            "--deliver-at",
            &deliver_at_ms.to_string(),
            "--expires-in-ms",
            &ttl_ms.to_string(),
            "--body",
            "DELAYED_SCHEDULE_RESPONSE_BODY",
        ])
        .output()
        .await?;
    assert_eq!(
        out.status.code(),
        Some(0),
        "delayed dm schedule failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let sched_stdout = String::from_utf8_lossy(&out.stdout);
    let sched_lines: Vec<&str> = sched_stdout.trim().lines().collect();
    assert!(
        sched_lines.len() == 2
            && sched_lines[0]
                .starts_with(&format!("Scheduled DM {sched_id} in {dm_id} (deliver_at="))
            && sched_lines[0].ends_with(')')
            && sched_lines[1] == "Text: DELAYED_SCHEDULE_RESPONSE_BODY"
            && !sched_stdout.contains("epoch=")
            && !sched_stdout.trim().starts_with('{'),
        "default dm schedule must emit its plain-text confirmation line plus Text: preview: {sched_stdout}"
    );

    let lock = acquire_mls_state_lock(&mls_path).map_err(std::io::Error::other)?;
    let reloaded = load_or_init_mls_state(
        &mls_path,
        pass.as_bytes(),
        &alice_id,
        &alice_dev_id,
        &base_url,
        &alice_signer,
        now_unix_ms(),
        &lock,
    )
    .map_err(std::io::Error::other)?
    .state;
    drop(lock);

    let cached = reloaded
        .cached_messages
        .get(&sched_id)
        .expect("scheduled DM plaintext must be cached under scheduled_id");
    let cached_exp = cached
        .expires_at_ms
        .expect("scheduled DM cached message must carry expires_at_ms");
    assert!(
        cached_exp <= expected_server_cache_exp + 1_000,
        "4.5s delayed schedule response MUST NOT stretch cached local expiry (got {cached_exp}, expected <= {})",
        expected_server_cache_exp + 1_000
    );
    assert!(
        cached_exp >= expected_server_cache_exp.saturating_sub(1_000),
        "cached local expiry must track true server deadline within 1s (got {cached_exp}, expected >= {})",
        expected_server_cache_exp.saturating_sub(1_000)
    );

    let _ = stop_tx.send(());
    while tasks.join_next().await.is_some() {}
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}
