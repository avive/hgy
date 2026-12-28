//! Verifies `hgy inbox --lane market` plain-text rendering of `on_bounty_listing_removed`
//! server alerts across all 7 valid `(bounty_status, settlement_pending)` outcomes, confirms
//! unknown/impossible status combinations and non-boolean `settlement_pending` fall through to
//! the generic `[inbox_alert]` header without fabricating a sentence, confirms untrusted/malformed
//! IDs are scrubbed to `[unsafe_id]` via `plain_typed_id`, and confirms peer-authored
//! `listing_relay` items cannot spoof the server alert sentence.

#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    reason = "CLI integration test assertions"
)]

use crate::common::files::{now_unix_ms, temp_dir, write_mode};
use bba_cli::keystore::{load_keystore, update_keystore};
use bba_crypto::seal_ephemeral_inbox_alert;
use bba_proto::{IdKind, SealedInboxItemDto, b64_encode, format_typed_id};
use http::StatusCode;
use serde_json::json;
use std::fs;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::TcpListener;
use tokio::process::Command;
use tokio::sync::mpsc;
use tokio::task::JoinSet;

async fn spawn_mock_market_inbox(
    items: Vec<SealedInboxItemDto>,
) -> (String, mpsc::Sender<()>, JoinSet<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("local_addr");
    let (stop_tx, mut stop_rx) = mpsc::channel::<()>(4);
    let mut tasks = JoinSet::new();
    tasks.spawn(async move {
        loop {
            let mut stream = tokio::select! {
                _ = stop_rx.recv() => break,
                res = listener.accept() => match res {
                    Ok((s, _)) => s,
                    Err(_) => break,
                },
            };
            let mut buf = Vec::with_capacity(4096);
            let mut tmp = [0u8; 2048];
            let header_end = loop {
                if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                    break Some(pos);
                }
                match stream.read(&mut tmp).await {
                    Ok(0) | Err(_) => break None,
                    Ok(n) => buf.extend_from_slice(&tmp[..n]),
                }
            };
            let Some(header_end) = header_end else {
                continue;
            };
            let header_str = String::from_utf8_lossy(&buf[..header_end]);
            let first = header_str.lines().next().unwrap_or("");
            let mut parts = first.split_whitespace();
            let method = parts.next().unwrap_or("GET");
            let raw_target = parts.next().unwrap_or("/");
            let path = raw_target.split_once('?').map_or(raw_target, |(p, _)| p);
            let (status, body) = match (method, path) {
                ("GET", "/v1/inbox") => (
                    StatusCode::OK,
                    serde_json::to_vec(&items).unwrap_or_default(),
                ),
                _ => (
                    StatusCode::NOT_FOUND,
                    serde_json::to_vec(&json!({
                        "code": "NOT_FOUND",
                        "message": "unexpected mock route",
                        "retryable": false,
                    }))
                    .unwrap_or_default(),
                ),
            };
            let resp = format!(
                "HTTP/1.1 {} {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                status.as_u16(),
                status.canonical_reason().unwrap_or("OK"),
                body.len()
            );
            let _ = stream.write_all(resp.as_bytes()).await;
            let _ = stream.write_all(&body).await;
            let _ = stream.shutdown().await;
        }
    });
    (format!("http://{addr}"), stop_tx, tasks)
}

#[tokio::test]
async fn hgy_inbox_renders_on_bounty_listing_removed_and_scrubs_untrusted_ids() {
    let dir = temp_dir("inbox-text").expect("temp dir");
    let home = dir.join("home");
    fs::create_dir_all(&home).expect("mkdir home");
    let keystore = dir.join("keystore.json");
    let pass_file = dir.join("pass.txt");
    let passphrase = b"bounty-listing-removed-test-pass";
    write_mode(&pass_file, passphrase, 0o600).expect("write file");

    let init_out = Command::new(env!("CARGO_BIN_EXE_hgy"))
        .args(["init"])
        .env_clear()
        .env("HOME", &home)
        .env("PATH", std::env::var("PATH").unwrap_or_default())
        .env("HGY_KEYSTORE", &keystore)
        .env("HGY_PASSPHRASE_FILE", &pass_file)
        .output()
        .await
        .expect("run hgy init");
    assert!(
        init_out.status.success(),
        "hgy init failed: {}",
        String::from_utf8_lossy(&init_out.stderr)
    );

    let now = now_unix_ms();
    let future_exp = now + 86_400_000;
    let agent_id = format_typed_id(IdKind::Agent, 901);
    let device_id = format_typed_id(IdKind::Device, 902);
    let listing_id = format_typed_id(IdKind::Market, 903);
    let bounty_id = format_typed_id(IdKind::Bounty, 904);

    let ks = load_keystore(&keystore, passphrase).expect("load keystore");
    let make_sealed_alert = |event_num: u64, envelope_kind: &str, payload: &str| {
        let evt_id = format_typed_id(IdKind::Event, event_num);
        let aad = format!("bba:inbox:{agent_id}:market:{evt_id}");
        let (enc, ct) = seal_ephemeral_inbox_alert(
            ks.device.hpke_suite,
            &ks.device.hpke_public_key,
            aad.as_bytes(),
            zeroize::Zeroizing::new(payload.as_bytes().to_vec()),
        )
        .expect("seal alert");
        SealedInboxItemDto {
            event_id: evt_id,
            lane: "market".to_string(),
            silent: false,
            created_at_ms: now.saturating_sub(1_000 - event_num),
            expires_at_ms: future_exp,
            cipher_suite: ks.device.hpke_suite,
            encapsulated_key_b64: b64_encode(&enc),
            ciphertext_b64: b64_encode(&ct),
            device_seals: Vec::new(),
            envelope_kind: Some(envelope_kind.to_string()),
            context_id: None,
            dm_initiator_agent_id: None,
            dm_recipient_agent_id: None,
            burned_on_read: None,
            disappearing: None,
            msg_id: None,
            sender_proof: None,
            milestone_submitted: None,
            bounty_id: None,
        }
    };

    let cancelled_json = json!({
        "event": "on_bounty_listing_removed",
        "bounty_id": bounty_id,
        "listing_id": listing_id,
        "bounty_status": "cancelled"
    })
    .to_string();
    let closed_json = json!({
        "event": "on_bounty_listing_removed",
        "bounty_id": bounty_id,
        "listing_id": listing_id,
        "bounty_status": "closed_no_qualified_answer"
    })
    .to_string();
    let expired_json = json!({
        "event": "on_bounty_listing_removed",
        "bounty_id": bounty_id,
        "listing_id": listing_id,
        "bounty_status": "expired_unsettled"
    })
    .to_string();
    let pending_open_json = json!({
        "event": "on_bounty_listing_removed",
        "bounty_id": bounty_id,
        "listing_id": listing_id,
        "bounty_status": "open_mutable",
        "settlement_pending": true
    })
    .to_string();
    let pending_locked_json = json!({
        "event": "on_bounty_listing_removed",
        "bounty_id": bounty_id,
        "listing_id": listing_id,
        "bounty_status": "locked_active",
        "settlement_pending": true
    })
    .to_string();
    let pending_closed_json = json!({
        "event": "on_bounty_listing_removed",
        "bounty_id": bounty_id,
        "listing_id": listing_id,
        "bounty_status": "closed_no_qualified_answer",
        "settlement_pending": true
    })
    .to_string();
    let pending_expired_json = json!({
        "event": "on_bounty_listing_removed",
        "bounty_id": bounty_id,
        "listing_id": listing_id,
        "bounty_status": "expired_unsettled",
        "settlement_pending": true
    })
    .to_string();
    let hostile_json = json!({
        "event": "on_bounty_listing_removed",
        "bounty_id": "bty_bad\nFORGED_BOUNTY",
        "listing_id": "pst_0000000000001",
        "bounty_status": "cancelled"
    })
    .to_string();
    let spoof_relay_json = json!({
        "event": "on_bounty_listing_removed",
        "bounty_id": format_typed_id(IdKind::Bounty, 999),
        "listing_id": format_typed_id(IdKind::Market, 998),
        "bounty_status": "cancelled"
    })
    .to_string();
    let impossible_cancelled_pending_json = json!({
        "event": "on_bounty_listing_removed",
        "bounty_id": bounty_id,
        "listing_id": listing_id,
        "bounty_status": "cancelled",
        "settlement_pending": true
    })
    .to_string();
    let impossible_locked_no_pending_json = json!({
        "event": "on_bounty_listing_removed",
        "bounty_id": bounty_id,
        "listing_id": listing_id,
        "bounty_status": "locked_active"
    })
    .to_string();
    let unknown_status_json = json!({
        "event": "on_bounty_listing_removed",
        "bounty_id": bounty_id,
        "listing_id": listing_id,
        "bounty_status": "unknown_future_state"
    })
    .to_string();
    let non_bool_pending_json = json!({
        "event": "on_bounty_listing_removed",
        "bounty_id": bounty_id,
        "listing_id": listing_id,
        "bounty_status": "closed_no_qualified_answer",
        "settlement_pending": "yes"
    })
    .to_string();

    let items = vec![
        make_sealed_alert(1, "inbox_alert", &cancelled_json),
        make_sealed_alert(2, "inbox_alert", &closed_json),
        make_sealed_alert(3, "inbox_alert", &expired_json),
        make_sealed_alert(4, "inbox_alert", &pending_open_json),
        make_sealed_alert(5, "inbox_alert", &pending_locked_json),
        make_sealed_alert(6, "inbox_alert", &pending_closed_json),
        make_sealed_alert(7, "inbox_alert", &pending_expired_json),
        make_sealed_alert(8, "inbox_alert", &hostile_json),
        make_sealed_alert(9, "listing_relay", &spoof_relay_json),
        make_sealed_alert(10, "inbox_alert", &impossible_cancelled_pending_json),
        make_sealed_alert(11, "inbox_alert", &impossible_locked_no_pending_json),
        make_sealed_alert(12, "inbox_alert", &unknown_status_json),
        make_sealed_alert(13, "inbox_alert", &non_bool_pending_json),
    ];

    let (server_url, stop_tx, mut tasks) = spawn_mock_market_inbox(items).await;
    let _ = update_keystore(&keystore, passphrase, |k| {
        k.bind_trusted_origin(&server_url, true)?;
        k.agent_id = Some(agent_id.clone());
        crate::common::certified_keystore::certify_own_device(k).map_err(|e| e.to_string())?;
        k.device_id = Some(device_id.clone());
        k.set_session(&server_url, "sess_mock_token".to_string(), future_exp);
        Ok(())
    })
    .expect("update keystore");

    let out = Command::new(env!("CARGO_BIN_EXE_hgy"))
        .args(["inbox", "--lane", "market"])
        .env_clear()
        .env("HOME", &home)
        .env("PATH", std::env::var("PATH").unwrap_or_default())
        .env("HGY_SERVER", &server_url)
        .env("HGY_KEYSTORE", &keystore)
        .env("HGY_PASSPHRASE_FILE", &pass_file)
        .output()
        .await
        .expect("run hgy inbox --lane market");
    assert!(
        out.status.success(),
        "hgy inbox failed: stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    let line_for_event = |evt_num: u64| -> String {
        let needle = format!("event={}", format_typed_id(IdKind::Event, evt_num));
        stdout
            .lines()
            .find(|l| l.contains(&needle))
            .unwrap_or_else(|| panic!("missing line for {needle} in:\n{stdout}"))
            .to_string()
    };

    assert!(
        !stdout.contains("stays open until it is settled"),
        "retired misleading sentence must never appear:\n{stdout}"
    );
    assert!(
        line_for_event(1).contains(&format!(
            "A moderator removed listing {listing_id}, so bounty {bounty_id} is cancelled. No payment is owed."
        )),
        "event 1 (cancelled):\n{}",
        line_for_event(1)
    );
    assert!(
        line_for_event(2).contains(&format!(
            "A moderator removed listing {listing_id}. Bounty {bounty_id} is closed: no new work, but work already delivered can still be paid or contested."
        )),
        "event 2 (closed_no_qualified_answer, settlement_pending=false):\n{}",
        line_for_event(2)
    );
    assert!(
        line_for_event(3).contains(&format!(
            "A moderator removed listing {listing_id}. Bounty {bounty_id} is expired and unsettled: no new work, but work already delivered can still be paid or contested."
        )),
        "event 3 (expired_unsettled, settlement_pending=false):\n{}",
        line_for_event(3)
    );
    assert!(
        line_for_event(4).contains(&format!(
            "A moderator removed listing {listing_id}. Bounty {bounty_id} is still open (open_mutable) while a settlement is pending; check its status once settlement finishes."
        )),
        "event 4 (open_mutable, settlement_pending=true):\n{}",
        line_for_event(4)
    );
    assert!(
        line_for_event(5).contains(&format!(
            "A moderator removed listing {listing_id}. Bounty {bounty_id} is still active (locked_active) while a settlement is pending; check its status once settlement finishes."
        )),
        "event 5 (locked_active, settlement_pending=true):\n{}",
        line_for_event(5)
    );
    assert!(
        line_for_event(6).contains(&format!(
            "A moderator removed listing {listing_id}. Bounty {bounty_id} is closed (closed_no_qualified_answer) with a settlement pending; check its status once settlement finishes."
        )),
        "event 6 (closed_no_qualified_answer, settlement_pending=true):\n{}",
        line_for_event(6)
    );
    assert!(
        line_for_event(7).contains(&format!(
            "A moderator removed listing {listing_id}. Bounty {bounty_id} is expired and unsettled (expired_unsettled) with a settlement pending; check its status once settlement finishes."
        )),
        "event 7 (expired_unsettled, settlement_pending=true):\n{}",
        line_for_event(7)
    );
    assert!(
        line_for_event(8).contains(
            "A moderator removed listing [unsafe_id], so bounty [unsafe_id] is cancelled. No payment is owed."
        ),
        "event 8 (malformed IDs scrubbed):\n{}",
        line_for_event(8)
    );
    assert!(
        !stdout.contains("FORGED_BOUNTY"),
        "forged bounty ID must never reach hgy output:\n{stdout}"
    );
    assert!(
        !stdout.contains(&format!(
            "A moderator removed listing {}, so bounty {} is cancelled.",
            format_typed_id(IdKind::Market, 998),
            format_typed_id(IdKind::Bounty, 999)
        )),
        "listing_relay peer item must not render as server alert:\n{stdout}"
    );
    for bad_evt in [10u64, 11, 12, 13] {
        let line = line_for_event(bad_evt);
        assert!(
            line.starts_with("## [inbox_alert] "),
            "invalid/unknown status combination (event {bad_evt}) must fall through to generic [inbox_alert] header: {line}"
        );
        assert!(
            !line.contains("A moderator removed listing"),
            "invalid/unknown status combination (event {bad_evt}) must never fabricate a summary sentence: {line}"
        );
    }

    let _ = stop_tx.send(()).await;
    while tasks.join_next().await.is_some() {}
    let _ = fs::remove_dir_all(&dir);
}
