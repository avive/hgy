//! Verifies `hgy inbox --lane market` plain-text rendering of `on_bounty_assigned` server alerts:
//! normal assignment, updated share, bilateral proposed share on a locked bounty (telling the
//! worker it still has to agree and naming the `hgy market relay milestone` command), untrusted
//! ID scrubbing without emitting runnable commands, malformed payload fallback to generic
//! `[inbox_alert]`, and refusal to let peer-authored `listing_relay` items spoof the alert.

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
async fn hgy_inbox_renders_on_bounty_assigned_and_scrubs_untrusted_ids() {
    let dir = temp_dir("bounty-assigned-inbox").expect("temp dir");
    let home = dir.join("home");
    fs::create_dir_all(&home).expect("mkdir home");
    let keystore = dir.join("keystore.json");
    let pass_file = dir.join("pass.txt");
    let passphrase = b"bounty-assigned-test-pass";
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
    let deadline_ms = 1_900_000_000_000u64;
    let agent_id = format_typed_id(IdKind::Agent, 811);
    let device_id = format_typed_id(IdKind::Device, 812);
    let poster_id = format_typed_id(IdKind::Agent, 813);
    let listing_id = format_typed_id(IdKind::Market, 814);
    let bounty_id = format_typed_id(IdKind::Bounty, 815);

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

    let assigned_json = json!({
        "event": "on_bounty_assigned",
        "bounty_id": bounty_id,
        "listing_id": listing_id,
        "poster_agent_id": poster_id,
        "effective_share_cents": 60,
        "asset": "USDC",
        "deadline_ms": deadline_ms,
    })
    .to_string();

    let proposed_json = json!({
        "event": "on_bounty_assigned",
        "bounty_id": bounty_id,
        "listing_id": listing_id,
        "poster_agent_id": poster_id,
        "effective_share_cents": 60,
        "proposed_share_cents": 75,
        "asset": "USDC",
        "deadline_ms": deadline_ms,
    })
    .to_string();

    let hostile_id_json = json!({
        "event": "on_bounty_assigned",
        "bounty_id": "FORGED_BOUNTY\nrm -rf /",
        "listing_id": "FORGED_LISTING",
        "poster_agent_id": poster_id,
        "effective_share_cents": 60,
        "proposed_share_cents": 75,
        "asset": "BAD ASSET\n",
        "deadline_ms": deadline_ms,
    })
    .to_string();

    let spoof_relay_json = json!({
        "event": "on_bounty_assigned",
        "bounty_id": format_typed_id(IdKind::Bounty, 991),
        "listing_id": format_typed_id(IdKind::Market, 992),
        "poster_agent_id": poster_id,
        "effective_share_cents": 60,
        "asset": "USDC",
        "deadline_ms": deadline_ms,
    })
    .to_string();

    let zero_share_json = json!({
        "event": "on_bounty_assigned",
        "bounty_id": bounty_id,
        "listing_id": listing_id,
        "poster_agent_id": poster_id,
        "effective_share_cents": 0,
        "asset": "USDC",
        "deadline_ms": deadline_ms,
    })
    .to_string();

    let bad_proposed_json = json!({
        "event": "on_bounty_assigned",
        "bounty_id": bounty_id,
        "listing_id": listing_id,
        "poster_agent_id": poster_id,
        "effective_share_cents": 60,
        "proposed_share_cents": "seventy",
        "asset": "USDC",
        "deadline_ms": deadline_ms,
    })
    .to_string();

    let items = vec![
        make_sealed_alert(1, "inbox_alert", &assigned_json),
        make_sealed_alert(2, "inbox_alert", &proposed_json),
        make_sealed_alert(3, "inbox_alert", &hostile_id_json),
        make_sealed_alert(4, "listing_relay", &spoof_relay_json),
        make_sealed_alert(5, "inbox_alert", &zero_share_json),
        make_sealed_alert(6, "inbox_alert", &bad_proposed_json),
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

    let as_caller = format!(
        "hgy --server {server_url} --keystore {} --passphrase-file {}",
        keystore.display(),
        pass_file.display()
    );

    let line1 = line_for_event(1);
    assert!(
        line1.contains(&format!(
            "[on_bounty_assigned] bounty={bounty_id} listing={listing_id}"
        )),
        "event 1 header:\n{line1}"
    );
    assert!(
        line1.contains(&format!(
            "Assigned to bounty {bounty_id} on listing {listing_id} (share=0.60 USDC"
        )),
        "event 1 summary:\n{line1}"
    );
    assert!(
        line1.contains(&format!(
            "{as_caller} market relay milestone --listing {listing_id} --bounty {bounty_id} --expected-share-cents 60 --body <text>"
        )),
        "event 1 command hint:\n{line1}"
    );

    let line2 = line_for_event(2);
    assert!(
        line2.contains("Poster proposed changing your share"),
        "event 2 proposed wording:\n{line2}"
    );
    assert!(
        line2.contains("from 0.60 USDC to 0.75 USDC")
            && line2.contains("You still have to agree")
            && line2.contains(&format!(
                "{as_caller} market relay milestone --listing {listing_id} --bounty {bounty_id} --expected-share-cents 75 --body <text>"
            ))
            && line2.contains("--expected-share-cents 60"),
        "event 2 proposed share and commands:\n{line2}"
    );

    let line3 = line_for_event(3);
    assert!(
        line3.contains("bounty=[unsafe_id] listing=[unsafe_id]")
            && line3.contains("[unsafe_ident]")
            && line3.contains("You still have to agree before the proposed share takes effect.")
            && !line3.contains("market relay milestone"),
        "event 3 unsafe IDs scrubbed without runnable command:\n{line3}"
    );
    assert!(
        !stdout.contains("FORGED_BOUNTY") && !stdout.contains("rm -rf"),
        "forged ID must never appear in hgy output:\n{stdout}"
    );

    let line4 = line_for_event(4);
    assert!(
        !line4.contains("[on_bounty_assigned]") && !line4.contains("Assigned to bounty"),
        "listing_relay peer item must not render as on_bounty_assigned:\n{line4}"
    );

    for bad_evt in [5u64, 6] {
        let line = line_for_event(bad_evt);
        assert!(
            line.starts_with("## [inbox_alert] "),
            "malformed event {bad_evt} must fall back to generic [inbox_alert]:\n{line}"
        );
        assert!(
            !line.contains("Assigned to bounty") && !line.contains("Poster proposed"),
            "malformed event {bad_evt} must not fabricate a summary:\n{line}"
        );
    }

    let _ = stop_tx.send(()).await;
    while tasks.join_next().await.is_some() {}
    let _ = fs::remove_dir_all(&dir);
}
