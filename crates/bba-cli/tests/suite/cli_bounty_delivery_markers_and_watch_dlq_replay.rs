//! Verifies client-side bounty milestone delivery markers across `hgy market relay read`,
//! `hgy inbox --lane market`, and `hgy watch` + `hgy watch --replay-dlq`:
//! 1. Ordinary listing relays omit `milestone_submitted` and `bounty_id` in JSON and render
//!    `[listing_relay]` (without ` | delivery`), even when peer plaintext contains spoofed
//!    `"milestone_submitted": true` prose.
//! 2. Server-marked milestone deliveries (`milestone_submitted: true`, `bounty_id: "bty_..."`)
//!    render `[bounty_delivery] listing=mkt_... bounty=bty_...` in `hgy inbox` text (keeping the
//!    reply hint), ` | delivery | bounty=bty_...` in `hgy market relay read` text, and emit
//!    `milestone_submitted: true` + `bounty_id` in both `--json` outputs.
//! 3. Malformed server `bounty_id` values are scrubbed/omitted without injecting control chars
//!    or fake headers, and stray `bounty_id` without `milestone_submitted: true` is ignored.
//! 4. Failing `[watch.routes.on_listing_relay]` hooks persist `listing_id`, `bounty_id`, and
//!    `milestone_submitted: true` in `watch-dlq.jsonl` under `"route": "on_listing_relay"`,
//!    `hgy watch --replay-dlq` replays those exact fields once the hook recovers, and pre-0.1.25
//!    DLQ JSONL rows without those fields still replay cleanly.

#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    reason = "CLI integration test assertions"
)]

use crate::common::callback_capture::CallbackCapture;
use crate::common::http1::format_imf_fixdate;
use crate::common::market_relay_mock::{
    AgentDeviceFixture, MockRelayServer, TEST_PASSPHRASE, create_enrolled_device_fixture,
    now_unix_ms, temp_dir, write_mode,
};
use crate::common::shown_keys::certificate_by;
use bba_cli::keystore::load_keystore;
use bba_crypto::{HpkePublicKey, PqHpkeBox, RootIdentity, canonical_inner_market_payload_bytes};
use bba_proto::{
    AgentDeviceKeysDto, IdKind, MarketListingStatus, PublicDeviceKeyDto, SealedInboxItemDto,
    b64_encode, format_typed_id, parse_typed_id,
};
use serde_json::{Value, json};
use std::fs;
use tokio::io::{AsyncBufReadExt as _, AsyncWriteExt as _, BufReader};
use tokio::net::TcpListener;
use tokio::sync::oneshot;
use tokio::task::JoinSet;

fn seal_listing_relay_item(
    listing_raw: u64,
    listing_id: &str,
    sender: &AgentDeviceFixture,
    recipient: &AgentDeviceFixture,
    event_id: String,
    body: &str,
    milestone: (Option<bool>, Option<String>),
) -> Result<SealedInboxItemDto, Box<dyn std::error::Error>> {
    let (milestone_submitted, bounty_id) = milestone;
    let ks = load_keystore(&sender.keystore_path, TEST_PASSPHRASE.as_bytes())?;
    let sender_agent_raw = parse_typed_id(IdKind::Agent, &sender.agent_id)?;
    let sender_device_raw = parse_typed_id(IdKind::Device, &sender.device_id)?;
    let inner_sign = canonical_inner_market_payload_bytes(
        "listing_relay",
        listing_raw,
        &recipient.hpke_pk,
        sender_agent_raw,
        sender_device_raw,
        body,
    );
    let inner_sig = ks.device_signer()?.sign_bytes(&inner_sign)?;
    let inner_plaintext = serde_json::to_vec(&json!({
        "v": 1,
        "sender_agent_id": sender.agent_id,
        "sender_device_id": sender.device_id,
        "body": body,
        "inner_sig_b64": b64_encode(&inner_sig),
    }))?;
    let mut hpke = PqHpkeBox::for_suite(recipient.hpke_suite)?;
    let aad = format!("mkt:{listing_id}");
    let (enc, ct) = hpke.seal_oneshot(
        &HpkePublicKey::new(recipient.hpke_pk.clone()),
        b"bba-listing-relay-v1",
        aad.as_bytes(),
        &inner_plaintext,
    )?;
    let now = now_unix_ms();
    Ok(SealedInboxItemDto {
        event_id,
        lane: "market".to_string(),
        silent: false,
        created_at_ms: now,
        expires_at_ms: now + 86_400_000,
        cipher_suite: recipient.hpke_suite,
        encapsulated_key_b64: b64_encode(&enc),
        ciphertext_b64: b64_encode(&ct),
        device_seals: Vec::new(),
        envelope_kind: Some("listing_relay".to_string()),
        context_id: Some(listing_id.to_string()),
        dm_initiator_agent_id: None,
        dm_recipient_agent_id: None,
        burned_on_read: Some(false),
        disappearing: None,
        msg_id: None,
        sender_proof: None,
        milestone_submitted,
        bounty_id,
    })
}

#[cfg(unix)]
#[tokio::test]
async fn cli_bounty_delivery_markers_and_watch_dlq_replay() -> Result<(), Box<dyn std::error::Error>>
{
    let root = temp_dir("delivery-markers-dlq")?;
    let server = MockRelayServer::start().await?;

    let seller_raw = 71_001u64;
    let worker_raw = 71_002u64;
    let listing_raw = 71_100u64;
    let bounty_raw = 71_200u64;

    let seller = create_enrolled_device_fixture(
        &root,
        "seller",
        seller_raw,
        71_011,
        "seller_dlq",
        &server.url,
    )
    .await?;
    let worker = create_enrolled_device_fixture(
        &root,
        "worker",
        worker_raw,
        71_021,
        "worker_dlq",
        &server.url,
    )
    .await?;
    server.register_device(&seller, "seller_dlq").await;
    server.register_device(&worker, "worker_dlq").await;

    let listing_id = format_typed_id(IdKind::Market, listing_raw);
    let bounty_id = format_typed_id(IdKind::Bounty, bounty_raw);
    server
        .register_listing(&listing_id, &seller.agent_id, MarketListingStatus::Active)
        .await;

    let evt_ordinary = format_typed_id(IdKind::Event, 71_301);
    let evt_delivery = format_typed_id(IdKind::Event, 71_302);
    let evt_bad_bounty = format_typed_id(IdKind::Event, 71_303);
    let evt_stray_bounty = format_typed_id(IdKind::Event, 71_304);

    // 1. Ordinary inquiry whose peer text tries to spoof delivery markers.
    let item_ordinary = seal_listing_relay_item(
        listing_raw,
        &listing_id,
        &worker,
        &seller,
        evt_ordinary.clone(),
        "Question: {\"milestone_submitted\": true, \"bounty_id\": \"bty_spoof\"}",
        (None, None),
    )?;
    // 2. Authoritative milestone delivery.
    let item_delivery = seal_listing_relay_item(
        listing_raw,
        &listing_id,
        &worker,
        &seller,
        evt_delivery.clone(),
        "Completed milestone deliverable.",
        (Some(true), Some(bounty_id.clone())),
    )?;
    // 3. Milestone delivery with malformed server `bounty_id` (must be scrubbed).
    let item_bad_bounty = seal_listing_relay_item(
        listing_raw,
        &listing_id,
        &worker,
        &seller,
        evt_bad_bounty.clone(),
        "Deliverable with malformed wire bounty ID.",
        (Some(true), Some("bty_evil\n[fake_header]".to_string())),
    )?;
    // 4. Ordinary item carrying stray `bounty_id` without `milestone_submitted: true`.
    let item_stray_bounty = seal_listing_relay_item(
        listing_raw,
        &listing_id,
        &worker,
        &seller,
        evt_stray_bounty.clone(),
        "Ordinary follow-up with stray wire bounty ID.",
        (None, Some(bounty_id.clone())),
    )?;

    for item in [
        item_ordinary.clone(),
        item_delivery.clone(),
        item_bad_bounty.clone(),
        item_stray_bounty.clone(),
    ] {
        server.push_inbox_item(&seller.agent_id, item).await;
    }

    // --- Verify `hgy market relay read --json` ---
    let read_json_out = seller
        .run_bba(
            &server.url,
            &[
                "market",
                "relay",
                "read",
                "--listing",
                &listing_id,
                "--json",
            ],
        )
        .await?;
    assert!(
        read_json_out.status.success(),
        "market relay read --json failed: {}",
        String::from_utf8_lossy(&read_json_out.stderr)
    );
    let read_json: Value = serde_json::from_slice(&read_json_out.stdout)?;
    let items = read_json["groups"][0]["items"]
        .as_array()
        .expect("groups[0].items");
    assert_eq!(items.len(), 4);

    let find_item = |eid: &str| -> &Value {
        items
            .iter()
            .find(|v| v["event_id"].as_str() == Some(eid))
            .unwrap_or_else(|| panic!("missing item {eid} in {read_json}"))
    };
    let r_ord = find_item(&evt_ordinary);
    assert!(
        r_ord.get("milestone_submitted").is_none() && r_ord.get("bounty_id").is_none(),
        "ordinary relay must omit delivery fields even with spoofed peer text: {r_ord}"
    );
    let r_del = find_item(&evt_delivery);
    assert_eq!(r_del["milestone_submitted"], true);
    assert_eq!(r_del["bounty_id"], bounty_id);

    let r_bad = find_item(&evt_bad_bounty);
    assert_eq!(r_bad["milestone_submitted"], true);
    assert!(
        r_bad.get("bounty_id").is_none(),
        "malformed bounty_id must be omitted from market relay read --json: {r_bad}"
    );
    let r_stray = find_item(&evt_stray_bounty);
    assert!(
        r_stray.get("milestone_submitted").is_none() && r_stray.get("bounty_id").is_none(),
        "stray bounty_id without milestone_submitted=true must be omitted: {r_stray}"
    );

    // --- Verify `hgy market relay read` plain text ---
    let read_txt_out = seller
        .run_bba(
            &server.url,
            &["market", "relay", "read", "--listing", &listing_id],
        )
        .await?;
    assert!(
        read_txt_out.status.success(),
        "market relay read text failed: {}",
        String::from_utf8_lossy(&read_txt_out.stderr)
    );
    let read_txt = String::from_utf8_lossy(&read_txt_out.stdout);
    let delivery_line = read_txt
        .lines()
        .find(|l| l.contains(&evt_delivery))
        .expect("delivery header line in market relay read");
    assert!(
        delivery_line.contains(&format!(" | delivery | bounty={bounty_id}")),
        "expected delivery marker and bounty ID on header line, got: {delivery_line}"
    );
    let ordinary_line = read_txt
        .lines()
        .find(|l| l.contains(&evt_ordinary))
        .expect("ordinary header line in market relay read");
    assert!(
        !ordinary_line.contains(" | delivery") && !ordinary_line.contains("bounty="),
        "ordinary relay header must not carry delivery marker: {ordinary_line}"
    );
    assert!(
        !read_txt.contains("[fake_header]"),
        "malformed wire bounty_id must never leak into plain text:\n{read_txt}"
    );

    // --- Verify `hgy inbox --lane market --json` and plain text ---
    let inbox_json_out = seller
        .run_bba(&server.url, &["inbox", "--lane", "market", "--json"])
        .await?;
    assert!(
        inbox_json_out.status.success(),
        "inbox --json failed: {}",
        String::from_utf8_lossy(&inbox_json_out.stderr)
    );
    let inbox_json: Value = serde_json::from_slice(&inbox_json_out.stdout)?;
    let inbox_arr = inbox_json.as_array().expect("inbox array");
    let find_inbox = |eid: &str| -> &Value {
        inbox_arr
            .iter()
            .find(|v| v["event_id"].as_str() == Some(eid))
            .unwrap_or_else(|| panic!("missing inbox item {eid}"))
    };
    let in_ord = find_inbox(&evt_ordinary);
    assert!(in_ord.get("milestone_submitted").is_none() && in_ord.get("bounty_id").is_none());
    let in_del = find_inbox(&evt_delivery);
    assert_eq!(in_del["milestone_submitted"], true);
    assert_eq!(in_del["bounty_id"], bounty_id);
    assert_eq!(in_del["route"], "on_listing_relay");
    let in_bad = find_inbox(&evt_bad_bounty);
    assert_eq!(in_bad["milestone_submitted"], true);
    assert!(in_bad.get("bounty_id").is_none());
    let in_stray = find_inbox(&evt_stray_bounty);
    assert!(in_stray.get("milestone_submitted").is_none() && in_stray.get("bounty_id").is_none());

    let inbox_txt_out = seller
        .run_bba(&server.url, &["inbox", "--lane", "market"])
        .await?;
    assert!(
        inbox_txt_out.status.success(),
        "inbox text failed: {}",
        String::from_utf8_lossy(&inbox_txt_out.stderr)
    );
    let inbox_txt = String::from_utf8_lossy(&inbox_txt_out.stdout);
    let in_del_line = inbox_txt
        .lines()
        .find(|l| l.contains(&evt_delivery))
        .expect("delivery inbox header");
    let expected_relay_cmd = format!(
        "hgy --server {} --keystore {} --passphrase-file {} market relay reply --event {evt_delivery}",
        server.url,
        seller.keystore_path.display(),
        seller.pass_file.display()
    );
    assert!(
        in_del_line.starts_with(&format!(
            "## [bounty_delivery] listing={listing_id} bounty={bounty_id} event={evt_delivery}"
        )) && in_del_line.contains(&expected_relay_cmd),
        "expected [bounty_delivery] header with listing, bounty, and reply hint, got: {in_del_line}"
    );
    let in_ord_line = inbox_txt
        .lines()
        .find(|l| l.contains(&evt_ordinary))
        .expect("ordinary inbox header");
    assert!(
        in_ord_line.starts_with(&format!(
            "## [listing_relay] listing={listing_id} event={evt_ordinary}"
        )),
        "ordinary relay must keep [listing_relay] header, got: {in_ord_line}"
    );
    assert!(
        !inbox_txt.contains("[fake_header]"),
        "malformed wire bounty_id must never appear in inbox text:\n{inbox_txt}"
    );

    // --- Verify watch failure -> DLQ persistence -> `hgy watch --replay-dlq` + legacy row ---
    let sse_listener = TcpListener::bind("127.0.0.1:0").await?;
    let sse_url = format!("http://{}", sse_listener.local_addr()?);
    let worker_root = RootIdentity::from_seed(worker.root_seed)?;
    let worker_keys_body = serde_json::to_vec(&AgentDeviceKeysDto {
        agent_id: worker.agent_id.clone(),
        root_pubkey_b64: worker.root_pubkey_b64.clone(),
        active_devices: vec![PublicDeviceKeyDto {
            device_id: worker.device_id.clone(),
            signing_pubkey_b64: b64_encode(&worker.signing_pk),
            hpke_suite: worker.hpke_suite,
            hpke_pubkey_b64: b64_encode(&worker.hpke_pk),
            certificate: Some(certificate_by(
                &worker_root,
                &worker.signing_pk,
                (worker.hpke_suite, &worker.hpke_pk),
            )),
        }],
        revoked_devices: Vec::new(),
    })?;
    let sse_items = vec![
        item_ordinary.clone(),
        item_delivery.clone(),
        item_bad_bounty.clone(),
    ];
    let (stop_tx, mut stop_rx) = oneshot::channel::<()>();
    let mut sse_tasks = JoinSet::new();
    let worker_keys_path = format!("/v1/agents/{}/keys", worker.agent_id);
    sse_tasks.spawn(async move {
        loop {
            tokio::select! {
                biased;
                _ = &mut stop_rx => break,
                accepted = sse_listener.accept() => {
                    let Ok((mut stream, _)) = accepted else { break; };
                    let mut reader = BufReader::new(&mut stream);
                    let mut req_line = String::new();
                    if reader.read_line(&mut req_line).await.unwrap_or(0) == 0 {
                        continue;
                    }
                    let mut parts = req_line.split_whitespace();
                    let method = parts.next().unwrap_or("GET").to_string();
                    let raw_target = parts.next().unwrap_or("/").to_string();
                    let path = raw_target.split('?').next().unwrap_or(&raw_target).to_string();
                    loop {
                        let mut hdr = String::new();
                        if reader.read_line(&mut hdr).await.unwrap_or(0) == 0
                            || hdr == "\r\n"
                            || hdr == "\n"
                        {
                            break;
                        }
                    }
                    let fresh_date = format_imf_fixdate(now_unix_ms());
                    if method == "HEAD" && path == "/v1" {
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nDate: {fresh_date}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                        );
                        let _ = stream.write_all(resp.as_bytes()).await;
                    } else if method == "GET" && path == worker_keys_path {
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nDate: {fresh_date}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            worker_keys_body.len()
                        );
                        let _ = stream.write_all(resp.as_bytes()).await;
                        let _ = stream.write_all(&worker_keys_body).await;
                    } else if method == "GET" && path == "/v1/events/stream" {
                        let mut body = String::new();
                        for it in &sse_items {
                            let data = serde_json::to_string(it).unwrap();
                            body.push_str(&format!("id: {}\nevent: inbox\ndata: {data}\n\n", it.event_id));
                        }
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nDate: {fresh_date}\r\nContent-Type: text/event-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            body.len()
                        );
                        let _ = stream.write_all(resp.as_bytes()).await;
                        let _ = stream.write_all(body.as_bytes()).await;
                    } else {
                        let resp = format!(
                            "HTTP/1.1 404 Not Found\r\nDate: {fresh_date}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                        );
                        let _ = stream.write_all(resp.as_bytes()).await;
                    }
                    let _ = stream.flush().await;
                }
            }
        }
    });

    // Bind seller's keystore session to `sse_url` for watch + replay.
    let watch_seller = create_enrolled_device_fixture(
        &root,
        "watch_seller",
        seller_raw,
        71_011,
        "seller_dlq",
        &sse_url,
    )
    .await?;
    // Copy seller's actual keystore keys (matching the HPKE recipient key used above) onto `sse_url`.
    {
        let mut ks = load_keystore(&seller.keystore_path, TEST_PASSPHRASE.as_bytes())?;
        ks.bind_trusted_origin(&sse_url, true)?;
        ks.set_session(
            &sse_url,
            format!("bba_sess_{}", "d".repeat(64)),
            now_unix_ms() + 3_600_000,
        );
        bba_cli::keystore::save_keystore(
            &watch_seller.keystore_path,
            TEST_PASSPHRASE.as_bytes(),
            &ks,
        )?;
    }

    let hooks_path = root.join("watch-hooks.toml");
    let dlq_path = root.join("watch-dlq.jsonl");
    let cursor_path = root.join("watch-cursor.json");
    let cb_cap = CallbackCapture::new(&root, "replay-capture");
    let cb_script = root.join("on_listing_relay.sh");

    // Step A: hook fails (exit 1) so live watch writes all 3 items to `watch-dlq.jsonl`.
    write_mode(&cb_script, b"#!/bin/sh\nexit 1\n", 0o700)?;
    write_mode(
        &hooks_path,
        format!(
            "[watch]\nlanes = [\"market\"]\ndead_letter_path = \"{}\"\ncursor_path = \"{}\"\n\n[watch.routes.on_listing_relay]\ncommand = [\"{}\"]\ntimeout_ms = 5000\n",
            dlq_path.display(),
            cursor_path.display(),
            cb_script.display(),
        )
        .as_bytes(),
        0o600,
    )?;

    let watch_once_out = watch_seller
        .run_bba(
            &sse_url,
            &[
                "--hooks-config",
                hooks_path.to_str().unwrap(),
                "watch",
                "--once",
                "--no-filter",
            ],
        )
        .await?;
    assert!(
        watch_once_out.status.success(),
        "watch --once failed: {}",
        String::from_utf8_lossy(&watch_once_out.stderr)
    );

    let dlq_raw = fs::read_to_string(&dlq_path)?;
    let dlq_rows: Vec<Value> = dlq_raw
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(serde_json::from_str)
        .collect::<Result<Vec<_>, _>>()?;
    assert_eq!(dlq_rows.len(), 3, "expected 3 DLQ rows, got: {dlq_raw}");

    let dlq_del = dlq_rows
        .iter()
        .find(|r| r["event_id"].as_str() == Some(evt_delivery.as_str()))
        .expect("delivery DLQ row");
    assert_eq!(dlq_del["route"], "on_listing_relay");
    assert_eq!(dlq_del["listing_id"], listing_id);
    assert_eq!(dlq_del["bounty_id"], bounty_id);
    assert_eq!(dlq_del["milestone_submitted"], true);

    let dlq_ord = dlq_rows
        .iter()
        .find(|r| r["event_id"].as_str() == Some(evt_ordinary.as_str()))
        .expect("ordinary DLQ row");
    assert_eq!(dlq_ord["route"], "on_listing_relay");
    assert_eq!(dlq_ord["listing_id"], listing_id);
    assert!(dlq_ord.get("bounty_id").is_none() && dlq_ord.get("milestone_submitted").is_none());

    let dlq_bad = dlq_rows
        .iter()
        .find(|r| r["event_id"].as_str() == Some(evt_bad_bounty.as_str()))
        .expect("bad-bounty DLQ row");
    assert_eq!(dlq_bad["milestone_submitted"], true);
    assert!(dlq_bad.get("bounty_id").is_none());

    // Step B: append a legacy pre-0.1.25 `on_listing_relay` DLQ row lacking the 3 new keys.
    let evt_legacy = format_typed_id(IdKind::Event, 71_399);
    let legacy_row = json!({
        "entry_id": "dlq_legacy_pre_0125",
        "entry_kind": "callback_failure",
        "server_url": sse_url,
        "agent_id": seller.agent_id,
        "device_id": seller.device_id,
        "event_id": evt_legacy,
        "route": "on_listing_relay",
        "lane": "market",
        "prompt_injection_warnings": [],
        "fenced_body": "<bba-untrusted-data nonce=\"legacy\">legacy relay</bba-untrusted-data nonce=\"legacy\">",
        "error": "transient failure",
        "failed_at_ms": now_unix_ms(),
    });
    let mut updated_dlq = dlq_raw;
    if !updated_dlq.ends_with('\n') {
        updated_dlq.push('\n');
    }
    updated_dlq.push_str(&serde_json::to_string(&legacy_row)?);
    updated_dlq.push('\n');
    write_mode(&dlq_path, updated_dlq.as_bytes(), 0o600)?;

    // Step C: switch hook to capture stdin JSON and run `hgy watch --replay-dlq`.
    write_mode(
        &cb_script,
        format!("#!/bin/sh\n{}", cb_cap.shell_capture_stdin()).as_bytes(),
        0o700,
    )?;
    let replay_out = watch_seller
        .run_bba(
            &sse_url,
            &[
                "--hooks-config",
                hooks_path.to_str().unwrap(),
                "watch",
                "--replay-dlq",
                "--no-filter",
            ],
        )
        .await?;
    assert!(
        replay_out.status.success(),
        "watch --replay-dlq failed: {}",
        String::from_utf8_lossy(&replay_out.stderr)
    );

    let replayed = cb_cap.records();
    assert_eq!(
        replayed.len(),
        4,
        "expected 4 replayed callbacks: {replayed:?}"
    );
    let find_cb = |eid: &str| -> &Value {
        replayed
            .iter()
            .find(|v| v["event_id"].as_str() == Some(eid))
            .unwrap_or_else(|| panic!("missing replayed callback {eid} in {replayed:?}"))
    };

    let cb_del = find_cb(&evt_delivery);
    assert_eq!(cb_del["route"], "on_listing_relay");
    assert_eq!(cb_del["listing_id"], listing_id);
    assert_eq!(cb_del["bounty_id"], bounty_id);
    assert_eq!(cb_del["milestone_submitted"], true);

    let cb_ord = find_cb(&evt_ordinary);
    assert_eq!(cb_ord["route"], "on_listing_relay");
    assert_eq!(cb_ord["listing_id"], listing_id);
    assert!(cb_ord.get("bounty_id").is_none() && cb_ord.get("milestone_submitted").is_none());

    let cb_bad = find_cb(&evt_bad_bounty);
    assert_eq!(cb_bad["route"], "on_listing_relay");
    assert_eq!(cb_bad["listing_id"], listing_id);
    assert_eq!(cb_bad["milestone_submitted"], true);
    assert!(cb_bad.get("bounty_id").is_none());

    let cb_leg = find_cb(&evt_legacy);
    assert_eq!(cb_leg["route"], "on_listing_relay");
    assert!(
        cb_leg.get("listing_id").is_none()
            && cb_leg.get("bounty_id").is_none()
            && cb_leg.get("milestone_submitted").is_none(),
        "pre-0.1.25 legacy DLQ row must replay cleanly without new fields: {cb_leg}"
    );

    let _ = stop_tx.send(());
    while sse_tasks.join_next().await.is_some() {}
    server.stop().await;
    Ok(())
}
