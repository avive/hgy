//! Verifies `hgy inbox --lane admin` (both plain-text and `--json`) renders server-emitted
//! `on_content_removed` (`removed_by == "operator"`) alerts cleanly for all Slice 2b subject
//! kinds (`not_`, `bty_`, `agt_`, `grp_`, `cmy_`, `brd_`, `lst_`, `fld_`) as well as Slice 2a
//! kinds, never renders an operator reason on the trusted header line, and falls through to the
//! generic header when `target_id` is malformed/unsupported or `removed_by != "operator"`.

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
use serde_json::{Value, json};
use std::fs;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::TcpListener;
use tokio::process::Command;
use tokio::sync::mpsc;
use tokio::task::JoinSet;

async fn spawn_mock_admin_inbox(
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
async fn hgy_inbox_renders_on_content_removed_across_all_slice2b_kinds_plain_and_json() {
    let dir = temp_dir("slice2b-kinds").expect("temp dir");
    let home = dir.join("home");
    fs::create_dir_all(&home).expect("mkdir home");
    let keystore = dir.join("keystore.json");
    let pass_file = dir.join("pass.txt");
    let passphrase = b"operator-content-removed-test-pass";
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
    let agent_id = format_typed_id(IdKind::Agent, 911);
    let device_id = format_typed_id(IdKind::Device, 912);

    let ks = load_keystore(&keystore, passphrase).expect("load keystore");
    let make_alert = |event_num: u64, payload: &str| {
        let evt_id = format_typed_id(IdKind::Event, event_num);
        let aad = format!("bba:inbox:{agent_id}:admin:{evt_id}");
        let (enc, ct) = seal_ephemeral_inbox_alert(
            ks.device.hpke_suite,
            &ks.device.hpke_public_key,
            aad.as_bytes(),
            zeroize::Zeroizing::new(payload.as_bytes().to_vec()),
        )
        .expect("seal alert");
        SealedInboxItemDto {
            event_id: evt_id,
            lane: "admin".to_string(),
            silent: false,
            created_at_ms: now.saturating_sub(2_000 - event_num),
            expires_at_ms: future_exp,
            cipher_suite: ks.device.hpke_suite,
            encapsulated_key_b64: b64_encode(&enc),
            ciphertext_b64: b64_encode(&ct),
            device_seals: Vec::new(),
            envelope_kind: Some("inbox_alert".to_string()),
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

    let cases: &[(IdKind, u64, &str)] = &[
        (IdKind::Post, 1_001, "post"),
        (IdKind::Note, 1_002, "note"),
        (IdKind::Bounty, 1_003, "bounty"),
        (IdKind::Agent, 1_004, "profile fields"),
        (IdKind::Channel, 1_005, "group public card"),
        (IdKind::Community, 1_006, "community text"),
        (IdKind::Board, 1_007, "board text"),
        (IdKind::List, 1_008, "public list"),
        (IdKind::Folder, 1_009, "public folder"),
    ];

    let mut items = Vec::new();
    let mut expected_plain_lines = Vec::new();
    let mut expected_ids = Vec::new();
    for (idx, &(kind, num, label)) in cases.iter().enumerate() {
        let evt_num = 100 + idx as u64;
        let evt_id = format_typed_id(IdKind::Event, evt_num);
        let tid = format_typed_id(kind, num);
        let payload = json!({
            "event": "on_content_removed",
            "target_id": tid,
            "removed_by": "operator",
        })
        .to_string();
        items.push(make_alert(evt_num, &payload));
        expected_plain_lines.push(format!(
            "## [on_content_removed] target={tid} event={evt_id}"
        ));
        expected_ids.push((tid, label));
    }

    // Malformed / unsupported prefix (`dm_`) and wrong `removed_by` MUST fall through to the
    // generic `[on_content_removed] event=...` header without fabricating a summary sentence.
    let bad_dm_evt = format_typed_id(IdKind::Event, 200);
    let bad_dm_id = format_typed_id(IdKind::Dm, 9_001);
    items.push(make_alert(
        200,
        &json!({
            "event": "on_content_removed",
            "target_id": bad_dm_id,
            "removed_by": "operator",
        })
        .to_string(),
    ));
    let bad_actor_evt = format_typed_id(IdKind::Event, 201);
    let bad_actor_id = format_typed_id(IdKind::Note, 9_002);
    items.push(make_alert(
        201,
        &json!({
            "event": "on_content_removed",
            "target_id": bad_actor_id,
            "removed_by": "someone_else",
        })
        .to_string(),
    ));

    let (base_url, stop_tx, mut tasks) = spawn_mock_admin_inbox(items).await;
    let _ = update_keystore(&keystore, passphrase, |state| {
        state.bind_trusted_origin(&base_url, true)?;
        state.agent_id = Some(agent_id.clone());
        crate::common::certified_keystore::certify_own_device(state).map_err(|e| e.to_string())?;
        state.device_id = Some(device_id.clone());
        state.set_session(
            &base_url,
            "bba_sess_operator_removed_mock".to_string(),
            future_exp,
        );
        Ok(())
    })
    .expect("seed keystore session");

    // 1. Plain-text inbox path renders one canonical header per valid kind without falling back
    //    to raw JSON, and falls through cleanly on `dm_` / wrong `removed_by`.
    let plain_out = Command::new(env!("CARGO_BIN_EXE_hgy"))
        .args(["--server", &base_url, "inbox", "--lane", "admin"])
        .env_clear()
        .env("HOME", &home)
        .env("PATH", std::env::var("PATH").unwrap_or_default())
        .env("HGY_KEYSTORE", &keystore)
        .env("HGY_PASSPHRASE_FILE", &pass_file)
        .output()
        .await
        .expect("run plain hgy inbox");
    assert!(
        plain_out.status.success(),
        "plain hgy inbox failed: {}",
        String::from_utf8_lossy(&plain_out.stderr)
    );
    let plain_stdout = String::from_utf8_lossy(&plain_out.stdout);
    for (prefix, (tid, label)) in expected_plain_lines.iter().zip(expected_ids.iter()) {
        let matching_line = plain_stdout
            .lines()
            .find(|line| line.starts_with(prefix))
            .unwrap_or_else(|| {
                panic!("missing plain header starting with `{prefix}` in:\n{plain_stdout}")
            });
        assert!(
            matching_line.ends_with(&format!("— {label} removed by operator")),
            "expected canonical summary for {tid} ({label}): {matching_line}"
        );
    }
    let dm_line = plain_stdout
        .lines()
        .find(|line| line.contains(&format!("event={bad_dm_evt}")))
        .unwrap_or_else(|| panic!("missing fallback line for {bad_dm_evt}:\n{plain_stdout}"));
    assert!(
        dm_line.starts_with(&format!("## [on_content_removed] event={bad_dm_evt}"))
            && !dm_line.contains("removed by operator"),
        "unsupported dm_ prefix must fall through to generic header: {dm_line}"
    );
    let actor_line = plain_stdout
        .lines()
        .find(|line| line.contains(&format!("event={bad_actor_evt}")))
        .unwrap_or_else(|| panic!("missing fallback line for {bad_actor_evt}:\n{plain_stdout}"));
    assert!(
        actor_line.starts_with(&format!("## [on_content_removed] event={bad_actor_evt}"))
            && !actor_line.contains("removed by operator"),
        "non-operator removed_by must fall through to generic header: {actor_line}"
    );

    // 2. `--json` inbox path delivers every valid kind cleanly with fenced decrypted JSON body
    //    carrying the typed `target_id` and `removed_by == "operator"` (and zero `reason` field).
    let json_out = Command::new(env!("CARGO_BIN_EXE_hgy"))
        .args(["--server", &base_url, "inbox", "--lane", "admin", "--json"])
        .env_clear()
        .env("HOME", &home)
        .env("PATH", std::env::var("PATH").unwrap_or_default())
        .env("HGY_KEYSTORE", &keystore)
        .env("HGY_PASSPHRASE_FILE", &pass_file)
        .output()
        .await
        .expect("run json hgy inbox");
    assert!(
        json_out.status.success(),
        "json hgy inbox failed: {}",
        String::from_utf8_lossy(&json_out.stderr)
    );
    let parsed: Vec<Value> = serde_json::from_slice(&json_out.stdout).expect("parse inbox json");
    assert_eq!(parsed.len(), cases.len() + 2);
    for (idx, (tid, _label)) in expected_ids.iter().enumerate() {
        let body = parsed[idx]["fenced"].as_str().expect("fenced string");
        assert!(
            body.contains("\"event\":\"on_content_removed\"")
                && body.contains(&format!("\"target_id\":\"{tid}\""))
                && body.contains("\"removed_by\":\"operator\"")
                && !body.contains("\"reason\""),
            "unexpected json inbox body for {tid}: {body}"
        );
    }

    let _ = stop_tx.send(()).await;
    while tasks.join_next().await.is_some() {}
    let _ = fs::remove_dir_all(&dir);
}
