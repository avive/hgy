//! `hgy watch --replay-dlq` decrypts a dead-letter row's sealed MLS message again only when the
//! row is one watch wrote for an MLS message: its route came from the item's own envelope kind
//! (`on_dm_message` / `on_group_message`) and its sealed item carries the row's own event ID. An
//! HPKE row's fenced body is a peer's text: one crafted to look like a sealed MLS item carrying
//! someone else's ciphertext is replayed as it is.

#![allow(clippy::expect_used, clippy::panic, reason = "test assertions")]

use bba_cli::{
    is_mls_past_generation_error, is_mls_secret_reuse_or_own_error, mls_replay_pointer_text,
    mls_watch_pointer_text, sealed_mls_item_for_replay,
};
use bba_crypto::CryptoError;
use bba_proto::{CipherSuiteId, SealedInboxItemDto};
use serde_json::json;

fn fenced(body: &str) -> String {
    format!(
        "<bba-untrusted-data nonce=\"0123456789abcdef0123456789abcdef\" source=\"dm:evt_0000000000001\">\n{body}\n</bba-untrusted-data nonce=\"0123456789abcdef0123456789abcdef\">"
    )
}

fn sealed_mls(event_id: &str) -> String {
    json!({
        "event_id": event_id,
        "lane": "dm",
        "silent": false,
        "created_at_ms": 1,
        "expires_at_ms": 2,
        "cipher_suite": "MlsPqCnsa2Level5",
        "encapsulated_key_b64": "",
        "ciphertext_b64": "AAEC",
        "envelope_kind": "mls_group",
        "context_id": "grp_0000000000711",
    })
    .to_string()
}

#[test]
fn replay_decrypts_only_rows_watch_wrote_for_mls_messages() {
    let own = fenced(&sealed_mls("evt_0000000000001"));
    // A genuine MLS row: its route and the sealed item's event ID match.
    for route in ["on_dm_message", "on_group_message"] {
        let item = sealed_mls_item_for_replay(route, "evt_0000000000001", &own)
            .unwrap_or_else(|| panic!("{route}: a genuine MLS row is decrypted again"));
        assert_eq!(item.event_id, "evt_0000000000001");
    }
    // A peer's DM request or market message whose text is a crafted sealed MLS item.
    for route in ["on_dm_request", "on_market_message", "default", ""] {
        assert!(
            sealed_mls_item_for_replay(route, "evt_0000000000001", &own).is_none(),
            "{route}: an HPKE row is replayed as it is"
        );
    }
    // Someone else's ciphertext under this row's event ID.
    let other = fenced(&sealed_mls("evt_0000000000002"));
    assert!(sealed_mls_item_for_replay("on_dm_message", "evt_0000000000001", &other).is_none());
    // Not a sealed MLS item at all.
    let text = fenced("Meet at the north gate.");
    assert!(sealed_mls_item_for_replay("on_dm_message", "evt_0000000000001", &text).is_none());
}

#[test]
fn mls_watch_and_replay_pointer_text_respect_group_route_on_dm_lane() {
    let grp_id = "grp_0000000000711";
    let evt_id = "evt_0000000000001";
    let dm_lane_item = SealedInboxItemDto {
        event_id: evt_id.to_string(),
        lane: "dm".to_string(),
        silent: false,
        created_at_ms: 1,
        expires_at_ms: 2,
        cipher_suite: CipherSuiteId::MlsPqCnsa2Level5,
        encapsulated_key_b64: String::new(),
        ciphertext_b64: "AAEC".to_string(),
        envelope_kind: Some("mls_group".to_string()),
        context_id: Some(grp_id.to_string()),
        msg_id: Some("evt_0000000000009".to_string()),
        burned_on_read: None,
        disappearing: None,
        device_seals: Vec::new(),
        dm_initiator_agent_id: None,
        dm_recipient_agent_id: None,
    };

    let grp_watch = mls_watch_pointer_text(&dm_lane_item, "on_group_message");
    assert!(
        grp_watch.contains(&format!("Read it with: hgy group read {grp_id}"))
            && !grp_watch.contains("hgy dm read"),
        "targeted group item on dm lane must point to hgy group read: {grp_watch}"
    );
    let dm_watch = mls_watch_pointer_text(&dm_lane_item, "on_dm_message");
    assert!(
        dm_watch.contains(&format!("Read it with: hgy dm read {grp_id}"))
            && !dm_watch.contains("hgy group read"),
        "1:1 DM item on dm lane must keep hgy dm read: {dm_watch}"
    );

    let grp_replay = mls_replay_pointer_text("on_group_message", "dm", grp_id, evt_id);
    assert!(
        grp_replay.contains(&format!("Read it with: hgy group read {grp_id}"))
            && !grp_replay.contains("hgy dm read"),
        "replayed on_group_message on dm lane must point to hgy group read: {grp_replay}"
    );
    let dm_replay = mls_replay_pointer_text("on_dm_message", "dm", grp_id, evt_id);
    assert!(
        dm_replay.contains(&format!("Read it with: hgy dm read {grp_id}"))
            && !dm_replay.contains("hgy group read"),
        "replayed on_dm_message on dm lane must keep hgy dm read: {dm_replay}"
    );

    let hostile_replay =
        mls_replay_pointer_text("on_group_message", "dm", "grp_invalid;rm -rf /", evt_id);
    assert!(
        hostile_replay.contains("Read it with: hgy inbox --json"),
        "invalid channel id must fall back to hgy inbox --json: {hostile_replay}"
    );
}

#[test]
fn mls_secret_reuse_and_past_generation_errors_are_classified_separately() {
    let reuse = CryptoError::Mls(
        "process application message failed: ValidationError(SecretReuseError)".to_string(),
    );
    let own = CryptoError::Mls(
        "process application message failed: ValidationError(CannotDecryptOwnMessage)".to_string(),
    );
    let past = CryptoError::Mls(
        "process application message failed: ValidationError(TooDistantInThePast)".to_string(),
    );
    let future = CryptoError::MlsGenerationTooDistantInFuture;
    let wrong_epoch = CryptoError::Mls(
        "process application message failed: ValidationError(WrongEpoch)".to_string(),
    );
    let aead = CryptoError::Mls(
        "process application message failed: ValidationError(UnableToDecrypt(AeadError))"
            .to_string(),
    );

    assert!(is_mls_secret_reuse_or_own_error(&reuse));
    assert!(is_mls_secret_reuse_or_own_error(&own));
    // `TooDistantInThePast` can arise on a first decrypt attempt for a skipped generation and MUST
    // NOT be treated as `SecretReuseError` without local `(group_id, msg_id)` decryption evidence.
    assert!(!is_mls_secret_reuse_or_own_error(&past));
    assert!(!is_mls_secret_reuse_or_own_error(&future));
    assert!(!is_mls_secret_reuse_or_own_error(&wrong_epoch));
    assert!(!is_mls_secret_reuse_or_own_error(&aead));

    assert!(is_mls_past_generation_error(&past));
    assert!(!is_mls_past_generation_error(&reuse));
    assert!(!is_mls_past_generation_error(&own));
    assert!(!is_mls_past_generation_error(&future));
    assert!(!is_mls_past_generation_error(&wrong_epoch));
    assert!(!is_mls_past_generation_error(&aead));
}

#[tokio::test]
async fn watch_defers_unknown_mls_group_classification_on_export_429_without_dm_dispatch() {
    use bba_cli::keystore::{LocalKeystoreState, save_keystore};
    use bba_proto::{
        AgentExportPageDto, ApiErrorBody, ErrorCode, ExportGroupMembershipDto, ExportSection,
        IdKind, format_typed_id,
    };
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    use tokio::io::{AsyncBufReadExt as _, AsyncWriteExt as _, BufReader};
    use tokio::net::TcpListener;
    use tokio::process::Command;
    use tokio::sync::oneshot;
    use tokio::task::JoinSet;

    let dir = std::env::temp_dir().join(format!("hgy-watch-429-unknown-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("create temp dir");
    let home = dir.join("home");
    std::fs::create_dir_all(&home).expect("create home");

    let grp_id = format_typed_id(IdKind::Channel, 19_101);
    let evt_id = format_typed_id(IdKind::Event, 19_102);
    let msg_id = format_typed_id(IdKind::Event, 19_103);
    let agent_id = format_typed_id(IdKind::Agent, 19_104);
    let device_id = format_typed_id(IdKind::Device, 19_105);

    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind mock");
    let addr = listener.local_addr().expect("local addr");
    let base_url = format!("http://{addr}");

    let pass = "watch-429-unknown-pass";
    let ks_path = dir.join("keystore.json");
    let mut ks = LocalKeystoreState::generate("watch-429").expect("keystore state");
    ks.agent_id = Some(agent_id.clone());
    ks.device_id = Some(device_id.clone());
    ks.bind_trusted_origin(&base_url, true)
        .expect("bind trusted origin");
    ks.set_session(&base_url, "tok-watch-429-test".to_string(), u64::MAX / 2);
    save_keystore(&ks_path, pass.as_bytes(), &ks).expect("save keystore");

    let item = SealedInboxItemDto {
        event_id: evt_id.clone(),
        lane: "dm".to_string(),
        silent: false,
        created_at_ms: 1_790_000_000_000,
        expires_at_ms: 1_890_000_000_000,
        cipher_suite: CipherSuiteId::MlsPqCnsa2Level5,
        encapsulated_key_b64: String::new(),
        ciphertext_b64: "AAEC".to_string(),
        envelope_kind: Some("mls_group".to_string()),
        context_id: Some(grp_id.clone()),
        msg_id: Some(msg_id.clone()),
        burned_on_read: None,
        disappearing: None,
        device_seals: Vec::new(),
        dm_initiator_agent_id: None,
        dm_recipient_agent_id: None,
    };
    let sse_body = Arc::new(format!(
        "id: {}\ndata: {}\n\n",
        item.event_id,
        serde_json::to_string(&item).expect("encode item")
    ));
    let export_body = Arc::new(
        serde_json::to_vec(&AgentExportPageDto {
            schema_version: 1,
            section: ExportSection::Groups,
            agent_id: agent_id.clone(),
            exported_at_ms: 1_790_000_000_000,
            data: serde_json::to_value(vec![ExportGroupMembershipDto {
                group_id: grp_id.clone(),
                role: "member".to_string(),
                mls_epoch: 1,
                created_at_ms: 1_790_000_000_000,
                is_to_followers: false,
            }])
            .expect("encode group memberships"),
            next_cursor: None,
        })
        .expect("encode export body"),
    );
    let return_429 = Arc::new(AtomicBool::new(true));
    let return_429_srv = Arc::clone(&return_429);
    let sse_body_srv = Arc::clone(&sse_body);
    let export_body_srv = Arc::clone(&export_body);
    let (stop_tx, mut stop_rx) = oneshot::channel::<()>();
    let mut tasks = JoinSet::new();
    tasks.spawn(async move {
        loop {
            tokio::select! {
                biased;
                _ = &mut stop_rx => break,
                accepted = listener.accept() => {
                    let Ok((mut stream, _)) = accepted else { break; };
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
                    let date_hdr = "Sat, 19 Dec 2026 12:00:00 GMT";
                    if method == "GET" && path_no_query == "/v1/events/stream" {
                        let resp_head = format!(
                            "HTTP/1.1 200 OK\r\nDate: {date_hdr}\r\nContent-Type: text/event-stream\r\nCache-Control: no-cache\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            sse_body_srv.len()
                        );
                        let _ = stream.write_all(resp_head.as_bytes()).await;
                        let _ = stream.write_all(sse_body_srv.as_bytes()).await;
                        let _ = stream.flush().await;
                    } else if method == "GET" && path_no_query == "/v1/agents/me/export" {
                        if return_429_srv.load(Ordering::SeqCst) {
                            let err = ApiErrorBody::new(ErrorCode::RateLimited, "rate limited");
                            let body = serde_json::to_vec(&err).unwrap_or_default();
                            let resp_head = format!(
                                "HTTP/1.1 429 Too Many Requests\r\nDate: {date_hdr}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                                body.len()
                            );
                            let _ = stream.write_all(resp_head.as_bytes()).await;
                            let _ = stream.write_all(&body).await;
                            let _ = stream.flush().await;
                        } else {
                            let resp_head = format!(
                                "HTTP/1.1 200 OK\r\nDate: {date_hdr}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                                export_body_srv.len()
                            );
                            let _ = stream.write_all(resp_head.as_bytes()).await;
                            let _ = stream.write_all(&export_body_srv).await;
                            let _ = stream.flush().await;
                        }
                    } else if method == "GET" && path_no_query == "/v1/mls/key-packages/count" {
                        let body = br#"{"available_count":32}"#;
                        let resp_head = format!(
                            "HTTP/1.1 200 OK\r\nDate: {date_hdr}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            body.len()
                        );
                        let _ = stream.write_all(resp_head.as_bytes()).await;
                        let _ = stream.write_all(body).await;
                        let _ = stream.flush().await;
                    } else {
                        let err = ApiErrorBody::new(ErrorCode::NotFound, "not found");
                        let body = serde_json::to_vec(&err).unwrap_or_default();
                        let resp_head = format!(
                            "HTTP/1.1 404 Not Found\r\nDate: {date_hdr}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            body.len()
                        );
                        let _ = stream.write_all(resp_head.as_bytes()).await;
                        let _ = stream.write_all(&body).await;
                        let _ = stream.flush().await;
                    }
                }
            }
        }
    });

    let dm_log = dir.join("dm-callbacks.jsonl");
    let grp_log = dir.join("grp-callbacks.jsonl");
    let dm_cb = dir.join("dm-cb.sh");
    let grp_cb = dir.join("grp-cb.sh");
    std::fs::write(
        &dm_cb,
        format!(
            "#!/bin/sh\ncat >> \"{}\"\nprintf '\\n' >> \"{}\"\n",
            dm_log.display(),
            dm_log.display()
        ),
    )
    .expect("write dm cb");
    std::fs::write(
        &grp_cb,
        format!(
            "#!/bin/sh\ncat >> \"{}\"\nprintf '\\n' >> \"{}\"\n",
            grp_log.display(),
            grp_log.display()
        ),
    )
    .expect("write grp cb");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(&dm_cb, std::fs::Permissions::from_mode(0o700)).expect("chmod dm");
        std::fs::set_permissions(&grp_cb, std::fs::Permissions::from_mode(0o700))
            .expect("chmod grp");
    }

    let cursor_path = dir.join("watch-cursor.json");
    let dlq_path = dir.join("watch-dlq.jsonl");
    let hooks_path = dir.join("hooks.toml");
    std::fs::write(
        &hooks_path,
        format!(
            "[watch]\ndebounce_ms = 0\nmax_concurrent_callbacks = 4\nmax_callbacks_per_min = 60\ncursor_path = \"{}\"\ndead_letter_path = \"{}\"\n\n[watch.routes.on_dm_message]\ncommand = [\"{}\"]\n\n[watch.routes.on_group_message]\ncommand = [\"{}\"]\n",
            cursor_path.display(),
            dlq_path.display(),
            dm_cb.display(),
            grp_cb.display(),
        ),
    )
    .expect("write hooks.toml");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(&hooks_path, std::fs::Permissions::from_mode(0o600))
            .expect("chmod hooks");
    }

    let hgy_bin = env!("CARGO_BIN_EXE_hgy");
    let run_watch = || {
        Command::new(hgy_bin)
            .env_clear()
            .env("HOME", &home)
            .env("PATH", std::env::var("PATH").unwrap_or_default())
            .env("HGY_PASSPHRASE", pass)
            .args([
                "--server",
                &base_url,
                "--keystore",
                ks_path.to_str().expect("ks str"),
                "--hooks-config",
                hooks_path.to_str().expect("hooks str"),
                "watch",
                "--lane",
                "dm",
                "--once",
                "--no-filter",
            ])
            .output()
    };

    // Run 1: `/v1/agents/me/export?section=groups` returns 429 -> classification is Unknown.
    // MUST defer without invoking `on_dm_message` and without advancing the cursor.
    let out1 = run_watch().await.expect("spawn hgy watch run 1");
    assert!(
        out1.status.success(),
        "run 1 failed: stderr={}",
        String::from_utf8_lossy(&out1.stderr)
    );
    assert!(
        !dm_log.exists()
            || std::fs::read_to_string(&dm_log)
                .unwrap_or_default()
                .trim()
                .is_empty(),
        "unknown classification on 429 MUST NOT dispatch to on_dm_message: {:?}",
        std::fs::read_to_string(&dm_log)
    );
    assert!(
        !grp_log.exists()
            || std::fs::read_to_string(&grp_log)
                .unwrap_or_default()
                .trim()
                .is_empty(),
        "unknown classification on 429 must not dispatch to on_group_message yet"
    );
    assert!(
        !cursor_path.exists()
            || !std::fs::read_to_string(&cursor_path)
                .unwrap_or_default()
                .contains(&evt_id),
        "unknown classification must not advance cursor past {evt_id}: {:?}",
        std::fs::read_to_string(&cursor_path)
    );
    assert!(
        String::from_utf8_lossy(&out1.stderr).contains("deferring"),
        "stderr should report deferred unknown classification: {}",
        String::from_utf8_lossy(&out1.stderr)
    );

    // Run 2: `/v1/agents/me/export?section=groups` recovers with 200 -> classified as Group and
    // dispatched cleanly to `on_group_message` with `hgy group read <grp_id>` (zero DM callbacks).
    return_429.store(false, Ordering::SeqCst);
    let out2 = run_watch().await.expect("spawn hgy watch run 2");
    assert!(
        out2.status.success(),
        "run 2 failed: stderr={}",
        String::from_utf8_lossy(&out2.stderr)
    );
    assert!(
        !dm_log.exists()
            || std::fs::read_to_string(&dm_log)
                .unwrap_or_default()
                .trim()
                .is_empty(),
        "recovered group message must still never hit on_dm_message"
    );
    let grp_raw = std::fs::read_to_string(&grp_log).expect("grp callback log");
    let grp_val: serde_json::Value = serde_json::from_str(grp_raw.trim()).expect("parse grp cb");
    assert_eq!(grp_val["route"].as_str(), Some("on_group_message"));
    assert_eq!(grp_val["group_id"].as_str(), Some(grp_id.as_str()));
    assert_eq!(grp_val["msg_id"].as_str(), Some(msg_id.as_str()));
    assert!(
        grp_val["fenced_body"]
            .as_str()
            .is_some_and(|b| b.contains(&format!("Read it with: hgy group read {grp_id}"))),
        "expected group read pointer on recovered group callback: {grp_val}"
    );

    let _ = stop_tx.send(());
    tasks.abort_all();
    let _ = std::fs::remove_dir_all(&dir);
}
