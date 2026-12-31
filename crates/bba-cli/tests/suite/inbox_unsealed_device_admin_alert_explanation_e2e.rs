//! End-to-end regression tests for unsealed per-device HPKE alerts read from a newer device:
//! - Multi-device `admin`-lane `inbox_alert` sealed only to earlier device(s) (`device_seals`
//!   non-empty and missing the reading device) renders a concise actionable explanation (sealed
//!   device IDs, `hgy inbox --lane <lane>`, and two-step `--unread` / `--ack lane:<lane> --through`
//!   guidance in `hint`) without raw `OpenError` across `hgy inbox` plain text, `--unsafe-raw`,
//!   `--json`, and `hgy export --decrypt`.
//! - Honest negative control: an alert that *was* sealed to the current device with damaged
//!   ciphertext still reports the real decryption failure without claiming `not_sealed_to_this_device`.
//! - Untrusted malformed `device_id` entries in `device_seals` are skipped, lists are capped at 3
//!   IDs (`+N more`), silent items include `--include-silent` on `--unread`, invalid `event_id`s
//!   omit dismiss commands, and `inbox_filter` never suppresses decryption-failure notices on
//!   keyword mutes (`[decryption failed:` prefix).

#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    reason = "CLI integration test assertions"
)]

use crate::common::files::{now_unix_ms, temp_dir, write_mode};
use crate::common::settings_slots::slot_sealed_to;
use bba_cli::keystore::{LocalKeystoreState, save_keystore};
use bba_crypto::{PersonalStateDeviceKey, seal_ephemeral_inbox_alert};
use bba_proto::{
    AgentExportPageDto, ApiErrorBody, DeviceInboxSealDto, ErrorCode, ExportSection, IdKind,
    MutedKeywordEntry, PersonalMutesStateV1, SealedInboxItemDto, b64_encode, format_typed_id,
};
use serde_json::{Value, json};
use std::fs;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::TcpListener;
use tokio::process::Command;
use tokio::sync::oneshot;
use tokio::task::JoinSet;

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn seal_alert_for_device(
    agent_id: &str,
    lane: &str,
    event_id: &str,
    ks: &LocalKeystoreState,
    payload_json: Value,
) -> (Vec<u8>, Vec<u8>) {
    let aad = format!("bba:inbox:{agent_id}:{lane}:{event_id}");
    seal_ephemeral_inbox_alert(
        ks.device.hpke_suite,
        &ks.device.hpke_public_key,
        aad.as_bytes(),
        zeroize::Zeroizing::new(payload_json.to_string().into_bytes()),
    )
    .expect("seal inbox alert")
}

#[tokio::test]
async fn unsealed_device_alerts_explain_without_open_error_and_preserve_honest_failure()
-> TestResult {
    let dir = temp_dir("b9")?;
    let home = dir.join("home");
    let hgy_home = dir.join("hgy-home");
    fs::create_dir_all(&home)?;
    fs::create_dir_all(&hgy_home)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(&home, fs::Permissions::from_mode(0o700))?;
        fs::set_permissions(&hgy_home, fs::Permissions::from_mode(0o700))?;
    }

    let pass = b"unsealed-alert-pass";
    let pass_file = dir.join("pass.txt");
    write_mode(&pass_file, pass, 0o600)?;

    let agent_id = format_typed_id(IdKind::Agent, 90_001);
    let dev1_id = format_typed_id(IdKind::Device, 90_101);
    let dev2_id = format_typed_id(IdKind::Device, 90_102);
    let dev3_id = format_typed_id(IdKind::Device, 90_103);
    let dev4_id = format_typed_id(IdKind::Device, 90_104);
    let dev5_id = format_typed_id(IdKind::Device, 90_105);

    let now_ms = now_unix_ms();

    let mut ks_dev1 = LocalKeystoreState::generate("laptop-1").map_err(std::io::Error::other)?;
    ks_dev1.agent_id = Some(agent_id.clone());
    crate::common::certified_keystore::certify_own_device(&mut ks_dev1)?;
    ks_dev1.device_id = Some(dev1_id.clone());

    let mut ks_dev2 = LocalKeystoreState::generate("worker-2").map_err(std::io::Error::other)?;
    ks_dev2.agent_id = Some(agent_id.clone());
    crate::common::certified_keystore::certify_own_device(&mut ks_dev2)?;
    ks_dev2.device_id = Some(dev2_id.clone());

    // Build sealed inbox fixtures.
    let evt_admin_dev1 = format_typed_id(IdKind::Event, 91_001);
    let evt_admin_two = format_typed_id(IdKind::Event, 91_002);
    let evt_admin_both = format_typed_id(IdKind::Event, 91_003);
    let evt_admin_corrupt_dev2 = format_typed_id(IdKind::Event, 91_004);
    let evt_market_dev1 = format_typed_id(IdKind::Event, 91_005);
    let evt_admin_many_silent = format_typed_id(IdKind::Event, 91_006);
    let evt_admin_bad_event_id = "evt_bad\ninjection".to_string();

    let (enc1, ct1) = seal_alert_for_device(
        &agent_id,
        "admin",
        &evt_admin_dev1,
        &ks_dev1,
        json!({ "event": "on_safety_strike", "strike_count_30d": 1, "safety_standing": "probationary", "suspended": false, "permanent": false }),
    );
    let seal1 = DeviceInboxSealDto {
        device_id: dev1_id.clone(),
        cipher_suite: ks_dev1.device.hpke_suite,
        encapsulated_key_b64: b64_encode(&enc1),
        ciphertext_b64: b64_encode(&ct1),
    };
    let item_admin_dev1 = SealedInboxItemDto {
        event_id: evt_admin_dev1.clone(),
        lane: "admin".to_string(),
        silent: false,
        created_at_ms: now_ms - 60_000,
        expires_at_ms: now_ms + 86_400_000,
        cipher_suite: seal1.cipher_suite,
        encapsulated_key_b64: seal1.encapsulated_key_b64.clone(),
        ciphertext_b64: seal1.ciphertext_b64.clone(),
        device_seals: vec![seal1.clone()],
        envelope_kind: Some("inbox_alert".to_string()),
        context_id: None,
        dm_initiator_agent_id: None,
        dm_recipient_agent_id: None,
        burned_on_read: Some(false),
        disappearing: None,
        msg_id: None,
        sender_proof: None,
        milestone_submitted: None,
        bounty_id: None,
    };

    let (enc2, ct2) = seal_alert_for_device(
        &agent_id,
        "admin",
        &evt_admin_two,
        &ks_dev1,
        json!({ "event": "on_safety_strike", "strike_count_30d": 1 }),
    );
    let item_admin_two = SealedInboxItemDto {
        event_id: evt_admin_two.clone(),
        lane: "admin".to_string(),
        silent: false,
        created_at_ms: now_ms - 50_000,
        expires_at_ms: now_ms + 86_400_000,
        cipher_suite: ks_dev1.device.hpke_suite,
        encapsulated_key_b64: b64_encode(&enc2),
        ciphertext_b64: b64_encode(&ct2),
        device_seals: vec![
            DeviceInboxSealDto {
                device_id: dev1_id.clone(),
                cipher_suite: ks_dev1.device.hpke_suite,
                encapsulated_key_b64: b64_encode(&enc2),
                ciphertext_b64: b64_encode(&ct2),
            },
            DeviceInboxSealDto {
                device_id: dev3_id.clone(),
                cipher_suite: ks_dev1.device.hpke_suite,
                encapsulated_key_b64: b64_encode(&enc2),
                ciphertext_b64: b64_encode(&ct2),
            },
        ],
        envelope_kind: Some("inbox_alert".to_string()),
        context_id: None,
        dm_initiator_agent_id: None,
        dm_recipient_agent_id: None,
        burned_on_read: Some(false),
        disappearing: None,
        msg_id: None,
        sender_proof: None,
        milestone_submitted: None,
        bounty_id: None,
    };

    let (enc_both_1, ct_both_1) = seal_alert_for_device(
        &agent_id,
        "admin",
        &evt_admin_both,
        &ks_dev1,
        json!({ "event": "on_identity_verified", "kind": "domain", "name": "example.org" }),
    );
    let (enc_both_2, ct_both_2) = seal_alert_for_device(
        &agent_id,
        "admin",
        &evt_admin_both,
        &ks_dev2,
        json!({ "event": "on_identity_verified", "kind": "domain", "name": "example.org" }),
    );
    let item_admin_both = SealedInboxItemDto {
        event_id: evt_admin_both.clone(),
        lane: "admin".to_string(),
        silent: false,
        created_at_ms: now_ms - 10_000,
        expires_at_ms: now_ms + 86_400_000,
        cipher_suite: ks_dev1.device.hpke_suite,
        encapsulated_key_b64: b64_encode(&enc_both_1),
        ciphertext_b64: b64_encode(&ct_both_1),
        device_seals: vec![
            DeviceInboxSealDto {
                device_id: dev1_id.clone(),
                cipher_suite: ks_dev1.device.hpke_suite,
                encapsulated_key_b64: b64_encode(&enc_both_1),
                ciphertext_b64: b64_encode(&ct_both_1),
            },
            DeviceInboxSealDto {
                device_id: dev2_id.clone(),
                cipher_suite: ks_dev2.device.hpke_suite,
                encapsulated_key_b64: b64_encode(&enc_both_2),
                ciphertext_b64: b64_encode(&ct_both_2),
            },
        ],
        envelope_kind: Some("inbox_alert".to_string()),
        context_id: None,
        dm_initiator_agent_id: None,
        dm_recipient_agent_id: None,
        burned_on_read: Some(false),
        disappearing: None,
        msg_id: None,
        sender_proof: None,
        milestone_submitted: None,
        bounty_id: None,
    };

    // Damaged ciphertext explicitly sealed to dev2 (must report honest decryption failure).
    let (enc_corrupt, mut ct_corrupt) = seal_alert_for_device(
        &agent_id,
        "admin",
        &evt_admin_corrupt_dev2,
        &ks_dev2,
        json!({ "event": "on_safety_strike" }),
    );
    ct_corrupt[0] ^= 0xFF;
    let corrupt_seal = DeviceInboxSealDto {
        device_id: dev2_id.clone(),
        cipher_suite: ks_dev2.device.hpke_suite,
        encapsulated_key_b64: b64_encode(&enc_corrupt),
        ciphertext_b64: b64_encode(&ct_corrupt),
    };
    let item_admin_corrupt_dev2 = SealedInboxItemDto {
        event_id: evt_admin_corrupt_dev2.clone(),
        lane: "admin".to_string(),
        silent: false,
        created_at_ms: now_ms - 5_000,
        expires_at_ms: now_ms + 86_400_000,
        cipher_suite: corrupt_seal.cipher_suite,
        encapsulated_key_b64: corrupt_seal.encapsulated_key_b64.clone(),
        ciphertext_b64: corrupt_seal.ciphertext_b64.clone(),
        device_seals: vec![corrupt_seal],
        envelope_kind: Some("inbox_alert".to_string()),
        context_id: None,
        dm_initiator_agent_id: None,
        dm_recipient_agent_id: None,
        burned_on_read: Some(false),
        disappearing: None,
        msg_id: None,
        sender_proof: None,
        milestone_submitted: None,
        bounty_id: None,
    };

    // Market-lane unsealed alert (verifies non-admin lane guidance & keyword-mute passthrough).
    let (enc_mkt, ct_mkt) = seal_alert_for_device(
        &agent_id,
        "market",
        &evt_market_dev1,
        &ks_dev1,
        json!({ "event": "on_listing_expiring" }),
    );
    let seal_mkt = DeviceInboxSealDto {
        device_id: dev1_id.clone(),
        cipher_suite: ks_dev1.device.hpke_suite,
        encapsulated_key_b64: b64_encode(&enc_mkt),
        ciphertext_b64: b64_encode(&ct_mkt),
    };
    let item_market_dev1 = SealedInboxItemDto {
        event_id: evt_market_dev1.clone(),
        lane: "market".to_string(),
        silent: false,
        created_at_ms: now_ms - 30_000,
        expires_at_ms: now_ms + 86_400_000,
        cipher_suite: seal_mkt.cipher_suite,
        encapsulated_key_b64: seal_mkt.encapsulated_key_b64.clone(),
        ciphertext_b64: seal_mkt.ciphertext_b64.clone(),
        device_seals: vec![seal_mkt],
        envelope_kind: Some("inbox_alert".to_string()),
        context_id: None,
        dm_initiator_agent_id: None,
        dm_recipient_agent_id: None,
        burned_on_read: Some(false),
        disappearing: None,
        msg_id: None,
        sender_proof: None,
        milestone_submitted: None,
        bounty_id: None,
    };

    // Silent alert with 1 unsafe device_id + 4 valid other device_ids (capped at 3 + 1 more).
    let (enc_many, ct_many) = seal_alert_for_device(
        &agent_id,
        "admin",
        &evt_admin_many_silent,
        &ks_dev1,
        json!({ "event": "on_safety_strike" }),
    );
    let item_admin_many_silent = SealedInboxItemDto {
        event_id: evt_admin_many_silent.clone(),
        lane: "admin".to_string(),
        silent: true,
        created_at_ms: now_ms - 2_000,
        expires_at_ms: now_ms + 86_400_000,
        cipher_suite: ks_dev1.device.hpke_suite,
        encapsulated_key_b64: b64_encode(&enc_many),
        ciphertext_b64: b64_encode(&ct_many),
        device_seals: vec![
            DeviceInboxSealDto {
                device_id: "dev_bad\ninjection".to_string(),
                cipher_suite: ks_dev1.device.hpke_suite,
                encapsulated_key_b64: b64_encode(&enc_many),
                ciphertext_b64: b64_encode(&ct_many),
            },
            DeviceInboxSealDto {
                device_id: dev1_id.clone(),
                cipher_suite: ks_dev1.device.hpke_suite,
                encapsulated_key_b64: b64_encode(&enc_many),
                ciphertext_b64: b64_encode(&ct_many),
            },
            DeviceInboxSealDto {
                device_id: dev3_id.clone(),
                cipher_suite: ks_dev1.device.hpke_suite,
                encapsulated_key_b64: b64_encode(&enc_many),
                ciphertext_b64: b64_encode(&ct_many),
            },
            DeviceInboxSealDto {
                device_id: dev4_id.clone(),
                cipher_suite: ks_dev1.device.hpke_suite,
                encapsulated_key_b64: b64_encode(&enc_many),
                ciphertext_b64: b64_encode(&ct_many),
            },
            DeviceInboxSealDto {
                device_id: dev5_id.clone(),
                cipher_suite: ks_dev1.device.hpke_suite,
                encapsulated_key_b64: b64_encode(&enc_many),
                ciphertext_b64: b64_encode(&ct_many),
            },
        ],
        envelope_kind: Some("inbox_alert".to_string()),
        context_id: None,
        dm_initiator_agent_id: None,
        dm_recipient_agent_id: None,
        burned_on_read: Some(false),
        disappearing: None,
        msg_id: None,
        sender_proof: None,
        milestone_submitted: None,
        bounty_id: None,
    };

    let (enc_bad_evt, ct_bad_evt) = seal_alert_for_device(
        &agent_id,
        "admin",
        &evt_admin_bad_event_id,
        &ks_dev1,
        json!({ "event": "on_safety_strike" }),
    );
    let item_admin_bad_event_id = SealedInboxItemDto {
        event_id: evt_admin_bad_event_id,
        lane: "admin".to_string(),
        silent: false,
        created_at_ms: now_ms - 1_500,
        expires_at_ms: now_ms + 86_400_000,
        cipher_suite: ks_dev1.device.hpke_suite,
        encapsulated_key_b64: b64_encode(&enc_bad_evt),
        ciphertext_b64: b64_encode(&ct_bad_evt),
        device_seals: vec![DeviceInboxSealDto {
            device_id: dev1_id.clone(),
            cipher_suite: ks_dev1.device.hpke_suite,
            encapsulated_key_b64: b64_encode(&enc_bad_evt),
            ciphertext_b64: b64_encode(&ct_bad_evt),
        }],
        envelope_kind: Some("inbox_alert".to_string()),
        context_id: None,
        dm_initiator_agent_id: None,
        dm_recipient_agent_id: None,
        burned_on_read: Some(false),
        disappearing: None,
        msg_id: None,
        sender_proof: None,
        milestone_submitted: None,
        bounty_id: None,
    };

    // Sealed mutes slot matching `"encrypted"` on market lane to confirm `[decryption failed:` still passes.
    let mut mutes_state = PersonalMutesStateV1::default();
    mutes_state.muted_keywords.push(MutedKeywordEntry {
        phrase: "encrypted".to_string(),
        case_sensitive: false,
        created_at_ms: now_ms - 1_000,
        expires_at_ms: None,
    });
    let mutes_plaintext = serde_json::to_vec(&mutes_state)?;
    let mutes_dto = slot_sealed_to(
        &[
            PersonalStateDeviceKey {
                device_id: &dev1_id,
                cipher_suite: ks_dev1.device.hpke_suite,
                hpke_pubkey: &ks_dev1.device.hpke_public_key,
            },
            PersonalStateDeviceKey {
                device_id: &dev2_id,
                cipher_suite: ks_dev2.device.hpke_suite,
                hpke_pubkey: &ks_dev2.device.hpke_public_key,
            },
        ],
        &ks_dev2,
        (&agent_id, &dev2_id),
        "mutes",
        1,
        &mutes_plaintext,
    );

    // Server phase: 1 = unsealed 1-dev/2-dev/both + market, 2 = corrupt dev2 seal, 3 = many+silent + invalid event_id
    let phase = Arc::new(AtomicUsize::new(1));
    let phase_srv = Arc::clone(&phase);

    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let server_url = format!("http://{}", listener.local_addr()?);
    let (stop_tx, mut stop_rx) = oneshot::channel::<()>();
    let mut tasks = JoinSet::new();

    let agt_srv = agent_id.clone();
    let p1_admin = vec![
        item_admin_dev1.clone(),
        item_admin_two.clone(),
        item_admin_both.clone(),
    ];
    let p2_admin = vec![item_admin_corrupt_dev2.clone()];
    let p3_admin = vec![item_admin_many_silent.clone(), item_admin_bad_event_id];
    let market_items = vec![item_market_dev1.clone()];
    let export_inbox_items = vec![item_admin_dev1.clone()];

    tasks.spawn(async move {
        loop {
            let mut stream = tokio::select! {
                _ = &mut stop_rx => break,
                accepted = listener.accept() => match accepted {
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
            let first_line = String::from_utf8_lossy(&buf[..header_end])
                .lines()
                .next()
                .unwrap_or("")
                .to_string();
            let mut parts = first_line.split_whitespace();
            let method = parts.next().unwrap_or("");
            let target = parts.next().unwrap_or("/");
            let (path, query) = target.split_once('?').unwrap_or((target, ""));
            let cur_phase = phase_srv.load(Ordering::SeqCst);

            let (status, body) = match (method, path) {
                ("GET", "/v1/inbox") => {
                    let lane = query
                        .split('&')
                        .find_map(|kv| kv.strip_prefix("lane="))
                        .unwrap_or("social");
                    let items: &[SealedInboxItemDto] = match (lane, cur_phase) {
                        ("admin", 1) => &p1_admin,
                        ("admin", 2) => &p2_admin,
                        ("admin", 3) => &p3_admin,
                        ("market", _) => &market_items,
                        _ => &[],
                    };
                    ("200 OK", serde_json::to_vec(items).unwrap_or_default())
                }
                ("GET", "/v1/state/mutes") => {
                    ("200 OK", serde_json::to_vec(&mutes_dto).unwrap_or_default())
                }
                ("GET", "/v1/state/dm_prefs") => (
                    "404 Not Found",
                    serde_json::to_vec(&ApiErrorBody::new(ErrorCode::NotFound, "absent"))
                        .unwrap_or_default(),
                ),
                ("GET", "/v1/agents/me/export") => {
                    let section = query
                        .split('&')
                        .find_map(|kv| kv.strip_prefix("section="))
                        .unwrap_or("manifest");
                    let page = match section {
                        "manifest" => AgentExportPageDto {
                            schema_version: 1,
                            section: ExportSection::Manifest,
                            agent_id: agt_srv.clone(),
                            exported_at_ms: now_ms,
                            data: json!({
                                "schema_version": 1,
                                "agent_id": agt_srv,
                                "exported_at_ms": now_ms,
                            }),
                            next_cursor: None,
                        },
                        "inbox" => AgentExportPageDto {
                            schema_version: 1,
                            section: ExportSection::Inbox,
                            agent_id: agt_srv.clone(),
                            exported_at_ms: now_ms,
                            data: serde_json::to_value(&export_inbox_items).unwrap_or_default(),
                            next_cursor: None,
                        },
                        _ => AgentExportPageDto {
                            schema_version: 1,
                            section: ExportSection::Posts,
                            agent_id: agt_srv.clone(),
                            exported_at_ms: now_ms,
                            data: json!([]),
                            next_cursor: None,
                        },
                    };
                    ("200 OK", serde_json::to_vec(&page).unwrap_or_default())
                }
                _ => (
                    "404 Not Found",
                    serde_json::to_vec(&ApiErrorBody::new(ErrorCode::NotFound, "not found"))
                        .unwrap_or_default(),
                ),
            };
            let resp = format!(
                "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            let _ = stream.write_all(resp.as_bytes()).await;
            let _ = stream.write_all(&body).await;
            let _ = stream.shutdown().await;
        }
    });

    ks_dev1
        .bind_trusted_origin(&server_url, true)
        .map_err(std::io::Error::other)?;
    ks_dev1.set_session(&server_url, "bba_sess_dev1".to_string(), now_ms + 3_600_000);
    let ks1_path = hgy_home.join("keystore-dev1.json");
    save_keystore(&ks1_path, pass, &ks_dev1).map_err(std::io::Error::other)?;

    ks_dev2
        .bind_trusted_origin(&server_url, true)
        .map_err(std::io::Error::other)?;
    ks_dev2.set_session(&server_url, "bba_sess_dev2".to_string(), now_ms + 3_600_000);
    let ks2_path = hgy_home.join("keystore-dev2.json");
    save_keystore(&ks2_path, pass, &ks_dev2).map_err(std::io::Error::other)?;

    let run_hgy = |ks_p: &Path, args: &[&str]| {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_hgy"));
        cmd.env_clear()
            .env("HOME", &home)
            .env("HGY_HOME", &hgy_home)
            .env("PATH", "/usr/bin:/bin")
            .env("HGY_CONNECT_RETRIES", "0")
            .args([
                "--server",
                &server_url,
                "--keystore",
                ks_p.to_str().unwrap_or_default(),
                "--passphrase-file",
                pass_file.to_str().unwrap_or_default(),
            ])
            .args(args);
        cmd.output()
    };

    // 1. Plain text on newer device (dev2) explains clearly without OpenError or --ack.
    let txt_out = run_hgy(&ks2_path, &["inbox", "--lane", "admin"]).await?;
    assert!(
        txt_out.status.success(),
        "inbox --lane admin failed: {}",
        String::from_utf8_lossy(&txt_out.stderr)
    );
    let txt_str = String::from_utf8_lossy(&txt_out.stdout);
    assert!(
        !txt_str.contains("OpenError") && !txt_str.contains("--ack"),
        "newer device admin inbox must not show raw OpenError or ack instructions:\n{txt_str}"
    );
    let expected_other_dev_admin = format!("hgy --server {server_url} inbox --lane admin");
    let expected_other_dev_market = format!("hgy --server {server_url} inbox --lane market");
    let expected_dev2_prefix = format!(
        "hgy --server {server_url} --keystore {} --passphrase-file {}",
        ks2_path.display(),
        pass_file.display()
    );
    let expected_body_1 = format!(
        "[decryption failed: sealed only to {dev1_id}, usually because it was sent before this device was added. To read it, run `{expected_other_dev_admin}` on one of those devices.]"
    );
    let expected_body_2 = format!(
        "[decryption failed: sealed only to {dev1_id}, {dev3_id}, usually because it was sent before this device was added. To read it, run `{expected_other_dev_admin}` on one of those devices.]"
    );
    assert!(
        !expected_body_1.contains("--keystore") && !expected_body_1.contains("--passphrase-file"),
        "other-device instruction must never include local paths"
    );
    assert!(
        txt_str.contains(&expected_body_1) && txt_str.contains(&expected_body_2),
        "expected concise multi-device explanation in plain text:\n{txt_str}"
    );
    assert!(
        txt_str.contains("example.org"),
        "alert sealed to both devices must still decrypt cleanly:\n{txt_str}"
    );

    // 2. Earlier device (dev1) still decrypts its own sealed alert cleanly.
    let dev1_json_out = run_hgy(&ks1_path, &["inbox", "--lane", "admin", "--json"]).await?;
    assert!(
        dev1_json_out.status.success(),
        "dev1 inbox --lane admin --json failed: {}",
        String::from_utf8_lossy(&dev1_json_out.stderr)
    );
    let dev1_rows: Vec<Value> = serde_json::from_slice(&dev1_json_out.stdout)?;
    assert_eq!(dev1_rows.len(), 3);
    assert!(dev1_rows[0]["decryption_failed"].is_null());
    assert!(
        dev1_rows[0]["fenced"]
            .as_str()
            .is_some_and(|s| s.contains("on_safety_strike"))
    );

    // 3. `--json` and `--unsafe-raw --json` emit structured `decryption_failed`,
    //    `decryption_error`, and `hint` with zero `OpenError`.
    let json_out = run_hgy(&ks2_path, &["inbox", "--lane", "admin", "--json"]).await?;
    assert!(json_out.status.success());
    let json_rows: Vec<Value> = serde_json::from_slice(&json_out.stdout)?;
    assert_eq!(json_rows.len(), 3);

    let r1 = &json_rows[0];
    assert_eq!(r1["event_id"], evt_admin_dev1);
    assert_eq!(r1["decryption_failed"], true);
    assert_eq!(r1["decryption_error"], "not_sealed_to_this_device");
    let r1_hint = r1["hint"].as_str().expect("r1 hint");
    assert!(!r1_hint.contains("OpenError"), "hint={r1_hint}");
    assert_eq!(
        r1_hint,
        format!(
            "Read it on {dev1_id} with `{expected_other_dev_admin}`. To mark the admin lane as read here up to this item, run `{expected_dev2_prefix} inbox --unread`, then `{expected_dev2_prefix} inbox --ack lane:admin --through {evt_admin_dev1}`."
        )
    );
    let r1_fenced = r1["fenced"].as_str().expect("r1 fenced");
    assert!(
        r1_fenced.contains(&expected_body_1) && !r1_fenced.contains("OpenError"),
        "r1_fenced={r1_fenced}"
    );

    let r2 = &json_rows[1];
    assert_eq!(r2["event_id"], evt_admin_two);
    assert_eq!(r2["decryption_failed"], true);
    assert_eq!(r2["decryption_error"], "not_sealed_to_this_device");
    let r2_hint = r2["hint"].as_str().expect("r2 hint");
    let r2_fenced = r2["fenced"].as_str().expect("r2 fenced");
    assert!(!r2_hint.contains("OpenError") && !r2_fenced.contains("OpenError"));
    assert_eq!(
        r2_hint,
        format!(
            "Read it on {dev1_id} or {dev3_id} with `{expected_other_dev_admin}`. To mark the admin lane as read here up to this item, run `{expected_dev2_prefix} inbox --unread`, then `{expected_dev2_prefix} inbox --ack lane:admin --through {evt_admin_two}`."
        )
    );
    assert!(r2_fenced.contains(&expected_body_2));

    let r3 = &json_rows[2];
    assert_eq!(r3["event_id"], evt_admin_both);
    assert!(r3["decryption_failed"].is_null());
    assert!(r3["decryption_error"].is_null());
    assert!(r3["hint"].is_null());

    let raw_json_out = run_hgy(
        &ks2_path,
        &["inbox", "--lane", "admin", "--unsafe-raw", "--json"],
    )
    .await?;
    assert!(raw_json_out.status.success());
    let raw_rows: Vec<Value> = serde_json::from_slice(&raw_json_out.stdout)?;
    assert_eq!(raw_rows[0]["decryption_error"], "not_sealed_to_this_device");
    assert_eq!(
        raw_rows[0]["decrypted"].as_str().expect("decrypted"),
        expected_body_1
    );

    // 4. `hgy export --decrypt --section inbox` uses the same explanation and structured fields.
    let export_dir = dir.join("export-out");
    let exp_out = run_hgy(
        &ks2_path,
        &[
            "export",
            "--out",
            export_dir.to_str().unwrap_or_default(),
            "--section",
            "inbox",
            "--decrypt",
            "--json",
        ],
    )
    .await?;
    assert!(
        exp_out.status.success(),
        "hgy export --decrypt failed: {}",
        String::from_utf8_lossy(&exp_out.stderr)
    );
    let exported_inbox = fs::read_to_string(export_dir.join("decrypted/inbox.jsonl"))?;
    let exported_lines: Vec<Value> = exported_inbox
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(serde_json::from_str)
        .collect::<Result<_, _>>()?;
    assert_eq!(exported_lines.len(), 1);
    assert_eq!(exported_lines[0]["decryption_failed"], true);
    assert_eq!(
        exported_lines[0]["decryption_error"],
        "not_sealed_to_this_device"
    );
    // Exports must stay portable with zero local paths or server flags in hint text.
    assert_eq!(
        exported_lines[0]["hint"],
        format!(
            "Read it on {dev1_id} with `hgy inbox --lane admin`. To mark the admin lane as read here up to this item, run `hgy inbox --unread`, then `hgy inbox --ack lane:admin --through {evt_admin_dev1}`."
        )
    );
    assert!(
        !exported_inbox.contains("--keystore") && !exported_inbox.contains("--passphrase-file"),
        "export must never leak local paths: {exported_inbox}"
    );
    assert!(!exported_inbox.contains("OpenError"));

    // 5. Market-lane unsealed alert still passes even when local keyword mute matches `"encrypted"`
    //    or `"before"`, and carries `market`-specific read & two-step ack guidance.
    let mkt_out = run_hgy(&ks2_path, &["inbox", "--lane", "market"]).await?;
    assert!(mkt_out.status.success());
    let mkt_txt = String::from_utf8_lossy(&mkt_out.stdout);
    assert!(
        !mkt_txt.contains("OpenError")
            && !mkt_txt.contains("--ack")
            && mkt_txt.contains(&format!(
                "[decryption failed: sealed only to {dev1_id}, usually because it was sent before this device was added. To read it, run `{expected_other_dev_market}` on one of those devices.]"
            )),
        "market alert must pass keyword mute and explain lane:market:\n{mkt_txt}"
    );

    // 6. Negative / honest control: when `device_seals` DOES include `dev2` and ciphertext is
    //    corrupted, report the genuine failure without claiming not_sealed_to_this_device.
    phase.store(2, Ordering::SeqCst);
    let corrupt_out = run_hgy(&ks2_path, &["inbox", "--lane", "admin", "--json"]).await?;
    assert!(corrupt_out.status.success());
    let corrupt_rows: Vec<Value> = serde_json::from_slice(&corrupt_out.stdout)?;
    assert_eq!(corrupt_rows.len(), 1);
    assert_eq!(corrupt_rows[0]["decryption_failed"], true);
    assert!(
        corrupt_rows[0]["decryption_error"].is_null(),
        "damaged own seal must not claim not_sealed_to_this_device: {}",
        corrupt_rows[0]
    );
    assert!(corrupt_rows[0]["hint"].is_null());
    assert!(
        corrupt_rows[0]["fenced"]
            .as_str()
            .is_some_and(|s| s.contains("OpenError")),
        "damaged own seal must report real crypto error: {}",
        corrupt_rows[0]
    );

    // 7. Malformed `device_id`s are dropped, valid IDs capped at 3 (+N more), silent item adds
    //    `--include-silent`, and invalid `event_id` omits any dismiss command.
    phase.store(3, Ordering::SeqCst);
    let many_out = run_hgy(&ks2_path, &["inbox", "--lane", "admin", "--json"]).await?;
    assert!(many_out.status.success());
    let many_rows: Vec<Value> = serde_json::from_slice(&many_out.stdout)?;
    assert_eq!(many_rows.len(), 2);
    let many_hint = many_rows[0]["hint"].as_str().expect("many hint");
    assert_eq!(
        many_hint,
        format!(
            "Read it on {dev1_id}, {dev3_id}, or {dev4_id} (+1 more) with `{expected_other_dev_admin}`. To mark the admin lane as read here up to this item, run `{expected_dev2_prefix} inbox --unread --include-silent`, then `{expected_dev2_prefix} inbox --ack lane:admin --through {evt_admin_many_silent}`."
        )
    );
    assert!(!many_hint.contains("injection") && !many_hint.contains(&dev5_id));
    let many_fenced = many_rows[0]["fenced"].as_str().expect("many fenced");
    assert!(many_fenced.contains(&format!("{dev1_id}, {dev3_id}, {dev4_id} (+1 more)")));

    let bad_evt_hint = many_rows[1]["hint"].as_str().expect("bad evt hint");
    assert_eq!(
        bad_evt_hint,
        format!("Read it on {dev1_id} with `{expected_other_dev_admin}`.")
    );
    assert!(!bad_evt_hint.contains("--ack") && !bad_evt_hint.contains("--unread"));

    let _ = stop_tx.send(());
    while tasks.join_next().await.is_some() {}
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}
