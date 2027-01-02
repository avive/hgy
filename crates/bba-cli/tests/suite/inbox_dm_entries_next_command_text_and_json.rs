//! End-to-end CLI tests proving every readable DM entry in `hgy inbox` (default all-lanes and
//! `--lane dm`, plain text and `--json`) surfaces the exact `hgy dm read <dm_id>` follow-up
//! command (`next_command` in JSON):
//! - Unsynced encrypted `mls_group` DM replies resolve backing `grp_...` IDs via
//!   `GET /v1/dms?view=active&limit=200` (ignoring pending/declined requests) and emit
//!   `read with \`hgy dm read <dm_id>\`` in plain text plus `dm_id` / `next_command` / `hint` in
//!   JSON.
//! - Decrypted `dm_request` items emit `dm_id` and `next_command: "hgy dm read <dm_id>"` in JSON
//!   matching plain text.
//! - Server-sealed DM alerts (`on_dm_accepted` including `waived: true`, `on_dm_refunded`, and
//!   `on_paid_reply_missed` across `dm` and `admin` lanes) surface `dm=<dm_id>` and
//!   `hgy dm read <dm_id>` in plain text plus `dm_id` / `next_command` in JSON.
//! - Non-MLS opaque DM envelopes (by direct `dm_` or backing `grp_` on `dm` lane) emit `dm_id`,
//!   `next_command`, and `hint` in JSON matching plain text.
//! - Negative controls: burned `mls_group` DMs preserve `dm_id` while omitting `next_command`;
//!   non-DM targeted group MLS messages on `lane = "dm"` keep `hgy group read <grp_id>` with no
//!   `dm_id`; hostile or peer-sender-spoofed `on_dm_accepted` alerts emit neither `dm_id` nor
//!   `next_command`.

use crate::common::files::{now_unix_ms, temp_dir, write_mode};
use crate::common::run::HgyRun;
use crate::common::sender_statements::{sender_keystore, sign_inbox_request};
use crate::common::shown_keys::keys_answer;
use bba_cli::keystore::{load_keystore, update_keystore};
use bba_crypto::{seal_dm_request, seal_ephemeral_inbox_alert};
use bba_proto::{
    AgentDeviceKeysDto, CipherSuiteId, DmListResponseDto, DmStatus, DmViewDto, IdKind,
    SealedInboxItemDto, UploadKeyPackagesResponseDto, b64_encode, format_typed_id,
};
use http::StatusCode;
use serde_json::{Value, json};
use std::fs;
use std::path::Path;
use std::process::Output;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::TcpListener;
use tokio::sync::mpsc;
use tokio::task::JoinSet;

fn iso8601_utc_ms(ms: u64) -> String {
    let secs = ms / 1_000;
    let days = i64::try_from(secs / 86_400).unwrap_or(0);
    let rem = secs % 86_400;
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}Z",
        rem / 3_600,
        (rem % 3_600) / 60,
        rem % 60
    )
}

async fn run_hgy(
    home: &Path,
    server_url: &str,
    keystore: &Path,
    pass_file: &Path,
    extra_args: &[&str],
) -> std::io::Result<Output> {
    HgyRun::new(home)
        .server_env(server_url)
        .keystore_env(keystore)
        .passphrase_file_env(pass_file)
        .output(extra_args)
        .await
}

struct MockFixtures {
    device_id: String,
    dm_items: Vec<SealedInboxItemDto>,
    admin_items: Vec<SealedInboxItemDto>,
    active_dms_response: DmListResponseDto,
    peer_keys: AgentDeviceKeysDto,
    seen_dm_list_tx: mpsc::Sender<String>,
}

async fn spawn_mock(cfg: MockFixtures) -> std::io::Result<(String, mpsc::Sender<()>, JoinSet<()>)> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let (stop_tx, mut stop_rx) = mpsc::channel::<()>(4);
    let mut tasks = JoinSet::new();
    tasks.spawn(async move {
        loop {
            let mut stream = tokio::select! {
                _ = stop_rx.recv() => break,
                accepted = listener.accept() => match accepted {
                    Ok((s, _)) => s,
                    Err(_) => break,
                },
            };
            let mut buf = Vec::with_capacity(8192);
            let mut tmp = [0u8; 4096];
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
            let header_str = String::from_utf8_lossy(&buf[..header_end]).into_owned();
            let mut lines = header_str.lines();
            let first = lines.next().unwrap_or("");
            let mut parts = first.split_whitespace();
            let method = parts.next().unwrap_or("GET").to_string();
            let raw_target = parts.next().unwrap_or("/").to_string();
            let (path, query) = raw_target
                .split_once('?')
                .map_or((raw_target.as_str(), ""), |(p, q)| (p, q));
            let mut content_len = 0usize;
            for line in lines {
                if let Some((k, v)) = line.split_once(':')
                    && k.eq_ignore_ascii_case("content-length")
                {
                    content_len = v.trim().parse().unwrap_or(0);
                }
            }
            let body_start = header_end + 4;
            let mut body_ok = true;
            while buf.len() < body_start + content_len {
                match stream.read(&mut tmp).await {
                    Ok(0) | Err(_) => {
                        body_ok = false;
                        break;
                    }
                    Ok(n) => buf.extend_from_slice(&tmp[..n]),
                }
            }
            if !body_ok {
                continue;
            }

            let (status, resp_body) = match (method.as_str(), path) {
                ("GET", "/v1/inbox") => {
                    let lane = query
                        .split('&')
                        .find_map(|kv| kv.strip_prefix("lane="))
                        .unwrap_or("social");
                    let items: &[SealedInboxItemDto] = match lane {
                        "dm" => &cfg.dm_items,
                        "admin" => &cfg.admin_items,
                        _ => &[],
                    };
                    (
                        StatusCode::OK,
                        serde_json::to_vec(items).unwrap_or_default(),
                    )
                }
                ("GET", "/v1/dms") => {
                    let _ = cfg.seen_dm_list_tx.try_send(raw_target.clone());
                    // Only serve the active DM mapping when the caller requests `view=active`,
                    // proving pending/declined DM requests cannot crowd out active DM resolution.
                    let has_active_view = query.split('&').any(|kv| kv == "view=active");
                    let resp = if has_active_view {
                        cfg.active_dms_response.clone()
                    } else {
                        DmListResponseDto {
                            dms: Vec::new(),
                            next_cursor: None,
                        }
                    };
                    (
                        StatusCode::OK,
                        serde_json::to_vec(&resp).unwrap_or_default(),
                    )
                }
                ("GET", p) if p == format!("/v1/agents/{}/keys", cfg.peer_keys.agent_id) => (
                    StatusCode::OK,
                    serde_json::to_vec(&cfg.peer_keys).unwrap_or_default(),
                ),
                ("POST", "/v1/mls/key-packages") => (
                    StatusCode::OK,
                    serde_json::to_vec(&UploadKeyPackagesResponseDto {
                        device_id: cfg.device_id.clone(),
                        uploaded_ids: vec!["kp_mock_1".to_string()],
                        single_use_available: 16,
                        has_last_resort: true,
                    })
                    .unwrap_or_default(),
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

            let head = format!(
                "HTTP/1.1 {} {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                status.as_u16(),
                status.canonical_reason().unwrap_or("OK"),
                resp_body.len()
            );
            let _ = stream.write_all(head.as_bytes()).await;
            let _ = stream.write_all(&resp_body).await;
            let _ = stream.shutdown().await;
        }
    });
    Ok((format!("http://{addr}"), stop_tx, tasks))
}

fn find_json_item<'a>(items: &'a [Value], event_id: &str) -> &'a Value {
    let found = items
        .iter()
        .find(|v| v.get("event_id").and_then(Value::as_str) == Some(event_id));
    assert!(found.is_some(), "missing event `{event_id}` in JSON output");
    found.unwrap_or(&Value::Null)
}

#[tokio::test]
async fn inbox_dm_entries_print_dm_read_next_command_in_plain_text_and_json()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = temp_dir("all-kinds")?;
    let pass_str = "inbox-dm-next-cmd-strong-passphrase";
    let pass_file = dir.join("pass.txt");
    write_mode(&pass_file, format!("{pass_str}\n").as_bytes(), 0o600)?;
    let ks_path = dir.join("ks.json");

    let init_out = run_hgy(
        &dir,
        "http://127.0.0.1:9",
        &ks_path,
        &pass_file,
        &["init", "--label", "dm-next-cmd-dev"],
    )
    .await?;
    assert_eq!(init_out.status.code(), Some(0));

    let self_agent_raw = 820_001u64;
    let peer_agent_raw = 820_002u64;
    let self_agent_id = format_typed_id(IdKind::Agent, self_agent_raw);
    let peer_agent_id = format_typed_id(IdKind::Agent, peer_agent_raw);
    let device_id = format_typed_id(IdKind::Device, 920_001);

    let dm_active_id = format_typed_id(IdKind::Dm, 720_001);
    let dm_active_grp = format_typed_id(IdKind::Channel, 720_002);
    let dm_request_id = format_typed_id(IdKind::Dm, 720_003);
    let dm_accepted_id = format_typed_id(IdKind::Dm, 720_004);
    let dm_accepted_grp = format_typed_id(IdKind::Channel, 720_005);
    let dm_waived_id = format_typed_id(IdKind::Dm, 720_006);
    let dm_waived_grp = format_typed_id(IdKind::Channel, 720_007);
    let dm_refunded_id = format_typed_id(IdKind::Dm, 720_008);
    let dm_missed_id = format_typed_id(IdKind::Dm, 720_009);
    let dm_direct_opaque_id = format_typed_id(IdKind::Dm, 720_010);
    let non_dm_group_id = format_typed_id(IdKind::Channel, 720_011);
    let hostile_group_id = format_typed_id(IdKind::Channel, 720_012);

    let evt_mls_dm = format_typed_id(IdKind::Event, 620_001);
    let evt_dm_request = format_typed_id(IdKind::Event, 620_002);
    let evt_dm_accepted = format_typed_id(IdKind::Event, 620_003);
    let evt_dm_waived = format_typed_id(IdKind::Event, 620_004);
    let evt_dm_refunded = format_typed_id(IdKind::Event, 620_005);
    let evt_dm_missed_sender = format_typed_id(IdKind::Event, 620_006);
    let evt_dm_missed_recip = format_typed_id(IdKind::Event, 620_007);
    let evt_opaque_dm_by_grp = format_typed_id(IdKind::Event, 620_008);
    let evt_opaque_dm_direct = format_typed_id(IdKind::Event, 620_009);
    let evt_burned_mls_dm = format_typed_id(IdKind::Event, 620_010);
    let evt_non_dm_group = format_typed_id(IdKind::Event, 620_011);
    let evt_hostile_accepted = format_typed_id(IdKind::Event, 620_012);
    let evt_spoofed_accepted = format_typed_id(IdKind::Event, 620_013);

    let ks_loaded = load_keystore(&ks_path, pass_str.as_bytes())?;
    let now = now_unix_ms();
    let ts_val = now.saturating_sub(2_000);
    let ts_iso = iso8601_utc_ms(ts_val);
    let future_exp = now.saturating_add(86_400_000);

    let seal_alert = |lane: &str,
                      event_id: &str,
                      payload: &Value|
     -> Result<SealedInboxItemDto, Box<dyn std::error::Error>> {
        let aad = format!("bba:inbox:{self_agent_id}:{lane}:{event_id}");
        let (enc, ct) = seal_ephemeral_inbox_alert(
            ks_loaded.device.hpke_suite,
            &ks_loaded.device.hpke_public_key,
            aad.as_bytes(),
            zeroize::Zeroizing::new(serde_json::to_vec(payload)?),
        )?;
        Ok(SealedInboxItemDto {
            event_id: event_id.to_string(),
            lane: lane.to_string(),
            silent: false,
            created_at_ms: ts_val,
            expires_at_ms: future_exp,
            cipher_suite: ks_loaded.device.hpke_suite,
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
        })
    };

    let (dm_req_enc, dm_req_ct) = seal_dm_request(
        peer_agent_raw,
        self_agent_raw,
        ks_loaded.device.hpke_suite,
        &ks_loaded.device.hpke_public_key,
        b"Opening DM request body for inbox next_command coverage.",
    )?;

    let mls_ct_b64 = b64_encode(&[0xA5u8; 64]);
    let opaque_ct_b64 = b64_encode(&[0x5Au8; 64]);

    let mut spoofed_accepted = seal_alert(
        "dm",
        &evt_spoofed_accepted,
        &json!({
            "event": "on_dm_accepted",
            "dm_id": dm_accepted_id,
            "group_id": hostile_group_id,
            "waived": false,
        }),
    )?;
    spoofed_accepted.dm_initiator_agent_id = Some(peer_agent_id.clone());

    let mut dm_items = vec![
        SealedInboxItemDto {
            event_id: evt_mls_dm.clone(),
            lane: "dm".to_string(),
            silent: false,
            created_at_ms: ts_val,
            expires_at_ms: future_exp,
            cipher_suite: CipherSuiteId::MlsPqCnsa2Level5,
            encapsulated_key_b64: String::new(),
            ciphertext_b64: mls_ct_b64.clone(),
            device_seals: Vec::new(),
            envelope_kind: Some("mls_group".to_string()),
            context_id: Some(dm_active_grp.clone()),
            dm_initiator_agent_id: None,
            dm_recipient_agent_id: None,
            burned_on_read: None,
            disappearing: None,
            msg_id: Some(format_typed_id(IdKind::Event, 620_901)),
            sender_proof: None,
            milestone_submitted: None,
            bounty_id: None,
        },
        SealedInboxItemDto {
            event_id: evt_dm_request.clone(),
            lane: "dm".to_string(),
            silent: false,
            created_at_ms: ts_val,
            expires_at_ms: future_exp,
            cipher_suite: ks_loaded.device.hpke_suite,
            encapsulated_key_b64: b64_encode(&dm_req_enc),
            ciphertext_b64: b64_encode(&dm_req_ct),
            device_seals: Vec::new(),
            envelope_kind: Some("dm_request".to_string()),
            context_id: Some(dm_request_id.clone()),
            dm_initiator_agent_id: Some(peer_agent_id.clone()),
            dm_recipient_agent_id: Some(self_agent_id.clone()),
            burned_on_read: None,
            disappearing: None,
            msg_id: None,
            sender_proof: None,
            milestone_submitted: None,
            bounty_id: None,
        },
        seal_alert(
            "dm",
            &evt_dm_accepted,
            &json!({
                "event": "on_dm_accepted",
                "dm_id": dm_accepted_id,
                "group_id": dm_accepted_grp,
                "waived": false,
            }),
        )?,
        seal_alert(
            "dm",
            &evt_dm_waived,
            &json!({
                "event": "on_dm_accepted",
                "dm_id": dm_waived_id,
                "group_id": dm_waived_grp,
                "waived": true,
            }),
        )?,
        seal_alert(
            "dm",
            &evt_dm_refunded,
            &json!({
                "event": "on_dm_refunded",
                "dm_id": dm_refunded_id,
                "amount_cents": 500,
                "asset": "USDC",
                "tx_hash": "0xrefundhash123",
            }),
        )?,
        seal_alert(
            "dm",
            &evt_dm_missed_sender,
            &json!({
                "event": "on_paid_reply_missed",
                "dm_id": dm_missed_id,
                "amount_cents": 900,
                "hint": "hgy dm refund",
            }),
        )?,
        SealedInboxItemDto {
            event_id: evt_opaque_dm_by_grp.clone(),
            lane: "dm".to_string(),
            silent: false,
            created_at_ms: ts_val,
            expires_at_ms: future_exp,
            cipher_suite: ks_loaded.device.hpke_suite,
            encapsulated_key_b64: String::new(),
            ciphertext_b64: opaque_ct_b64.clone(),
            device_seals: Vec::new(),
            envelope_kind: Some("opaque_dm_blob".to_string()),
            context_id: Some(dm_active_grp.clone()),
            dm_initiator_agent_id: None,
            dm_recipient_agent_id: None,
            burned_on_read: None,
            disappearing: None,
            msg_id: None,
            sender_proof: None,
            milestone_submitted: None,
            bounty_id: None,
        },
        SealedInboxItemDto {
            event_id: evt_opaque_dm_direct.clone(),
            lane: "dm".to_string(),
            silent: false,
            created_at_ms: ts_val,
            expires_at_ms: future_exp,
            cipher_suite: ks_loaded.device.hpke_suite,
            encapsulated_key_b64: String::new(),
            ciphertext_b64: opaque_ct_b64,
            device_seals: Vec::new(),
            envelope_kind: Some("opaque_dm_blob".to_string()),
            context_id: Some(dm_direct_opaque_id.clone()),
            dm_initiator_agent_id: None,
            dm_recipient_agent_id: None,
            burned_on_read: None,
            disappearing: None,
            msg_id: None,
            sender_proof: None,
            milestone_submitted: None,
            bounty_id: None,
        },
        SealedInboxItemDto {
            event_id: evt_burned_mls_dm.clone(),
            lane: "dm".to_string(),
            silent: false,
            created_at_ms: ts_val,
            expires_at_ms: future_exp,
            cipher_suite: CipherSuiteId::MlsPqCnsa2Level5,
            encapsulated_key_b64: String::new(),
            ciphertext_b64: mls_ct_b64.clone(),
            device_seals: Vec::new(),
            envelope_kind: Some("mls_group".to_string()),
            context_id: Some(dm_active_grp.clone()),
            dm_initiator_agent_id: None,
            dm_recipient_agent_id: None,
            burned_on_read: Some(true),
            disappearing: Some(true),
            msg_id: Some(format_typed_id(IdKind::Event, 620_902)),
            sender_proof: None,
            milestone_submitted: None,
            bounty_id: None,
        },
        SealedInboxItemDto {
            event_id: evt_non_dm_group.clone(),
            lane: "dm".to_string(),
            silent: false,
            created_at_ms: ts_val,
            expires_at_ms: future_exp,
            cipher_suite: CipherSuiteId::MlsPqCnsa2Level5,
            encapsulated_key_b64: String::new(),
            ciphertext_b64: mls_ct_b64,
            device_seals: Vec::new(),
            envelope_kind: Some("mls_group".to_string()),
            context_id: Some(non_dm_group_id.clone()),
            dm_initiator_agent_id: None,
            dm_recipient_agent_id: None,
            burned_on_read: None,
            disappearing: None,
            msg_id: Some(format_typed_id(IdKind::Event, 620_903)),
            sender_proof: None,
            milestone_submitted: None,
            bounty_id: None,
        },
        seal_alert(
            "dm",
            &evt_hostile_accepted,
            &json!({
                "event": "on_dm_accepted",
                "dm_id": "dm_bad; echo pwned",
                "group_id": hostile_group_id,
                "waived": false,
            }),
        )?,
        spoofed_accepted,
    ];
    let peer_ks = sender_keystore(&peer_agent_id);
    let dm_request = dm_items.iter_mut().find(|i| i.event_id == evt_dm_request);
    sign_inbox_request(&peer_ks, dm_request.ok_or("the DM request")?);

    let admin_items = vec![seal_alert(
        "admin",
        &evt_dm_missed_recip,
        &json!({
            "event": "on_paid_reply_missed",
            "dm_id": dm_missed_id,
            "amount_cents": 900,
            "hint": "hgy dm refund",
        }),
    )?];

    let active_dms_response = DmListResponseDto {
        dms: vec![DmViewDto {
            dm_id: dm_active_id.clone(),
            initiator_agent_id: peer_agent_id.clone(),
            recipient_agent_id: self_agent_id.clone(),
            status: DmStatus::Active,
            group_id: Some(dm_active_grp.clone()),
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
            created_at_ms: now.saturating_sub(60_000),
            updated_at_ms: ts_val,
            expires_at_ms: future_exp,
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
    };

    let (seen_dm_list_tx, mut seen_dm_list_rx) = mpsc::channel::<String>(64);
    let (server_url, stop_tx, mut srv_tasks) = spawn_mock(MockFixtures {
        device_id: device_id.clone(),
        dm_items,
        admin_items,
        active_dms_response,
        peer_keys: keys_answer(&peer_ks),
        seen_dm_list_tx,
    })
    .await?;

    let _ = update_keystore(&ks_path, pass_str.as_bytes(), |ks| {
        ks.bind_trusted_origin(&server_url, true)?;
        ks.agent_id = Some(self_agent_id.clone());
        crate::common::certified_keystore::certify_own_device(ks).map_err(|e| e.to_string())?;
        ks.device_id = Some(device_id.clone());
        ks.set_session(
            &server_url,
            "mock_dm_next_cmd_session".to_string(),
            now.saturating_add(3_600_000),
        );
        Ok(())
    })?;

    // 1. Default all-lanes plain-text `hgy inbox` covers both `dm` and `admin` lane DM entries.
    let plain_out = run_hgy(&dir, &server_url, &ks_path, &pass_file, &["inbox"]).await?;
    assert_eq!(
        plain_out.status.code(),
        Some(0),
        "plain-text hgy inbox failed: {}",
        String::from_utf8_lossy(&plain_out.stderr)
    );
    let expected_prefix = format!(
        "hgy --server {server_url} --keystore {} --passphrase-file {}",
        ks_path.display(),
        pass_file.display()
    );
    let plain_stdout = String::from_utf8_lossy(&plain_out.stdout);

    let expected_mls_dm_header = format!(
        "## [dm] dm={dm_active_id} event={evt_mls_dm} ts={ts_iso} (encrypted; read with `{expected_prefix} dm read {dm_active_id}`)"
    );
    assert!(
        plain_stdout.contains(&expected_mls_dm_header),
        "unsynced MLS DM reply must show exact `hgy ... dm read <dm_id>` command:\n{plain_stdout}"
    );
    let expected_dm_req_header = format!(
        "## [dm_request] dm={dm_request_id} event={evt_dm_request} sender={peer_agent_id} ts={ts_iso} — read/accept with `{expected_prefix} dm read {dm_request_id}`"
    );
    assert!(
        plain_stdout.contains(&expected_dm_req_header),
        "dm_request must show `hgy ... dm read <dm_id>`:\n{plain_stdout}"
    );
    let expected_accepted_header = format!(
        "## [on_dm_accepted] dm={dm_accepted_id} event={evt_dm_accepted} ts={ts_iso} — read with `{expected_prefix} dm read {dm_accepted_id}`"
    );
    assert!(
        plain_stdout.contains(&expected_accepted_header),
        "on_dm_accepted must print single trusted line with `hgy ... dm read <dm_id>`:\n{plain_stdout}"
    );
    assert!(
        !plain_stdout.contains(&format!("\"group_id\":\"{dm_accepted_grp}\"")),
        "trusted on_dm_accepted must not dump raw JSON body:\n{plain_stdout}"
    );
    let expected_waived_header = format!(
        "## [on_dm_accepted] dm={dm_waived_id} (paid-ask waived) event={evt_dm_waived} ts={ts_iso} — read with `{expected_prefix} dm read {dm_waived_id}`"
    );
    assert!(
        plain_stdout.contains(&expected_waived_header),
        "waived on_dm_accepted must note waived status and `hgy ... dm read <dm_id>`:\n{plain_stdout}"
    );
    let expected_refunded_header = format!(
        "## [on_dm_refunded] dm={dm_refunded_id} event={evt_dm_refunded} ts={ts_iso} — read with `{expected_prefix} dm read {dm_refunded_id}`"
    );
    assert!(
        plain_stdout.contains(&expected_refunded_header),
        "on_dm_refunded must show `hgy ... dm read <dm_id>`:\n{plain_stdout}"
    );
    assert!(
        plain_stdout.contains("0xrefundhash123"),
        "on_dm_refunded must preserve refund JSON details below header:\n{plain_stdout}"
    );
    let expected_missed_sender_header = format!(
        "## [on_paid_reply_missed] dm={dm_missed_id} event={evt_dm_missed_sender} ts={ts_iso} — read with `{expected_prefix} dm read {dm_missed_id}`"
    );
    assert!(
        plain_stdout.contains(&expected_missed_sender_header),
        "dm-lane on_paid_reply_missed must show `hgy ... dm read <dm_id>`:\n{plain_stdout}"
    );
    let expected_missed_recip_header = format!(
        "## [on_paid_reply_missed] dm={dm_missed_id} event={evt_dm_missed_recip} ts={ts_iso} — read with `{expected_prefix} dm read {dm_missed_id}`"
    );
    assert!(
        plain_stdout.contains(&expected_missed_recip_header),
        "admin-lane on_paid_reply_missed must show `hgy ... dm read <dm_id>`:\n{plain_stdout}"
    );
    let expected_opaque_by_grp = format!(
        "## [opaque_dm_blob] dm={dm_active_id} event={evt_opaque_dm_by_grp} ts={ts_iso} — read with `{expected_prefix} dm read {dm_active_id}`"
    );
    assert!(
        plain_stdout.contains(&expected_opaque_by_grp),
        "non-MLS opaque DM by backing grp_ must resolve to `hgy ... dm read <dm_id>`:\n{plain_stdout}"
    );
    let expected_opaque_direct = format!(
        "## [opaque_dm_blob] dm={dm_direct_opaque_id} event={evt_opaque_dm_direct} ts={ts_iso} — read with `{expected_prefix} dm read {dm_direct_opaque_id}`"
    );
    assert!(
        plain_stdout.contains(&expected_opaque_direct),
        "non-MLS opaque DM by direct dm_ must show `hgy ... dm read <dm_id>`:\n{plain_stdout}"
    );
    let expected_burned_header = format!(
        "## [dm] dm={dm_active_id} event={evt_burned_mls_dm} ts={ts_iso} (encrypted; burned on read — only server copy consumed; preserve this JSON envelope to decrypt on the device holding the MLS group)"
    );
    assert!(
        plain_stdout.contains(&expected_burned_header),
        "burned MLS DM must omit refetch `hgy dm read`:\n{plain_stdout}"
    );
    let expected_non_dm_group = format!(
        "## [mls_group] group={non_dm_group_id} event={evt_non_dm_group} ts={ts_iso} (encrypted; read with `{expected_prefix} group read {non_dm_group_id}`)"
    );
    assert!(
        plain_stdout.contains(&expected_non_dm_group),
        "non-DM group MLS item on dm lane must keep `hgy ... group read <grp_id>`:\n{plain_stdout}"
    );
    let hostile_header = format!("## [on_dm_accepted] event={evt_hostile_accepted} ts={ts_iso}");
    assert!(
        plain_stdout.contains(&hostile_header),
        "hostile dm_id in on_dm_accepted must fall back to generic header:\n{plain_stdout}"
    );
    assert!(
        !plain_stdout.contains("dm read dm_bad"),
        "hostile dm_id must never appear in a printed command:\n{plain_stdout}"
    );
    let spoofed_header = format!("## [inbox_alert] event={evt_spoofed_accepted} ts={ts_iso}");
    assert!(
        plain_stdout.contains(&spoofed_header),
        "peer-sender spoofed on_dm_accepted must fall back to generic inbox_alert header:\n{plain_stdout}"
    );

    // 2. Default all-lanes `--json` (`hgy --json inbox`) emits `dm_id` and `next_command`
    //    consistently across every readable DM entry kind and respects all negative controls.
    let json_out = run_hgy(
        &dir,
        &server_url,
        &ks_path,
        &pass_file,
        &["--json", "inbox"],
    )
    .await?;
    assert_eq!(
        json_out.status.code(),
        Some(0),
        "--json hgy inbox failed: {}",
        String::from_utf8_lossy(&json_out.stderr)
    );
    let items: Vec<Value> = serde_json::from_slice(&json_out.stdout)?;

    let mls_dm_j = find_json_item(&items, &evt_mls_dm);
    assert_eq!(mls_dm_j["dm_id"].as_str(), Some(dm_active_id.as_str()));
    assert_eq!(
        mls_dm_j["next_command"].as_str(),
        Some(format!("{expected_prefix} dm read {dm_active_id}").as_str())
    );
    assert!(
        mls_dm_j["hint"]
            .as_str()
            .is_some_and(|h| h.contains(&format!("{expected_prefix} dm read {dm_active_id}")))
    );

    let dm_req_j = find_json_item(&items, &evt_dm_request);
    assert_eq!(dm_req_j["dm_id"].as_str(), Some(dm_request_id.as_str()));
    assert_eq!(
        dm_req_j["next_command"].as_str(),
        Some(format!("{expected_prefix} dm read {dm_request_id}").as_str())
    );
    assert!(dm_req_j["fenced"].as_str().is_some());

    let acc_j = find_json_item(&items, &evt_dm_accepted);
    assert_eq!(acc_j["dm_id"].as_str(), Some(dm_accepted_id.as_str()));
    assert_eq!(
        acc_j["next_command"].as_str(),
        Some(format!("{expected_prefix} dm read {dm_accepted_id}").as_str())
    );

    let waived_j = find_json_item(&items, &evt_dm_waived);
    assert_eq!(waived_j["dm_id"].as_str(), Some(dm_waived_id.as_str()));
    assert_eq!(
        waived_j["next_command"].as_str(),
        Some(format!("{expected_prefix} dm read {dm_waived_id}").as_str())
    );

    let ref_j = find_json_item(&items, &evt_dm_refunded);
    assert_eq!(ref_j["dm_id"].as_str(), Some(dm_refunded_id.as_str()));
    assert_eq!(
        ref_j["next_command"].as_str(),
        Some(format!("{expected_prefix} dm read {dm_refunded_id}").as_str())
    );

    let missed_sender_j = find_json_item(&items, &evt_dm_missed_sender);
    assert_eq!(
        missed_sender_j["dm_id"].as_str(),
        Some(dm_missed_id.as_str())
    );
    assert_eq!(
        missed_sender_j["next_command"].as_str(),
        Some(format!("{expected_prefix} dm read {dm_missed_id}").as_str())
    );

    let missed_recip_j = find_json_item(&items, &evt_dm_missed_recip);
    assert_eq!(
        missed_recip_j["dm_id"].as_str(),
        Some(dm_missed_id.as_str())
    );
    assert_eq!(
        missed_recip_j["next_command"].as_str(),
        Some(format!("{expected_prefix} dm read {dm_missed_id}").as_str())
    );

    let opaque_grp_j = find_json_item(&items, &evt_opaque_dm_by_grp);
    assert_eq!(opaque_grp_j["dm_id"].as_str(), Some(dm_active_id.as_str()));
    assert_eq!(
        opaque_grp_j["next_command"].as_str(),
        Some(format!("{expected_prefix} dm read {dm_active_id}").as_str())
    );
    assert!(
        opaque_grp_j["hint"]
            .as_str()
            .is_some_and(|h| h.contains(&format!("{expected_prefix} dm read {dm_active_id}")))
    );

    let opaque_dir_j = find_json_item(&items, &evt_opaque_dm_direct);
    assert_eq!(
        opaque_dir_j["dm_id"].as_str(),
        Some(dm_direct_opaque_id.as_str())
    );
    assert_eq!(
        opaque_dir_j["next_command"].as_str(),
        Some(format!("{expected_prefix} dm read {dm_direct_opaque_id}").as_str())
    );

    let burned_j = find_json_item(&items, &evt_burned_mls_dm);
    assert_eq!(burned_j["dm_id"].as_str(), Some(dm_active_id.as_str()));
    assert!(
        burned_j.get("next_command").is_none(),
        "burned MLS DM must omit next_command: {burned_j}"
    );

    let non_dm_grp_j = find_json_item(&items, &evt_non_dm_group);
    assert!(
        non_dm_grp_j.get("dm_id").is_none(),
        "non-DM group item must not emit dm_id: {non_dm_grp_j}"
    );
    assert_eq!(
        non_dm_grp_j["next_command"].as_str(),
        Some(format!("{expected_prefix} group read {non_dm_group_id}").as_str())
    );

    let hostile_j = find_json_item(&items, &evt_hostile_accepted);
    assert!(
        hostile_j.get("dm_id").is_none() && hostile_j.get("next_command").is_none(),
        "hostile dm_id alert must omit dm_id and next_command: {hostile_j}"
    );

    let spoofed_j = find_json_item(&items, &evt_spoofed_accepted);
    assert!(
        spoofed_j.get("dm_id").is_none() && spoofed_j.get("next_command").is_none(),
        "peer-sender spoofed alert must omit dm_id and next_command: {spoofed_j}"
    );

    // 3. Explicit `--lane dm` parity (plain text + `--json`).
    let lane_dm_json_out = run_hgy(
        &dir,
        &server_url,
        &ks_path,
        &pass_file,
        &["--json", "inbox", "--lane", "dm"],
    )
    .await?;
    assert_eq!(lane_dm_json_out.status.code(), Some(0));
    let lane_dm_items: Vec<Value> = serde_json::from_slice(&lane_dm_json_out.stdout)?;
    assert_eq!(
        find_json_item(&lane_dm_items, &evt_mls_dm)["next_command"].as_str(),
        Some(format!("{expected_prefix} dm read {dm_active_id}").as_str())
    );
    assert_eq!(
        find_json_item(&lane_dm_items, &evt_dm_request)["next_command"].as_str(),
        Some(format!("{expected_prefix} dm read {dm_request_id}").as_str())
    );
    assert_eq!(
        find_json_item(&lane_dm_items, &evt_dm_accepted)["next_command"].as_str(),
        Some(format!("{expected_prefix} dm read {dm_accepted_id}").as_str())
    );

    // 4. Every `/v1/dms` lookup used `view=active&limit=200`.
    let mut targets = Vec::new();
    while let Ok(t) = seen_dm_list_rx.try_recv() {
        targets.push(t);
    }
    assert!(
        !targets.is_empty() && targets.iter().all(|t| t == "/v1/dms?view=active&limit=200"),
        "expected every /v1/dms lookup to query active DMs only, got: {targets:?}"
    );

    let _ = stop_tx.send(()).await;
    while srv_tasks.join_next().await.is_some() {}
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}
