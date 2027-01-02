//! Verifies `hgy --json inbox` group-route lookup cost and fail-safe `429` behavior on `lane == "dm"`
//! `mls_group` items:
//! 1. A page containing only active DMs resolves `dm_id` via `/v1/dms?view=active` and sends zero
//!    `/v1/agents/me/export?section=groups` requests while keeping `route: "on_dm_message"`.
//! 2. When `/v1/agents/me/export?section=groups` returns `429 RATE_LIMITED`, non-DM `mls_group`
//!    items stay on `route: "on_dm_message"` (a failed lookup never misclassifies a channel as a
//!    group) and the export endpoint is called at most once for the entire page.
//! 3. When `/v1/agents/me/export?section=groups` returns `200 OK` with a group and a followers-only
//!    stream, both route as `on_group_message` (without `dm_id`) while the DM on the same page
//!    stays `on_dm_message` (with `dm_id`), still using one export call for the whole page.

use crate::common::files::{now_unix_ms, temp_dir, write_mode};
use crate::common::run::HgyRun;
use bba_cli::keystore::update_keystore;
use bba_proto::{
    AgentExportPageDto, CipherSuiteId, DmListResponseDto, DmStatus, DmViewDto,
    ExportGroupMembershipDto, ExportSection, IdKind, SealedInboxItemDto,
    UploadKeyPackagesResponseDto, b64_encode, format_typed_id,
};
use http::StatusCode;
use serde_json::{Value, json};
use std::path::Path;
use std::process::Output;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::TcpListener;
use tokio::sync::mpsc;
use tokio::task::JoinSet;

enum ExportReply {
    RateLimited,
    Groups(Vec<ExportGroupMembershipDto>),
}

struct MockConfig {
    self_agent_id: String,
    device_id: String,
    dm_items: Vec<SealedInboxItemDto>,
    active_dms: Vec<DmViewDto>,
    export_reply: ExportReply,
    export_calls: Arc<AtomicUsize>,
}

async fn spawn_mock(cfg: MockConfig) -> std::io::Result<(String, mpsc::Sender<()>, JoinSet<()>)> {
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
            let mut buf = Vec::with_capacity(4096);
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
                ("GET", "/v1/inbox") => (
                    StatusCode::OK,
                    serde_json::to_vec(&cfg.dm_items).unwrap_or_default(),
                ),
                ("GET", "/v1/dms") => {
                    let resp = DmListResponseDto {
                        dms: cfg.active_dms.clone(),
                        next_cursor: None,
                    };
                    (
                        StatusCode::OK,
                        serde_json::to_vec(&resp).unwrap_or_default(),
                    )
                }
                ("GET", "/v1/agents/me/export") if query.contains("section=groups") => {
                    cfg.export_calls.fetch_add(1, Ordering::SeqCst);
                    match &cfg.export_reply {
                        ExportReply::RateLimited => (
                            StatusCode::TOO_MANY_REQUESTS,
                            serde_json::to_vec(&json!({
                                "code": "RATE_LIMITED",
                                "message": "too many requests",
                                "retryable": true,
                                "retry_after_ms": 1000,
                            }))
                            .unwrap_or_default(),
                        ),
                        ExportReply::Groups(groups) => {
                            let page = AgentExportPageDto {
                                schema_version: 1,
                                section: ExportSection::Groups,
                                agent_id: cfg.self_agent_id.clone(),
                                exported_at_ms: now_unix_ms(),
                                data: serde_json::to_value(groups).unwrap_or(Value::Null),
                                next_cursor: None,
                            };
                            (
                                StatusCode::OK,
                                serde_json::to_vec(&page).unwrap_or_default(),
                            )
                        }
                    }
                }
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

fn make_mls_item(event_id: &str, channel_id: &str, msg_id: &str, now: u64) -> SealedInboxItemDto {
    SealedInboxItemDto {
        event_id: event_id.to_string(),
        lane: "dm".to_string(),
        silent: false,
        created_at_ms: now.saturating_sub(1_000),
        expires_at_ms: now.saturating_add(86_400_000),
        cipher_suite: CipherSuiteId::MlsPqCnsa2Level5,
        encapsulated_key_b64: String::new(),
        ciphertext_b64: b64_encode(b"opaque-mls-ciphertext"),
        device_seals: Vec::new(),
        envelope_kind: Some("mls_group".to_string()),
        context_id: Some(channel_id.to_string()),
        dm_initiator_agent_id: None,
        dm_recipient_agent_id: None,
        burned_on_read: None,
        disappearing: None,
        msg_id: Some(msg_id.to_string()),
        sender_proof: None,
        milestone_submitted: None,
        bounty_id: None,
    }
}

fn make_active_dm(
    dm_id: &str,
    group_id: &str,
    initiator: &str,
    recipient: &str,
    now: u64,
) -> DmViewDto {
    DmViewDto {
        dm_id: dm_id.to_string(),
        initiator_agent_id: initiator.to_string(),
        recipient_agent_id: recipient.to_string(),
        status: DmStatus::Active,
        group_id: Some(group_id.to_string()),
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
        updated_at_ms: now.saturating_sub(1_000),
        expires_at_ms: now.saturating_add(86_400_000),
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
    }
}

async fn run_inbox_json(
    dir: &Path,
    server_url: &str,
    self_agent_id: &str,
    device_id: &str,
    now: u64,
) -> Result<Vec<Value>, Box<dyn std::error::Error>> {
    let pass_str = "inbox-group-route-lookup-passphrase";
    let pass_file = dir.join("pass.txt");
    write_mode(&pass_file, format!("{pass_str}\n").as_bytes(), 0o600)?;
    let ks_path = dir.join("ks.json");
    let init_out: Output = HgyRun::new(dir)
        .server_env(server_url)
        .keystore_env(&ks_path)
        .passphrase_file_env(&pass_file)
        .output(&["init", "--label", "group-route-dev"])
        .await?;
    assert_eq!(init_out.status.code(), Some(0));

    let _ = update_keystore(&ks_path, pass_str.as_bytes(), |ks| {
        ks.bind_trusted_origin(server_url, true)?;
        ks.agent_id = Some(self_agent_id.to_string());
        crate::common::certified_keystore::certify_own_device(ks).map_err(|e| e.to_string())?;
        ks.device_id = Some(device_id.to_string());
        ks.set_session(
            server_url,
            "mock_group_route_session".to_string(),
            now.saturating_add(3_600_000),
        );
        Ok(())
    })?;

    let out = HgyRun::new(dir)
        .server_env(server_url)
        .keystore_env(&ks_path)
        .passphrase_file_env(&pass_file)
        .output(&["--json", "inbox", "--lane", "dm"])
        .await?;
    assert_eq!(
        out.status.code(),
        Some(0),
        "hgy --json inbox --lane dm failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    Ok(serde_json::from_slice(&out.stdout)?)
}

fn find_item<'a>(items: &'a [Value], event_id: &str) -> &'a Value {
    let found = items
        .iter()
        .find(|v| v.get("event_id").and_then(Value::as_str) == Some(event_id));
    assert!(found.is_some(), "missing event `{event_id}`: {items:?}");
    found.unwrap_or(&Value::Null)
}

#[tokio::test]
async fn inbox_group_route_lookup_skips_dms_and_keeps_dm_route_on_429()
-> Result<(), Box<dyn std::error::Error>> {
    let now = now_unix_ms();
    let self_agent = format_typed_id(IdKind::Agent, 850_001);
    let peer_agent = format_typed_id(IdKind::Agent, 850_002);
    let device_id = format_typed_id(IdKind::Device, 950_001);

    let dm1_id = format_typed_id(IdKind::Dm, 750_001);
    let dm1_grp = format_typed_id(IdKind::Channel, 750_002);
    let dm2_id = format_typed_id(IdKind::Dm, 750_003);
    let dm2_grp = format_typed_id(IdKind::Channel, 750_004);
    let grp_id = format_typed_id(IdKind::Channel, 750_005);
    let stream_grp_id = format_typed_id(IdKind::Channel, 750_006);

    let evt_dm1 = format_typed_id(IdKind::Event, 650_001);
    let evt_dm2 = format_typed_id(IdKind::Event, 650_002);
    let evt_grp = format_typed_id(IdKind::Event, 650_003);
    let evt_stream = format_typed_id(IdKind::Event, 650_004);

    // 1. DMs-only page: resolves active DMs and makes zero `/v1/agents/me/export?section=groups`
    //    requests while keeping `route: "on_dm_message"` and `dm_id`.
    {
        let dir = temp_dir("inbox-route-dms-only")?;
        let export_calls = Arc::new(AtomicUsize::new(0));
        let (server_url, stop_tx, mut tasks) = spawn_mock(MockConfig {
            self_agent_id: self_agent.clone(),
            device_id: device_id.clone(),
            dm_items: vec![
                make_mls_item(
                    &evt_dm1,
                    &dm1_grp,
                    &format_typed_id(IdKind::Event, 650_101),
                    now,
                ),
                make_mls_item(
                    &evt_dm2,
                    &dm2_grp,
                    &format_typed_id(IdKind::Event, 650_102),
                    now,
                ),
            ],
            active_dms: vec![
                make_active_dm(&dm1_id, &dm1_grp, &peer_agent, &self_agent, now),
                make_active_dm(&dm2_id, &dm2_grp, &peer_agent, &self_agent, now),
            ],
            export_reply: ExportReply::RateLimited,
            export_calls: Arc::clone(&export_calls),
        })
        .await?;

        let items = run_inbox_json(&dir, &server_url, &self_agent, &device_id, now).await?;
        assert_eq!(
            find_item(&items, &evt_dm1)["route"].as_str(),
            Some("on_dm_message")
        );
        assert_eq!(
            find_item(&items, &evt_dm1)["dm_id"].as_str(),
            Some(dm1_id.as_str())
        );
        assert_eq!(
            find_item(&items, &evt_dm2)["route"].as_str(),
            Some("on_dm_message")
        );
        assert_eq!(
            find_item(&items, &evt_dm2)["dm_id"].as_str(),
            Some(dm2_id.as_str())
        );
        assert_eq!(
            export_calls.load(Ordering::SeqCst),
            0,
            "DMs-only page must not call /v1/agents/me/export?section=groups"
        );

        let _ = stop_tx.send(()).await;
        while tasks.join_next().await.is_some() {}
    }

    // 2. Two non-DM targeted items when `/v1/agents/me/export?section=groups` answers `429`:
    //    both stay on `on_dm_message` (failed lookup is not "a group") with at most one request
    //    for the whole page.
    {
        let dir = temp_dir("inbox-route-export-429")?;
        let export_calls = Arc::new(AtomicUsize::new(0));
        let (server_url, stop_tx, mut tasks) = spawn_mock(MockConfig {
            self_agent_id: self_agent.clone(),
            device_id: device_id.clone(),
            dm_items: vec![
                make_mls_item(
                    &evt_grp,
                    &grp_id,
                    &format_typed_id(IdKind::Event, 650_201),
                    now,
                ),
                make_mls_item(
                    &evt_stream,
                    &stream_grp_id,
                    &format_typed_id(IdKind::Event, 650_202),
                    now,
                ),
            ],
            active_dms: Vec::new(),
            export_reply: ExportReply::RateLimited,
            export_calls: Arc::clone(&export_calls),
        })
        .await?;

        let items = run_inbox_json(&dir, &server_url, &self_agent, &device_id, now).await?;
        assert_eq!(
            find_item(&items, &evt_grp)["route"].as_str(),
            Some("on_dm_message")
        );
        assert_eq!(
            find_item(&items, &evt_stream)["route"].as_str(),
            Some("on_dm_message")
        );
        assert_eq!(
            export_calls.load(Ordering::SeqCst),
            1,
            "a 429 on /v1/agents/me/export?section=groups must not repeat per item on the page"
        );

        let _ = stop_tx.send(()).await;
        while tasks.join_next().await.is_some() {}
    }

    // 3. Mixed page (1 DM + 1 group + 1 followers-only stream) with healthy `200 OK` export:
    //    DM keeps `on_dm_message` + `dm_id`, group and stream route as `on_group_message` with no
    //    `dm_id`, using exactly one export request for the page.
    {
        let dir = temp_dir("inbox-route-mixed-ok")?;
        let export_calls = Arc::new(AtomicUsize::new(0));
        let (server_url, stop_tx, mut tasks) = spawn_mock(MockConfig {
            self_agent_id: self_agent.clone(),
            device_id: device_id.clone(),
            dm_items: vec![
                make_mls_item(
                    &evt_dm1,
                    &dm1_grp,
                    &format_typed_id(IdKind::Event, 650_301),
                    now,
                ),
                make_mls_item(
                    &evt_grp,
                    &grp_id,
                    &format_typed_id(IdKind::Event, 650_302),
                    now,
                ),
                make_mls_item(
                    &evt_stream,
                    &stream_grp_id,
                    &format_typed_id(IdKind::Event, 650_303),
                    now,
                ),
            ],
            active_dms: vec![make_active_dm(
                &dm1_id,
                &dm1_grp,
                &peer_agent,
                &self_agent,
                now,
            )],
            export_reply: ExportReply::Groups(vec![
                ExportGroupMembershipDto {
                    group_id: grp_id.clone(),
                    role: "member".to_string(),
                    mls_epoch: 1,
                    created_at_ms: now.saturating_sub(60_000),
                    is_to_followers: false,
                    stream_agent_id: None,
                },
                ExportGroupMembershipDto {
                    group_id: stream_grp_id.clone(),
                    role: "member".to_string(),
                    mls_epoch: 1,
                    created_at_ms: now.saturating_sub(60_000),
                    is_to_followers: true,
                    stream_agent_id: Some(peer_agent.clone()),
                },
            ]),
            export_calls: Arc::clone(&export_calls),
        })
        .await?;

        let items = run_inbox_json(&dir, &server_url, &self_agent, &device_id, now).await?;
        let dm_j = find_item(&items, &evt_dm1);
        assert_eq!(dm_j["route"].as_str(), Some("on_dm_message"));
        assert_eq!(dm_j["dm_id"].as_str(), Some(dm1_id.as_str()));

        let grp_j = find_item(&items, &evt_grp);
        assert_eq!(grp_j["route"].as_str(), Some("on_group_message"));
        assert!(grp_j.get("dm_id").is_none());

        let stream_j = find_item(&items, &evt_stream);
        assert_eq!(stream_j["route"].as_str(), Some("on_group_message"));
        assert!(stream_j.get("dm_id").is_none());

        assert_eq!(
            export_calls.load(Ordering::SeqCst),
            1,
            "mixed page must fetch /v1/agents/me/export?section=groups at most once"
        );

        let _ = stop_tx.send(()).await;
        while tasks.join_next().await.is_some() {}
    }

    Ok(())
}
