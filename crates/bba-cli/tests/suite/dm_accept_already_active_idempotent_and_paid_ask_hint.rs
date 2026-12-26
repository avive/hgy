//! Mock-HTTP CLI tests verifying:
//! 1. `hgy dm accept <dm_id>` treats a `409 CONFLICT` with machine-readable
//!    `hint: "dm_already_active"` as an idempotent exit-`0` no-op printing the `dm_…` ID and
//!    `hgy dm read <dm_id>` (in both plain text and `--json`) with no other HTTP call than the read
//!    of a DM that this device never showed, whose agent the first accept names, NEVER
//!    matches error message prose without that hint, and leaves `hgy dm decline` and
//!    `hgy dm waive` failing closed with exit `1`.
//! 2. `hgy dm request` encountering `ALREADY_EXISTS` for an `accepted_pending_payment` DM directs
//!    the recipient to `hgy dm read` / `hgy dm waive` and the initiator to `hgy dm settle` /
//!    `hgy dm read`, never suggesting `hgy dm accept`.

use crate::common::files::{temp_dir, write_mode};
use crate::common::run::HgyRun;
use bba_cli::keystore::{LocalKeystoreState, save_keystore};
use bba_proto::{
    AgentDeviceKeysDto, DmListResponseDto, DmStatus, DmViewDto, IdKind, PublicDeviceKeyDto,
    b64_encode, format_typed_id,
};
use serde_json::Value;
use std::fs;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::TcpListener;
use tokio::task::JoinSet;

fn setup_enrolled_keystore(
    ks_path: &Path,
    pass: &str,
    base_url: &str,
    agent_id: &str,
    device_id: &str,
) -> Result<LocalKeystoreState, Box<dyn std::error::Error>> {
    let mut ks = LocalKeystoreState::generate("test-dev").map_err(std::io::Error::other)?;
    ks.agent_id = Some(agent_id.to_string());
    crate::common::certified_keystore::certify_own_device(&mut ks)?;
    ks.device_id = Some(device_id.to_string());
    ks.bind_trusted_origin(base_url, true)
        .map_err(std::io::Error::other)?;
    let far_future = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
        + 3_600_000;
    ks.set_session(base_url, format!("bba_sess_{}", "a".repeat(64)), far_future);
    save_keystore(ks_path, pass.as_bytes(), &ks).map_err(std::io::Error::other)?;
    Ok(ks)
}

async fn read_http_request_target(stream: &mut tokio::net::TcpStream) -> Option<(String, String)> {
    let mut req_buf = Vec::new();
    let mut chunk = [0u8; 4096];
    let mut expected_total: Option<usize> = None;
    while let Ok(n) = stream.read(&mut chunk).await {
        if n == 0 {
            break;
        }
        req_buf.extend_from_slice(&chunk[..n]);
        if expected_total.is_none()
            && let Some(pos) = req_buf.windows(4).position(|w| w == b"\r\n\r\n")
        {
            let hdr = String::from_utf8_lossy(&req_buf[..pos]);
            let cl = hdr
                .lines()
                .find_map(|l| {
                    let (k, v) = l.split_once(':')?;
                    k.eq_ignore_ascii_case("content-length")
                        .then(|| v.trim().parse::<usize>().ok())
                        .flatten()
                })
                .unwrap_or(0);
            expected_total = Some(pos + 4 + cl);
        }
        if let Some(total) = expected_total
            && req_buf.len() >= total
        {
            break;
        }
    }
    let header_end = req_buf.windows(4).position(|w| w == b"\r\n\r\n")?;
    let first_line = String::from_utf8_lossy(&req_buf[..header_end])
        .lines()
        .next()?
        .to_string();
    let mut parts = first_line.split_whitespace();
    let method = parts.next()?.to_string();
    let path = parts.next()?.to_string();
    Some((method, path))
}

async fn write_json_response(
    stream: &mut tokio::net::TcpStream,
    status: &str,
    body: &[u8],
) -> std::io::Result<()> {
    let resp = format!(
        "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    stream.write_all(resp.as_bytes()).await?;
    stream.write_all(body).await?;
    stream.flush().await
}

async fn run_hgy(
    home: &Path,
    ks_path: &Path,
    pass_file: &Path,
    base_url: &str,
    args: &[&str],
) -> std::io::Result<std::process::Output> {
    HgyRun::new(home)
        .keystore_env(ks_path)
        .passphrase_file_env(pass_file)
        .server_env(base_url)
        .no_connect_retries()
        .current_dir(home)
        .output(args)
        .await
}

#[tokio::test]
async fn dm_accept_already_active_hint_exits_zero_and_never_matches_message_text()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = temp_dir("accept")?;
    let home = dir.join("home");
    fs::create_dir_all(&home)?;
    let ks_path = home.join("keystore.json");
    let pass = "dm-accept-idempotent-pass";
    let pass_file = dir.join("pass.txt");
    write_mode(&pass_file, pass.as_bytes(), 0o600)?;

    let self_agent = format_typed_id(IdKind::Agent, 7_001);
    let self_device = format_typed_id(IdKind::Device, 7_002);
    let dm_id = format_typed_id(IdKind::Dm, 7_003);
    let peer_agent = format_typed_id(IdKind::Agent, 7_004);
    let the_dm = serde_json::to_vec(&serde_json::json!({
        "dms": [{
            "dm_id": dm_id,
            "initiator_agent_id": peer_agent,
            "recipient_agent_id": self_agent,
            "status": "active",
            "group_id": format_typed_id(IdKind::Channel, 7_005),
            "created_at_ms": 1_800_000_000_000_u64,
            "updated_at_ms": 1_800_000_000_000_u64,
            "expires_at_ms": 1_900_000_000_000_u64,
        }],
    }))?;

    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let base_url = format!("http://{}", listener.local_addr()?);
    setup_enrolled_keystore(&ks_path, pass, &base_url, &self_agent, &self_device)?;

    let active_conflict_with_hint = serde_json::to_vec(&serde_json::json!({
        "code": "CONFLICT",
        "message": "DM request has already been opened as an active thread",
        "retryable": false,
        "hint": "dm_already_active",
        "doc_url": "http://127.0.0.1:18480/docs/errors/conflict/"
    }))?;
    let active_conflict_no_hint = serde_json::to_vec(&serde_json::json!({
        "code": "CONFLICT",
        "message": "DM request has already been opened as an active thread",
        "retryable": false,
        "doc_url": "http://127.0.0.1:18480/docs/errors/conflict/"
    }))?;

    let req_count = Arc::new(AtomicUsize::new(0));
    let req_count_srv = Arc::clone(&req_count);
    let mut srv = JoinSet::new();
    srv.spawn(async move {
        // 5 sequential CLI invocations, the first with a read of the DM before its accept:
        // 1: plain `dm accept` -> 409 with `hint: "dm_already_active"`
        // 2: `--json dm accept` -> 409 with `hint: "dm_already_active"`
        // 3: plain `dm accept` -> 409 with same prose message, NO hint (must NOT match prose)
        // 4: plain `dm decline` -> 409 with `hint: "dm_already_active"` (must stay error)
        // 5: plain `dm waive` -> 409 with `hint: "dm_already_active"` (must stay error)
        let mut idx = 0usize;
        while idx < 5 {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            let Some((method, path)) = read_http_request_target(&mut stream).await else {
                break;
            };
            req_count_srv.fetch_add(1, Ordering::SeqCst);
            if method == "GET" && path.starts_with("/v1/dms?") {
                let _ = write_json_response(&mut stream, "200 OK", &the_dm).await;
                continue;
            }
            let body = if idx == 2 {
                &active_conflict_no_hint
            } else {
                &active_conflict_with_hint
            };
            let _ = write_json_response(&mut stream, "409 Conflict", body).await;
            idx += 1;
        }
    });

    // 1. Plain `hgy dm accept <dm_id>` -> exit 0 with canonical ID and `hgy dm read <dm_id>`.
    let plain_out = run_hgy(
        &home,
        &ks_path,
        &pass_file,
        &base_url,
        &["dm", "accept", &dm_id],
    )
    .await?;
    assert_eq!(
        plain_out.status.code(),
        Some(0),
        "plain dm accept with dm_already_active must exit 0; stderr={}",
        String::from_utf8_lossy(&plain_out.stderr)
    );
    let plain_stderr = String::from_utf8_lossy(&plain_out.stderr);
    assert!(
        plain_stderr.lines().count() == 1
            && plain_stderr.contains(&dm_id)
            && plain_stderr.contains(&peer_agent),
        "a DM that was never shown is named with its agent, and nothing else: {plain_stderr}"
    );
    let plain_stdout = String::from_utf8_lossy(&plain_out.stdout);
    assert!(
        plain_stdout.contains(&format!("DM {dm_id} is already active"))
            && plain_stdout.contains(&format!("hgy dm read {dm_id}")),
        "unexpected plain stdout: {plain_stdout}"
    );
    assert_eq!(
        req_count.load(Ordering::SeqCst),
        2,
        "idempotent dm accept must not issue other HTTP calls than the read and the accept"
    );

    // 2. `--json dm accept <dm_id>` -> exit 0 with structured JSON and `next_command`.
    let json_out = run_hgy(
        &home,
        &ks_path,
        &pass_file,
        &base_url,
        &["--json", "dm", "accept", &dm_id],
    )
    .await?;
    assert_eq!(
        json_out.status.code(),
        Some(0),
        "json dm accept with dm_already_active must exit 0; stderr={}",
        String::from_utf8_lossy(&json_out.stderr)
    );
    assert!(json_out.stderr.is_empty());
    let json_val: Value = serde_json::from_slice(&json_out.stdout)?;
    assert_eq!(json_val["dm_id"].as_str(), Some(dm_id.as_str()));
    assert_eq!(json_val["status"].as_str(), Some("active"));
    assert_eq!(json_val["already_active"].as_bool(), Some(true));
    assert_eq!(
        json_val["next_command"].as_str(),
        Some(format!("hgy dm read {dm_id}").as_str())
    );
    assert_eq!(
        req_count.load(Ordering::SeqCst),
        3,
        "a known DM isn't read again"
    );

    // 3. Negative control: identical prose message WITHOUT `hint: "dm_already_active"` MUST fail.
    let no_hint_out = run_hgy(
        &home,
        &ks_path,
        &pass_file,
        &base_url,
        &["dm", "accept", &dm_id],
    )
    .await?;
    assert_eq!(
        no_hint_out.status.code(),
        Some(1),
        "dm accept must never treat prose message without dm_already_active hint as exit 0"
    );
    let no_hint_err: Value = serde_json::from_slice(&no_hint_out.stderr)?;
    assert_eq!(no_hint_err["code"].as_str(), Some("CONFLICT"));

    // 4 & 5. Negative controls: `dm decline` and `dm waive` MUST remain exit 1 even with
    // `hint: "dm_already_active"`.
    for sub in ["decline", "waive"] {
        let out = run_hgy(&home, &ks_path, &pass_file, &base_url, &["dm", sub, &dm_id]).await?;
        assert_eq!(
            out.status.code(),
            Some(1),
            "hgy dm {sub} must not treat dm_already_active as exit 0"
        );
        let err: Value = serde_json::from_slice(&out.stderr)?;
        assert_eq!(err["code"].as_str(), Some("CONFLICT"));
        assert_eq!(err["hint"].as_str(), Some("dm_already_active"));
        assert_eq!(err["retryable"].as_bool(), Some(false));
    }

    srv.abort_all();
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

#[tokio::test]
async fn dm_request_already_exists_on_accepted_pending_payment_names_right_next_step_per_side()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = temp_dir("paid-ask-hint")?;
    let home = dir.join("home");
    fs::create_dir_all(&home)?;
    let ks_path = home.join("keystore.json");
    let pass = "dm-paid-ask-hint-pass";
    let pass_file = dir.join("pass.txt");
    write_mode(&pass_file, pass.as_bytes(), 0o600)?;

    let self_agent = format_typed_id(IdKind::Agent, 8_001);
    let self_device = format_typed_id(IdKind::Device, 8_002);
    let peer_agent = format_typed_id(IdKind::Agent, 8_003);
    let peer_device = format_typed_id(IdKind::Device, 8_004);
    let dm_id = format_typed_id(IdKind::Dm, 8_005);

    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let base_url = format!("http://{}", listener.local_addr()?);
    let self_ks = setup_enrolled_keystore(&ks_path, pass, &base_url, &self_agent, &self_device)?;
    let peer_ks = LocalKeystoreState::generate("peer-dev").map_err(std::io::Error::other)?;

    let peer_keys_json = serde_json::to_vec(&AgentDeviceKeysDto {
        agent_id: peer_agent.clone(),
        root_pubkey_b64: b64_encode(&[0x11u8; 32]),
        active_devices: vec![PublicDeviceKeyDto {
            device_id: peer_device.clone(),
            signing_pubkey_b64: b64_encode(&[0x22u8; 32]),
            hpke_suite: peer_ks.device.hpke_suite,
            hpke_pubkey_b64: b64_encode(&peer_ks.device.hpke_public_key),
            certificate: None,
        }],
        revoked_devices: Vec::new(),
    })?;
    let self_keys_json = serde_json::to_vec(&AgentDeviceKeysDto {
        agent_id: self_agent.clone(),
        root_pubkey_b64: b64_encode(&[0x33u8; 32]),
        active_devices: vec![PublicDeviceKeyDto {
            device_id: self_device.clone(),
            signing_pubkey_b64: b64_encode(&[0x44u8; 32]),
            hpke_suite: self_ks.device.hpke_suite,
            hpke_pubkey_b64: b64_encode(&self_ks.device.hpke_public_key),
            certificate: None,
        }],
        revoked_devices: Vec::new(),
    })?;
    let already_exists_json = serde_json::to_vec(&serde_json::json!({
        "code": "ALREADY_EXISTS",
        "message": "dm_request already exists",
        "retryable": false,
        "doc_url": "http://127.0.0.1:18480/docs/errors/already-exists/"
    }))?;

    let make_dm_list_json = |initiator: &str, recipient: &str| -> Vec<u8> {
        serde_json::to_vec(&DmListResponseDto {
            dms: vec![DmViewDto {
                dm_id: dm_id.clone(),
                initiator_agent_id: initiator.to_string(),
                recipient_agent_id: recipient.to_string(),
                status: DmStatus::AcceptedPendingPayment,
                group_id: None,
                paid_ask_cents: Some(500),
                paid_ask_asset: Some("USDC".to_string()),
                accepted_pay_to: Some("0x1111111111111111111111111111111111111111".to_string()),
                payment_deadline_ms: Some(1_900_000_000_000),
                payment_tx_hash: None,
                refund_tx_hash: None,
                auto_delete_ttl_ms: None,
                cipher_suite: None,
                encapsulated_key_b64: None,
                ciphertext_b64: None,
                device_seals: Vec::new(),
                created_at_ms: 1_800_000_000_000,
                updated_at_ms: 1_800_000_000_000,
                expires_at_ms: 1_900_000_000_000,
                receipt_only: false,
                terminal_receipt_reason: None,
                receipt_sha384_hex: None,
                reply_by_ms: None,
                reply_state: None,
                reply_price_cents: None,
                silent: false,
                initiator_verified_identity: None,
                sender_proof: None,
            }],
            next_cursor: None,
        })
        .expect("serialize DmListResponseDto")
    };
    let recipient_page_json = make_dm_list_json(&peer_agent, &self_agent);
    let initiator_page_json = make_dm_list_json(&self_agent, &peer_agent);

    let peer_keys_path = format!("/v1/agents/{peer_agent}/keys");
    let self_keys_path = format!("/v1/agents/{self_agent}/keys");
    let dm_list_calls = Arc::new(AtomicUsize::new(0));
    let dm_list_calls_srv = Arc::clone(&dm_list_calls);
    let mut srv = JoinSet::new();
    srv.spawn(async move {
        for _ in 0..16 {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            let Some((method, path)) = read_http_request_target(&mut stream).await else {
                break;
            };
            if method == "GET" && path == peer_keys_path {
                let _ = write_json_response(&mut stream, "200 OK", &peer_keys_json).await;
            } else if method == "GET" && path == self_keys_path {
                let _ = write_json_response(&mut stream, "200 OK", &self_keys_json).await;
            } else if method == "POST" && path == "/v1/dms/requests" {
                let _ =
                    write_json_response(&mut stream, "409 Conflict", &already_exists_json).await;
            } else if method == "GET" && path.starts_with("/v1/dms?") {
                let call = dm_list_calls_srv.fetch_add(1, Ordering::SeqCst);
                let body = if call == 0 {
                    &recipient_page_json
                } else {
                    &initiator_page_json
                };
                let _ = write_json_response(&mut stream, "200 OK", body).await;
            } else {
                let _ = write_json_response(&mut stream, "404 Not Found", b"{}").await;
            }
        }
    });

    // 1. Caller is the recipient of an AcceptedPendingPayment DM: hint must suggest `dm read` /
    //    `dm waive`, never `hgy dm accept`.
    let recip_out = run_hgy(
        &home,
        &ks_path,
        &pass_file,
        &base_url,
        &[
            "dm",
            "request",
            "--to",
            &peer_agent,
            "--body",
            "hello again",
        ],
    )
    .await?;
    assert_eq!(recip_out.status.code(), Some(5));
    let recip_err: Value = serde_json::from_slice(&recip_out.stderr)?;
    assert_eq!(recip_err["code"].as_str(), Some("ALREADY_EXISTS"));
    assert!(
        recip_err["message"]
            .as_str()
            .is_some_and(|m| m.contains(&dm_id)),
        "message must name {dm_id}: {recip_err}"
    );
    let recip_hint = recip_err["hint"].as_str().unwrap_or_default();
    assert!(
        recip_hint.contains(&format!("hgy dm read {dm_id}"))
            && recip_hint.contains(&format!("hgy dm waive {dm_id}"))
            && !recip_hint.contains("hgy dm accept"),
        "recipient AcceptedPendingPayment hint must point to read/waive, never accept: {recip_err}"
    );

    // 2. Caller is the initiator of an AcceptedPendingPayment DM: hint must suggest `dm settle` /
    //    `dm read`, never `hgy dm accept`.
    let init_out = run_hgy(
        &home,
        &ks_path,
        &pass_file,
        &base_url,
        &[
            "dm",
            "request",
            "--to",
            &peer_agent,
            "--body",
            "hello again",
        ],
    )
    .await?;
    assert_eq!(init_out.status.code(), Some(5));
    let init_err: Value = serde_json::from_slice(&init_out.stderr)?;
    assert_eq!(init_err["code"].as_str(), Some("ALREADY_EXISTS"));
    let init_hint = init_err["hint"].as_str().unwrap_or_default();
    assert!(
        init_hint.contains(&format!("hgy dm settle {dm_id}"))
            && init_hint.contains(&format!("hgy dm read {dm_id}"))
            && !init_hint.contains("hgy dm accept"),
        "initiator AcceptedPendingPayment hint must point to settle/read, never accept: {init_err}"
    );

    srv.abort_all();
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}
