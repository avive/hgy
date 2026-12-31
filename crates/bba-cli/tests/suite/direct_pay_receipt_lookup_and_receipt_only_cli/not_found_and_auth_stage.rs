use super::{
    make_proof_json, read_full_http_request, run_hgy, seed_saved_group_quote, temp_dir, write_mode,
};
use bba_cli::keystore::{LocalKeystoreState, save_keystore};
use bba_proto::{
    AccessPassDto, AccessPlaceKind, AuthChallengeResponseDto, GroupPayMode, IdKind,
    TerminalReceiptReason, b64_encode, format_typed_id,
};
use serde_json::Value;
use std::fs;
use std::sync::Arc;
use std::sync::atomic::{AtomicU8, Ordering};
use tokio::io::AsyncWriteExt as _;
use tokio::net::TcpListener;
use tokio::sync::mpsc;
use tokio::task::JoinSet;

/// `POST /v1/payments/direct/receipt-lookup` MUST treat strictly
/// a parsed structured API HTTP `404` with `code == NOT_FOUND` as a lookup miss that opens the
/// fresh-payment branch — refusing non-JSON proxy/CDN `404` HTML pages and mismatched `503`
/// responses carrying `code == NOT_FOUND` without issuing `/access/pay` or MLS calls.
#[tokio::test]
async fn receipt_lookup_requires_parsed_api_404_not_found_before_fresh_payment()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = temp_dir("m5-lookup-404")?;
    let pass = b"m5-pass-1234";
    let pass_file = dir.join("pass");
    write_mode(&pass_file, pass, 0o600)?;

    let ledger_path = dir.join("spend-ledger.json");
    let hooks_path = dir.join("hooks.toml");
    write_mode(
        &hooks_path,
        format!(
            "[pre_pay]\nmax_single_tx_usdc_cents = 5000\nmax_monthly_usdc_cents = 50000\nspend_ledger_path = \"{}\"\n",
            ledger_path.display()
        )
        .as_bytes(),
        0o600,
    )?;

    let agent_id = format_typed_id(IdKind::Agent, 51_001);
    let device_id = format_typed_id(IdKind::Device, 51_002);
    let chn_a = format_typed_id(IdKind::Channel, 51_003);

    // 1 = non-JSON HTML 404, 2 = 503 with JSON NOT_FOUND, 3 = genuine parsed API 404 NOT_FOUND
    let mode = Arc::new(AtomicU8::new(1));
    let (req_tx, mut req_rx) = mpsc::unbounded_channel::<(String, String)>();

    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let server_url = format!("http://{addr}");

    let mut ks = LocalKeystoreState::generate("m5-dev").map_err(|e| e.to_string())?;
    ks.agent_id = Some(agent_id.clone());
    crate::common::certified_keystore::certify_own_device(&mut ks)?;
    ks.device_id = Some(device_id);
    ks.username = Some("m5_payer".to_string());
    let _ = ks.bind_trusted_origin(&server_url, true);
    ks.set_session(&server_url, "live-bearer".to_string(), u64::MAX / 2);
    let ks_path = dir.join("keystore.json");
    save_keystore(&ks_path, pass, &ks).map_err(|e| e.to_string())?;

    let mode_c = Arc::clone(&mode);
    let chn_a_c = chn_a.clone();
    let agent_id_c = agent_id.clone();
    let chn_a_statements_b64 = crate::common::owned_group::mock_open_group_statements_b64(
        &format_typed_id(IdKind::Agent, 51_099),
        &chn_a,
    );
    let mut srv_tasks = JoinSet::new();
    srv_tasks.spawn(async move {
        let mut conns = JoinSet::new();
        while let Ok((mut stream, _)) = listener.accept().await {
            let mode = Arc::clone(&mode_c);
            let req_tx = req_tx.clone();
            let chn_a = chn_a_c.clone();
            let agent_id = agent_id_c.clone();
            let chn_a_statements = chn_a_statements_b64.clone();
            conns.spawn(async move {
                let Some((method, path, _body)) = read_full_http_request(&mut stream).await else {
                    return;
                };
                let _ = req_tx.send((method.clone(), path.clone()));
                let m = mode.load(Ordering::SeqCst);
                let (status_line, content_type, resp_body) = match (method.as_str(), path.as_str()) {
                    ("POST", "/v1/payments/direct/receipt-lookup") => match m {
                        1 => (
                            "HTTP/1.1 404 Not Found",
                            "text/html",
                            "<html><body>404 Not Found from proxy</body></html>".to_string(),
                        ),
                        2 => (
                            "HTTP/1.1 503 Service Unavailable",
                            "application/json",
                            "{\"code\":\"NOT_FOUND\",\"message\":\"misconfigured gateway\",\"retryable\":true}".to_string(),
                        ),
                        _ => (
                            "HTTP/1.1 404 Not Found",
                            "application/json",
                            "{\"code\":\"NOT_FOUND\",\"message\":\"no prior receipt\",\"retryable\":false}".to_string(),
                        ),
                    },
                    ("GET", p) if p.contains("/mls/group-info") => (
                        "HTTP/1.1 402 Payment Required",
                        "application/json",
                        serde_json::json!({
                            "code": "PAYMENT_REQUIRED",
                            "message": "pay first",
                            "retryable": false,
                            "details": {
                                "statements_b64": chn_a_statements,
                            },
                        })
                        .to_string(),
                    ),
                    ("POST", p) if p.ends_with("/access/pay") => {
                        let dto = AccessPassDto {
                            kind: AccessPlaceKind::Group,
                            target_id: chn_a.clone(),
                            agent_id: agent_id.clone(),
                            recipient_agent_id: format_typed_id(IdKind::Agent, 51_099),
                            pay_to: "0x2222222222222222222222222222222222222222".to_string(),
                            mode: GroupPayMode::PayToJoin,
                            amount_cents: 500,
                            asset: "USDC-BASE".to_string(),
                            tx_hash: "0x55556666777788889999aaaabbbbcccc".to_string(),
                            paid_at_ms: 1_899_000_000_000,
                            expires_at_ms: None,
                            receipt_only: true,
                            terminal_receipt_reason: Some(TerminalReceiptReason::ChannelDeleted),
                            receipt_sha384_hex: Some("55".repeat(48)),
                        };
                        (
                            "HTTP/1.1 200 OK",
                            "application/json",
                            serde_json::to_string(&dto).unwrap_or_default(),
                        )
                    }
                    ("GET", p) if p.starts_with("/v1/groups/invites") => (
                        "HTTP/1.1 200 OK",
                        "application/json",
                        r#"{"invites":[]}"#.to_string(),
                    ),
                    _ => (
                        "HTTP/1.1 404 Not Found",
                        "application/json",
                        "{\"code\":\"NOT_FOUND\",\"message\":\"not found\",\"retryable\":false}".to_string(),
                    ),
                };
                let resp = format!(
                    "{status_line}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{resp_body}",
                    resp_body.len()
                );
                let _ = stream.write_all(resp.as_bytes()).await;
            });
        }
    });

    // 1. Non-JSON HTML 404 from proxy -> MUST NOT proceed to `/access/pay` or MLS.
    mode.store(1, Ordering::SeqCst);
    let proof1 = make_proof_json("0x51", "5000000");
    let out1 = run_hgy(
        &dir,
        &server_url,
        &ks_path,
        &pass_file,
        &hooks_path,
        &["group", "join", &chn_a, "--payment-proof", &proof1],
    )
    .await?;
    assert_eq!(out1.status.code(), Some(5));
    let mut reqs1 = Vec::new();
    while let Ok(r) = req_rx.try_recv() {
        reqs1.push(r);
    }
    assert_eq!(
        reqs1,
        vec![(
            "POST".to_string(),
            "/v1/payments/direct/receipt-lookup".to_string()
        )],
        "non-JSON 404 must stop after receipt-lookup without calling /access/pay"
    );

    // 2. Mismatched HTTP 503 with JSON `code: "NOT_FOUND"` -> MUST NOT proceed to `/access/pay`.
    mode.store(2, Ordering::SeqCst);
    let proof2 = make_proof_json("0x52", "5000000");
    let out2 = run_hgy(
        &dir,
        &server_url,
        &ks_path,
        &pass_file,
        &hooks_path,
        &["group", "join", &chn_a, "--payment-proof", &proof2],
    )
    .await?;
    assert_eq!(out2.status.code(), Some(5));
    let mut reqs2 = Vec::new();
    while let Ok(r) = req_rx.try_recv() {
        reqs2.push(r);
    }
    assert_eq!(
        reqs2,
        vec![(
            "POST".to_string(),
            "/v1/payments/direct/receipt-lookup".to_string()
        )],
        "mismatched 503/NOT_FOUND must stop after receipt-lookup without calling /access/pay"
    );

    // 3. Genuine parsed API HTTP 404 `NOT_FOUND` -> opens fresh-payment branch (`/access/pay` called once).
    mode.store(3, Ordering::SeqCst);
    seed_saved_group_quote(
        &ks_path,
        &server_url,
        &agent_id,
        &format_typed_id(IdKind::Agent, 51_099),
        &chn_a,
    )?;
    let proof3 = make_proof_json("0x53", "5000000");
    let out3 = run_hgy(
        &dir,
        &server_url,
        &ks_path,
        &pass_file,
        &hooks_path,
        &["group", "join", &chn_a, "--payment-proof", &proof3],
    )
    .await?;
    assert_eq!(out3.status.code(), Some(5));
    let err3: Value = serde_json::from_str(String::from_utf8_lossy(&out3.stderr).trim())?;
    assert_eq!(err3["receipt_only"], true);
    let mut reqs3 = Vec::new();
    while let Ok(r) = req_rx.try_recv() {
        reqs3.push(r);
    }
    assert_eq!(
        reqs3
            .iter()
            .filter(|(_, p)| p == "/v1/payments/direct/receipt-lookup")
            .count(),
        1
    );
    assert_eq!(
        reqs3
            .iter()
            .filter(|(_, p)| p.ends_with("/access/pay"))
            .count(),
        1,
        "genuine parsed API 404 NOT_FOUND must open the fresh-payment branch: {reqs3:?}"
    );

    srv_tasks.abort_all();
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

/// Structured `404 NOT_FOUND` responses returned by prerequisite or `401 SESSION_EXPIRED`-refresh
/// `/v1/auth/challenge` (for example a missing or revoked device) MUST NOT satisfy
/// `CliError::is_confirmed_api_not_found()`:
/// 1. Prerequisite auth `404 NOT_FOUND` before `POST /v1/payments/direct/receipt-lookup` stops
///    immediately without opening the fresh `/access/pay` branch.
/// 2. `401 SESSION_EXPIRED` on `receipt-lookup` followed by refresh `/v1/auth/challenge` `404
///    NOT_FOUND` stops immediately without opening `/access/pay`.
/// 3. `401 SESSION_EXPIRED` on `GET /v1/agents/{owner}/to-followers` after a confirmed
///    `receipt-lookup` followed by refresh `/v1/auth/challenge` `404 NOT_FOUND` preserves
///    `settled_access_pass` (`retry_without_proof`) instead of misclassifying the stream as
///    deleted, whereas a genuine target-endpoint `404 NOT_FOUND` on `/to-followers` classifies
///    the stream as deleted.
#[tokio::test]
async fn receipt_lookup_and_stream_resolve_ignore_auth_ceremony_404_not_found()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = temp_dir("m1-auth-stage-404")?;
    let pass = b"m1-auth-pass-1234";
    let pass_file = dir.join("pass");
    write_mode(&pass_file, pass, 0o600)?;

    let ledger_path = dir.join("spend-ledger.json");
    let hooks_path = dir.join("hooks.toml");
    write_mode(
        &hooks_path,
        format!(
            "[pre_pay]\nmax_single_tx_usdc_cents = 5000\nmax_monthly_usdc_cents = 50000\nspend_ledger_path = \"{}\"\n",
            ledger_path.display()
        )
        .as_bytes(),
        0o600,
    )?;

    let agent_id = format_typed_id(IdKind::Agent, 52_001);
    let device_id = format_typed_id(IdKind::Device, 52_002);
    let chn_a = format_typed_id(IdKind::Channel, 52_003);

    // 1 = auth challenge returns 404 NOT_FOUND;
    // 2 = receipt-lookup returns 401 SESSION_EXPIRED, refresh auth challenge returns 404 NOT_FOUND;
    // 3 = receipt-lookup returns 200 live pass, /to-followers returns 401 SESSION_EXPIRED, refresh
    //     auth challenge returns 404 NOT_FOUND;
    // 4 = receipt-lookup returns 200 live pass, /to-followers returns genuine 404 NOT_FOUND;
    // 5 = auth challenge returns 200 OK valid challenge, then /v1/auth/session returns 404 NOT_FOUND.
    let mode = Arc::new(AtomicU8::new(1));
    let (req_tx, mut req_rx) = mpsc::unbounded_channel::<(String, String)>();

    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let server_url = format!("http://{addr}");

    let mode_c = Arc::clone(&mode);
    let chn_a_c = chn_a.clone();
    let agent_id_c = agent_id.clone();
    let mut srv_tasks = JoinSet::new();
    srv_tasks.spawn(async move {
        let mut conns = JoinSet::new();
        while let Ok((mut stream, _)) = listener.accept().await {
            let mode = Arc::clone(&mode_c);
            let req_tx = req_tx.clone();
            let chn_a = chn_a_c.clone();
            let agent_id = agent_id_c.clone();
            conns.spawn(async move {
                let Some((method, path, _body)) = read_full_http_request(&mut stream).await else {
                    return;
                };
                let _ = req_tx.send((method.clone(), path.clone()));
                let m = mode.load(Ordering::SeqCst);
                let (status_line, resp_body) = match (method.as_str(), path.as_str()) {
                    ("POST", "/v1/auth/challenge") if m == 5 => {
                        let chal = AuthChallengeResponseDto {
                            challenge_id: "chl-session-404-test".to_string(),
                            agent_id: Some(agent_id.clone()),
                            challenge_b64: b64_encode(&[0x33u8; 32]),
                            expires_at_ms: 1_900_000_000_000,
                        };
                        (
                            "HTTP/1.1 200 OK",
                            serde_json::to_string(&chal).unwrap_or_default(),
                        )
                    }
                    ("POST", "/v1/auth/session") if m == 5 => (
                        "HTTP/1.1 404 Not Found",
                        "{\"code\":\"NOT_FOUND\",\"message\":\"device missing at session exchange\",\"retryable\":false}"
                            .to_string(),
                    ),
                    ("POST", "/v1/auth/challenge") => (
                        "HTTP/1.1 404 Not Found",
                        "{\"code\":\"NOT_FOUND\",\"message\":\"device not found\",\"retryable\":false}"
                            .to_string(),
                    ),
                    ("POST", "/v1/payments/direct/receipt-lookup") if m == 2 => (
                        "HTTP/1.1 401 Unauthorized",
                        "{\"code\":\"SESSION_EXPIRED\",\"message\":\"session expired\",\"retryable\":true}"
                            .to_string(),
                    ),
                    ("POST", "/v1/payments/direct/receipt-lookup") if m == 3 || m == 4 => {
                        let dto = AccessPassDto {
                            kind: AccessPlaceKind::Group,
                            target_id: chn_a.clone(),
                            agent_id: agent_id.clone(),
                            recipient_agent_id: format_typed_id(IdKind::Agent, 52_099),
                            pay_to: "0x2222222222222222222222222222222222222222".to_string(),
                            mode: GroupPayMode::PayToJoin,
                            amount_cents: 500,
                            asset: "USDC-BASE".to_string(),
                            tx_hash: "0xaa11bb22cc33dd44ee55ff6677889900".to_string(),
                            paid_at_ms: 1_899_000_000_000,
                            expires_at_ms: None,
                            receipt_only: false,
                            terminal_receipt_reason: None,
                            receipt_sha384_hex: None,
                        };
                        (
                            "HTTP/1.1 200 OK",
                            serde_json::to_string(&dto).unwrap_or_default(),
                        )
                    }
                    ("GET", p) if p.ends_with("/to-followers") && m == 3 => (
                        "HTTP/1.1 401 Unauthorized",
                        "{\"code\":\"SESSION_EXPIRED\",\"message\":\"session expired\",\"retryable\":true}"
                            .to_string(),
                    ),
                    ("GET", p) if p.ends_with("/to-followers") && m == 4 => (
                        "HTTP/1.1 404 Not Found",
                        "{\"code\":\"NOT_FOUND\",\"message\":\"stream not found\",\"retryable\":false}"
                            .to_string(),
                    ),
                    _ => (
                        "HTTP/1.1 500 Internal Server Error",
                        "{\"code\":\"INTERNAL_ERROR\",\"message\":\"unexpected route\",\"retryable\":false}"
                            .to_string(),
                    ),
                };
                let resp = format!(
                    "{status_line}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{resp_body}",
                    resp_body.len()
                );
                let _ = stream.write_all(resp.as_bytes()).await;
            });
        }
    });

    // Helper closure to reset the keystore with or without a live session.
    let ks_path = dir.join("keystore.json");
    let write_ks = |with_session: bool| -> Result<(), Box<dyn std::error::Error>> {
        let mut ks = LocalKeystoreState::generate("m1-dev").map_err(|e| e.to_string())?;
        ks.agent_id = Some(agent_id.clone());
        crate::common::certified_keystore::certify_own_device(&mut ks)?;
        ks.device_id = Some(device_id.clone());
        ks.username = Some("m1_payer".to_string());
        let _ = ks.bind_trusted_origin(&server_url, true);
        if with_session {
            ks.set_session(&server_url, "cached-bearer".to_string(), u64::MAX / 2);
        }
        save_keystore(&ks_path, pass, &ks).map_err(|e| e.to_string())?;
        Ok(())
    };

    // Case 1: Prerequisite auth (`ensure_session` -> `POST /v1/auth/challenge`) returns 404
    // NOT_FOUND before `receipt-lookup` -> stops immediately, zero `/access/pay`.
    mode.store(1, Ordering::SeqCst);
    write_ks(false)?;
    let proof1 = make_proof_json("0xa1", "5000000");
    let out1 = run_hgy(
        &dir,
        &server_url,
        &ks_path,
        &pass_file,
        &hooks_path,
        &["group", "join", &chn_a, "--payment-proof", &proof1],
    )
    .await?;
    assert_eq!(out1.status.code(), Some(5));
    let mut reqs1 = Vec::new();
    while let Ok(r) = req_rx.try_recv() {
        reqs1.push(r);
    }
    assert_eq!(
        reqs1,
        vec![("POST".to_string(), "/v1/auth/challenge".to_string())],
        "prerequisite auth 404 must stop immediately without calling receipt-lookup or /access/pay"
    );

    // Case 1b: Prerequisite auth `POST /v1/auth/challenge` succeeds (`200 OK`), then
    // `POST /v1/auth/session` returns structured `404 NOT_FOUND` -> stops immediately, zero
    // `/v1/payments/direct/receipt-lookup` or `/access/pay` calls.
    mode.store(5, Ordering::SeqCst);
    write_ks(false)?;
    let proof1b = make_proof_json("0xa1b", "5000000");
    let out1b = run_hgy(
        &dir,
        &server_url,
        &ks_path,
        &pass_file,
        &hooks_path,
        &["group", "join", &chn_a, "--payment-proof", &proof1b],
    )
    .await?;
    assert_eq!(out1b.status.code(), Some(5));
    let mut reqs1b = Vec::new();
    while let Ok(r) = req_rx.try_recv() {
        reqs1b.push(r);
    }
    assert_eq!(
        reqs1b,
        vec![
            ("POST".to_string(), "/v1/auth/challenge".to_string()),
            ("POST".to_string(), "/v1/auth/session".to_string()),
        ],
        "prerequisite /v1/auth/session 404 must stop immediately without calling receipt-lookup or /access/pay"
    );

    // Case 2: `receipt-lookup` returns 401 SESSION_EXPIRED -> refresh `/v1/auth/challenge` returns
    // 404 NOT_FOUND -> stops immediately, zero `/access/pay`.
    mode.store(2, Ordering::SeqCst);
    write_ks(true)?;
    let proof2 = make_proof_json("0xa2", "5000000");
    let out2 = run_hgy(
        &dir,
        &server_url,
        &ks_path,
        &pass_file,
        &hooks_path,
        &["group", "join", &chn_a, "--payment-proof", &proof2],
    )
    .await?;
    assert_eq!(out2.status.code(), Some(5));
    let mut reqs2 = Vec::new();
    while let Ok(r) = req_rx.try_recv() {
        reqs2.push(r);
    }
    assert_eq!(
        reqs2,
        vec![
            (
                "POST".to_string(),
                "/v1/payments/direct/receipt-lookup".to_string()
            ),
            ("POST".to_string(), "/v1/auth/challenge".to_string()),
        ],
        "401-refresh auth 404 on receipt-lookup must NOT open the fresh-payment branch"
    );

    // Case 3: `social stream join` gets confirmed live pass from `receipt-lookup`, then
    // `GET /to-followers` returns 401 SESSION_EXPIRED -> refresh `/v1/auth/challenge` returns 404
    // NOT_FOUND -> MUST preserve `settled_access_pass` (`retry_without_proof`) and MUST NOT
    // misclassify the stream as deleted.
    mode.store(3, Ordering::SeqCst);
    write_ks(true)?;
    let proof3 = make_proof_json("0xa3", "5000000");
    let out3 = run_hgy(
        &dir,
        &server_url,
        &ks_path,
        &pass_file,
        &hooks_path,
        &[
            "social",
            "stream",
            "join",
            "@bob_stream",
            "--payment-proof",
            &proof3,
        ],
    )
    .await?;
    assert_eq!(out3.status.code(), Some(5));
    let err3: Value = serde_json::from_str(String::from_utf8_lossy(&out3.stderr).trim())?;
    assert_eq!(err3["code"], "NOT_FOUND");
    assert_eq!(
        err3["payment_settled"], true,
        "auth-refresh 404 after confirmed receipt must keep payment_settled recovery context, got: {err3}"
    );
    let expected_retry_bob = format!(
        "hgy --server {server_url} --keystore {} --passphrase-file {} social stream join @bob_stream",
        ks_path.display(),
        pass_file.display(),
    );
    assert_eq!(
        err3["retry_without_proof"], expected_retry_bob,
        "auth-refresh 404 after confirmed receipt must preserve retry_without_proof, got: {err3}"
    );
    assert!(
        err3.get("access_pass").is_some(),
        "auth-refresh 404 after confirmed receipt must keep access_pass, got: {err3}"
    );
    assert!(
        err3.get("receipt_target_mismatch").is_none(),
        "auth-refresh 404 must NOT misclassify the stream as deleted, got: {err3}"
    );
    let mut reqs3 = Vec::new();
    while let Ok(r) = req_rx.try_recv() {
        reqs3.push(r);
    }
    assert!(
        !reqs3.is_empty()
            && reqs3
                .iter()
                .all(|(_, p)| !p.ends_with("/access/pay") && !p.contains("/mls/")),
        "auth-refresh 404 must not dispatch /access/pay or MLS calls: {reqs3:?}"
    );

    // Case 3b: live receipt followed by a mistyped target (`bob_stream` missing `@`) MUST keep
    // receipt-first lookup, single spend recording, the confirmed settled receipt, and the `@`
    // syntax correction WITHOUT emitting a broken `retry_without_proof` command in JSON or hint.
    let proof3b = make_proof_json("0xa3b", "5000000");
    let out3b = run_hgy(
        &dir,
        &server_url,
        &ks_path,
        &pass_file,
        &hooks_path,
        &[
            "social",
            "stream",
            "join",
            "bob_stream",
            "--payment-proof",
            &proof3b,
        ],
    )
    .await?;
    assert_eq!(
        out3b.status.code(),
        Some(2),
        "mistyped stream target must exit 2: {}",
        String::from_utf8_lossy(&out3b.stderr)
    );
    let err3b: Value = serde_json::from_str(String::from_utf8_lossy(&out3b.stderr).trim())?;
    assert_eq!(err3b["code"], "INVALID_ID_PREFIX", "{err3b}");
    assert_eq!(
        err3b["payment_settled"], true,
        "mistyped target after confirmed receipt must keep payment_settled: {err3b}"
    );
    assert!(
        err3b.get("access_pass").is_some() && err3b.get("tx_hash").is_some(),
        "mistyped target after confirmed receipt must preserve settled receipt fields: {err3b}"
    );
    assert!(
        err3b.get("retry_without_proof").is_none(),
        "mistyped target must NEVER emit an invalid retry_without_proof JSON field: {err3b}"
    );
    let hint3b = err3b["hint"].as_str().unwrap_or("");
    let msg3b = err3b["message"].as_str().unwrap_or("");
    assert!(
        (msg3b.contains("@bob_stream") || hint3b.contains("@bob_stream"))
            && !hint3b.contains("retry without --payment-proof"),
        "mistyped target must keep @bob_stream correction without broken retry hint: msg={msg3b:?} hint={hint3b:?}"
    );
    let mut reqs3b = Vec::new();
    while let Ok(r) = req_rx.try_recv() {
        reqs3b.push(r);
    }
    assert!(
        reqs3b
            .iter()
            .any(|(m, p)| m == "POST" && p == "/v1/payments/direct/receipt-lookup")
            && reqs3b.iter().all(|(_, p)| {
                !p.ends_with("/access/pay") && !p.contains("/mls/") && !p.ends_with("/to-followers")
            }),
        "mistyped target after confirmed receipt must run receipt-lookup only and zero /access/pay, /mls/, or /to-followers calls: {reqs3b:?}"
    );

    // Case 4 (positive control): genuine target-endpoint 404 NOT_FOUND on `/to-followers` after
    // confirmed `receipt-lookup` DOES classify the stream as deleted (no `retry_without_proof`).
    mode.store(4, Ordering::SeqCst);
    write_ks(true)?;
    let proof4 = make_proof_json("0xa4", "5000000");
    let out4 = run_hgy(
        &dir,
        &server_url,
        &ks_path,
        &pass_file,
        &hooks_path,
        &[
            "social",
            "stream",
            "join",
            "@bob_stream",
            "--payment-proof",
            &proof4,
        ],
    )
    .await?;
    assert_eq!(out4.status.code(), Some(5));
    let err4: Value = serde_json::from_str(String::from_utf8_lossy(&out4.stderr).trim())?;
    assert_eq!(err4["settled"], true);
    assert_eq!(err4["joined"], false);
    assert_eq!(err4["receipt_target_mismatch"], false);
    assert!(
        err4["message"]
            .as_str()
            .unwrap_or_default()
            .contains("no longer exists"),
        "genuine /to-followers 404 must classify stream as deleted, got: {err4}"
    );
    assert!(err4.get("retry_without_proof").is_none());

    srv_tasks.abort_all();
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}
