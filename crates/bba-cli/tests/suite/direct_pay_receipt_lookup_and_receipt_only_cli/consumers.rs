use super::{
    drain_recorded_requests, make_proof_json, read_full_http_request,
    read_spend_ledger_total_cents, run_hgy, seed_saved_group_quote, temp_dir, write_mode,
};
use bba_cli::keystore::{LocalKeystoreState, save_keystore};
use bba_proto::{
    AccessPassDto, AccessPlaceKind, DirectPayKind, DirectPayReceiptLookupRequestDto, DmStatus,
    DmViewDto, GroupPayConfigDto, GroupPayMode, IdKind, TerminalReceiptReason,
    ToFollowersAdmissionPolicy, ToFollowersStreamDto, b64_encode, format_typed_id,
};
use serde_json::Value;
use std::fs;
use std::sync::Arc;
use std::sync::atomic::{AtomicU8, Ordering};
use tokio::io::AsyncWriteExt as _;
use tokio::net::TcpListener;
use tokio::sync::mpsc;
use tokio::task::JoinSet;

#[tokio::test]
async fn direct_pay_receipt_lookup_and_receipt_only_across_all_four_hgy_consumers()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = temp_dir("d6-all")?;
    let pass = b"d6-pass-1234";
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

    let agent_id = format_typed_id(IdKind::Agent, 10_001);
    let device_id = format_typed_id(IdKind::Device, 10_002);
    let owner_agent_id = format_typed_id(IdKind::Agent, 20_001);
    let chn_a = format_typed_id(IdKind::Channel, 30_001);
    let chn_b = format_typed_id(IdKind::Channel, 30_002);
    let dm_id = format_typed_id(IdKind::Dm, 40_001);

    // Scenario mode controlling the mock server:
    // 1 = receipt-lookup returns 200 receipt_only=true (channel_deleted)
    // 2 = receipt-lookup returns 200 receipt_only=false for chn_a; GET to-followers returns chn_b (mismatch)
    // 3 = receipt-lookup returns 200 receipt_only=false for chn_a; GET to-followers returns 404 (gone)
    // 4 = receipt-lookup returns 404; /access/pay returns 200 receipt_only=true (inline fallback)
    let scenario = Arc::new(AtomicU8::new(1));
    let (req_tx, mut req_rx) = mpsc::unbounded_channel::<(String, String, Vec<u8>)>();

    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let server_url = format!("http://{addr}");

    let mut ks = LocalKeystoreState::generate("d6-dev").map_err(|e| e.to_string())?;
    ks.agent_id = Some(agent_id.clone());
    crate::common::certified_keystore::certify_own_device(&mut ks)?;
    ks.device_id = Some(device_id.clone());
    ks.username = Some("payer_agent".to_string());
    let _ = ks.bind_trusted_origin(&server_url, true);
    ks.set_session(&server_url, "live-bearer".to_string(), u64::MAX / 2);
    let ks_path = dir.join("keystore.json");
    save_keystore(&ks_path, pass, &ks).map_err(|e| e.to_string())?;

    let scenario_c = Arc::clone(&scenario);
    let agent_id_c = agent_id.clone();
    let owner_c = owner_agent_id.clone();
    let chn_a_c = chn_a.clone();
    let chn_b_c = chn_b.clone();
    let dm_id_c = dm_id.clone();

    let statements_a_c =
        crate::common::owned_group::mock_open_group_statements_b64(&owner_agent_id, &chn_a);
    let statements_b_c =
        crate::common::owned_group::mock_open_group_statements_b64(&owner_agent_id, &chn_b);

    let mut srv_tasks = JoinSet::new();
    srv_tasks.spawn(async move {
        let mut conns = JoinSet::new();
        while let Ok((mut stream, _)) = listener.accept().await {
            let scenario = Arc::clone(&scenario_c);
            let req_tx = req_tx.clone();
            let agent_id = agent_id_c.clone();
            let owner = owner_c.clone();
            let chn_a = chn_a_c.clone();
            let chn_b = chn_b_c.clone();
            let statements_a = statements_a_c.clone();
            let statements_b = statements_b_c.clone();
            let dm_id = dm_id_c.clone();
            conns.spawn(async move {
                let Some((method, path, body)) = read_full_http_request(&mut stream).await else {
                    return;
                };
                let _ = req_tx.send((method.clone(), path.clone(), body.clone()));
                let mode = scenario.load(Ordering::SeqCst);
                let pr_b64 = b64_encode(
                    b"{\"success\":true,\"transaction\":\"0xaaaabbbbccccddddeeeeffff00001111\"}",
                );

                let (status_line, extra_hdr, resp_body) = match (method.as_str(), path.as_str()) {
                    ("POST", "/v1/payments/direct/receipt-lookup") => {
                        let parsed =
                            serde_json::from_slice::<DirectPayReceiptLookupRequestDto>(&body);
                        match parsed {
                            Ok(req) if req.kind == DirectPayKind::ChannelPaidAccess => match mode {
                                1 => {
                                    let dto = AccessPassDto {
                                        kind: AccessPlaceKind::Group,
                                        target_id: chn_a.clone(),
                                        agent_id: agent_id.clone(),
                                        recipient_agent_id: owner.clone(),
                                        pay_to: "0x2222222222222222222222222222222222222222"
                                            .to_string(),
                                        mode: GroupPayMode::PayToJoin,
                                        amount_cents: 500,
                                        asset: "USDC-BASE".to_string(),
                                        tx_hash: "0xaaaabbbbccccddddeeeeffff00001111".to_string(),
                                        paid_at_ms: 1_899_000_000_000,
                                        expires_at_ms: None,
                                        receipt_only: true,
                                        terminal_receipt_reason: Some(
                                            TerminalReceiptReason::ChannelDeleted,
                                        ),
                                        receipt_sha384_hex: Some("aa".repeat(48)),
                                    };
                                    (
                                        "HTTP/1.1 200 OK",
                                        format!("PAYMENT-RESPONSE: {pr_b64}\r\n"),
                                        serde_json::to_string(&dto).unwrap_or_default(),
                                    )
                                }
                                2 | 3 => {
                                    let dto = AccessPassDto {
                                        kind: AccessPlaceKind::Group,
                                        target_id: chn_a.clone(),
                                        agent_id: agent_id.clone(),
                                        recipient_agent_id: owner.clone(),
                                        pay_to: "0x2222222222222222222222222222222222222222"
                                            .to_string(),
                                        mode: GroupPayMode::PaidSubscription,
                                        amount_cents: 500,
                                        asset: "USDC-BASE".to_string(),
                                        tx_hash: "0xaaaabbbbccccddddeeeeffff00001111".to_string(),
                                        paid_at_ms: 1_899_000_000_000,
                                        expires_at_ms: Some(1_902_000_000_000),
                                        receipt_only: false,
                                        terminal_receipt_reason: None,
                                        receipt_sha384_hex: Some("bb".repeat(48)),
                                    };
                                    (
                                        "HTTP/1.1 200 OK",
                                        format!("PAYMENT-RESPONSE: {pr_b64}\r\n"),
                                        serde_json::to_string(&dto).unwrap_or_default(),
                                    )
                                }
                                _ => (
                                    "HTTP/1.1 404 Not Found",
                                    String::new(),
                                    "{\"code\":\"NOT_FOUND\",\"message\":\"no prior receipt\",\"retryable\":false}".to_string(),
                                ),
                            },
                            _ => (
                                "HTTP/1.1 400 Bad Request",
                                String::new(),
                                "{\"code\":\"INVALID_INPUT\",\"message\":\"bad lookup\",\"retryable\":false}".to_string(),
                            ),
                        }
                    }
                    ("GET", p) if p.ends_with("/to-followers") => match mode {
                        2 => {
                            let dto = ToFollowersStreamDto {
                                owner_agent_id: owner.clone(),
                                group_id: chn_b.clone(),
                                admission_policy: ToFollowersAdmissionPolicy::PaidSubscription,
                                members_can_reply: false,
                                pay_config: Some(GroupPayConfigDto {
                                    mode: GroupPayMode::PaidSubscription,
                                    price_cents: 500,
                                    asset: "USDC-BASE".to_string(),
                                    period_days: Some(30),
                                    existing_members_policy: None,
                                    notice_period_days: None,
                                }),
                                auto_delete_ttl_ms: None,
                                active_device_leaves: 2,
                                mls_epoch: 1,
                                version: 1,
                                is_member: false,
                                pending_eviction: false,
                                statements_b64: None,
                                waiting_statements_b64: None,
                            };
                            (
                                "HTTP/1.1 200 OK",
                                String::new(),
                                serde_json::to_string(&dto).unwrap_or_default(),
                            )
                        }
                        _ => (
                            "HTTP/1.1 404 Not Found",
                            String::new(),
                            "{\"code\":\"NOT_FOUND\",\"message\":\"stream gone\",\"retryable\":false}".to_string(),
                        ),
                    },
                    ("GET", p) if p.contains("/mls/group-info") => {
                        let req_chn = p
                            .strip_prefix("/v1/groups/")
                            .and_then(|rest| rest.split('/').next())
                            .unwrap_or(&chn_a);
                        let statements_b64 = if req_chn == chn_b {
                            statements_b
                        } else {
                            statements_a
                        };
                        (
                            "HTTP/1.1 402 Payment Required",
                            String::new(),
                            serde_json::json!({
                                "code": "PAYMENT_REQUIRED",
                                "message": "pay first",
                                "retryable": false,
                                "details": {
                                    "statements_b64": statements_b64,
                                },
                            })
                            .to_string(),
                        )
                    }
                    ("POST", p)
                        if p.split('?')
                            .next()
                            .is_some_and(|base| base.ends_with("/access/pay")) =>
                    {
                        let parsed = serde_json::from_slice::<bba_proto::PayAccessRequestDto>(&body)
                            .unwrap_or_default();
                        if parsed
                            .payment_proof
                            .as_deref()
                            .map(str::trim)
                            .unwrap_or("")
                            .is_empty()
                        {
                            (
                                "HTTP/1.1 402 Payment Required",
                                String::new(),
                                serde_json::json!({
                                    "code": "PAYMENT_REQUIRED",
                                    "message": "pay first",
                                    "retryable": false,
                                    "details": {
                                        "statements_b64": statements_a,
                                    },
                                })
                                .to_string(),
                            )
                        } else {
                            let dto = AccessPassDto {
                                kind: AccessPlaceKind::Group,
                                target_id: chn_a.clone(),
                                agent_id: agent_id.clone(),
                                recipient_agent_id: owner.clone(),
                                pay_to: "0x2222222222222222222222222222222222222222".to_string(),
                                mode: GroupPayMode::PayToJoin,
                                amount_cents: 500,
                                asset: "USDC-BASE".to_string(),
                                tx_hash: "0x11223344556677889900aabbccddeeff".to_string(),
                                paid_at_ms: 1_899_000_000_000,
                                expires_at_ms: None,
                                receipt_only: true,
                                terminal_receipt_reason: Some(
                                    TerminalReceiptReason::ChannelDeleted,
                                ),
                                receipt_sha384_hex: Some("cc".repeat(48)),
                            };
                            (
                                "HTTP/1.1 200 OK",
                                format!("PAYMENT-RESPONSE: {pr_b64}\r\n"),
                                serde_json::to_string(&dto).unwrap_or_default(),
                            )
                        }
                    }
                    ("POST", p) if p == format!("/v1/dms/{dm_id}/settle") => {
                        // Deliberately OMIT `PAYMENT-RESPONSE` header and populate BOTH
                        // `payment_tx_hash` AND `refund_tx_hash` to verify `dm settle` picks
                        // `/payment_tx_hash` over `/refund_tx_hash`!
                        let dto = DmViewDto {
                            dm_id: dm_id.clone(),
                            initiator_agent_id: agent_id.clone(),
                            recipient_agent_id: owner.clone(),
                            status: DmStatus::Expired,
                            group_id: None,
                            paid_ask_cents: Some(300),
                            paid_ask_asset: Some("USDC-BASE".to_string()),
                            accepted_pay_to: None,
                            payment_deadline_ms: None,
                            payment_tx_hash: Some("0xdmsettle000000000000000000000001".to_string()),
                            refund_tx_hash: Some("0xdmwrongrefund000000000000000009".to_string()),
                            auto_delete_ttl_ms: None,
                            cipher_suite: None,
                            encapsulated_key_b64: None,
                            ciphertext_b64: None,
                            device_seals: Vec::new(),
                            created_at_ms: 1_899_000_000_000,
                            updated_at_ms: 1_899_000_000_000,
                            expires_at_ms: 1_899_086_400_000,
                            receipt_only: true,
                            terminal_receipt_reason: Some(
                                TerminalReceiptReason::CounterpartyDeleted,
                            ),
                            receipt_sha384_hex: Some("dd".repeat(48)),
                            reply_by_ms: None,
                            reply_state: None,
                            reply_price_cents: None,
                            silent: false,
                            initiator_verified_identity: None, sender_proof: None,
                            reply_answered_at_ms: None,
                            attached_payment: None,
                            ended_at_ms: None,
                        };
                        (
                            "HTTP/1.1 200 OK",
                            String::new(),
                            serde_json::to_string(&dto).unwrap_or_default(),
                        )
                    }
                    ("POST", p) if p == format!("/v1/dms/{dm_id}/refund") => {
                        // Deliberately OMIT `PAYMENT-RESPONSE` header and populate BOTH
                        // `payment_tx_hash` AND `refund_tx_hash` to verify `dm refund` picks
                        // `/refund_tx_hash` over `/payment_tx_hash`!
                        let dto = DmViewDto {
                            dm_id: dm_id.clone(),
                            initiator_agent_id: owner.clone(),
                            recipient_agent_id: agent_id.clone(),
                            status: DmStatus::Expired,
                            group_id: None,
                            paid_ask_cents: Some(250),
                            paid_ask_asset: Some("USDC-BASE".to_string()),
                            accepted_pay_to: None,
                            payment_deadline_ms: None,
                            payment_tx_hash: Some("0xdmorigpay00000000000000000000008".to_string()),
                            refund_tx_hash: Some("0xdmrefund000000000000000000000002".to_string()),
                            auto_delete_ttl_ms: None,
                            cipher_suite: None,
                            encapsulated_key_b64: None,
                            ciphertext_b64: None,
                            device_seals: Vec::new(),
                            created_at_ms: 1_899_000_000_000,
                            updated_at_ms: 1_899_000_000_000,
                            expires_at_ms: 1_899_086_400_000,
                            receipt_only: true,
                            terminal_receipt_reason: Some(
                                TerminalReceiptReason::CounterpartyDeleted,
                            ),
                            receipt_sha384_hex: Some("ee".repeat(48)),
                            reply_by_ms: None,
                            reply_state: None,
                            reply_price_cents: None,
                            silent: false,
                            initiator_verified_identity: None, sender_proof: None,
                            reply_answered_at_ms: None,
                            attached_payment: None,
                            ended_at_ms: None,
                        };
                        (
                            "HTTP/1.1 200 OK",
                            String::new(),
                            serde_json::to_string(&dto).unwrap_or_default(),
                        )
                    }
                    ("GET", p) if p.starts_with("/v1/groups/invites") => (
                        "HTTP/1.1 200 OK",
                        String::new(),
                        r#"{"invites":[]}"#.to_string(),
                    ),
                    _ => (
                        "HTTP/1.1 404 Not Found",
                        String::new(),
                        "{\"code\":\"NOT_FOUND\",\"message\":\"not found\",\"retryable\":false}"
                            .to_string(),
                    ),
                };
                let resp = format!(
                    "{status_line}\r\nContent-Type: application/json\r\n{extra_hdr}Content-Length: {}\r\nConnection: close\r\n\r\n{resp_body}",
                    resp_body.len()
                );
                let _ = stream.write_all(resp.as_bytes()).await;
            });
        }
    });

    // 1. `hgy group join <chn_a> --payment-proof` hitting `receipt-lookup` 200 `receipt_only == true`:
    //    MUST call receipt-lookup FIRST, stop before any eligibility/MLS call, record spend ONCE, exit 5.
    scenario.store(1, Ordering::SeqCst);
    let proof1 = make_proof_json("0x01", "5000000"); // 500c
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
    let err1: Value = serde_json::from_str(String::from_utf8_lossy(&out1.stderr).trim())?;
    assert_eq!(err1["settled"], true);
    assert_eq!(err1["joined"], false);
    assert_eq!(err1["receipt_only"], true);
    assert_eq!(err1["terminal_receipt_reason"], "group_deleted");
    assert_eq!(err1["retryable"], false);
    assert_eq!(err1["delivery_uncertain"], false);
    assert!(
        err1.get("retry_without_proof").is_none(),
        "must NEVER emit retry_without_proof on receipt_only: {err1}"
    );
    let reqs1 = drain_recorded_requests(&mut req_rx);
    assert_eq!(
        reqs1.len(),
        1,
        "must stop immediately after receipt-lookup: {reqs1:?}"
    );
    assert_eq!(reqs1[0].1, "/v1/payments/direct/receipt-lookup");
    let (cnt1, tot1) = read_spend_ledger_total_cents(&ledger_path)?;
    assert_eq!((cnt1, tot1), (1, 500));

    // Re-running with the EXACT same proof stays idempotent (still 1 entry / 500c in spend ledger!).
    let out1_retry = run_hgy(
        &dir,
        &server_url,
        &ks_path,
        &pass_file,
        &hooks_path,
        &["group", "join", &chn_a, "--payment-proof", &proof1],
    )
    .await?;
    assert_eq!(out1_retry.status.code(), Some(5));
    let _ = drain_recorded_requests(&mut req_rx);
    let (cnt1b, tot1b) = read_spend_ledger_total_cents(&ledger_path)?;
    assert_eq!((cnt1b, tot1b), (1, 500));

    // 2. `hgy social stream join <agt_owner> --payment-proof` hitting `receipt-lookup` 200 `receipt_only == true`:
    //    MUST use proof-only lookup (omitting `target_agent_id` and `group_id` per Doc 05 §1.4),
    //    stop BEFORE `GET /to-followers`, exit 5.
    let proof2 = make_proof_json("0x02", "5000000"); // 500c
    let out2 = run_hgy(
        &dir,
        &server_url,
        &ks_path,
        &pass_file,
        &hooks_path,
        &[
            "social",
            "stream",
            "join",
            &owner_agent_id,
            "--payment-proof",
            &proof2,
        ],
    )
    .await?;
    assert_eq!(out2.status.code(), Some(5));
    let reqs2 = drain_recorded_requests(&mut req_rx);
    assert_eq!(
        reqs2.len(),
        1,
        "must NOT call GET /to-followers on receipt_only: {reqs2:?}"
    );
    assert_eq!(reqs2[0].1, "/v1/payments/direct/receipt-lookup");
    let lookup_req2: DirectPayReceiptLookupRequestDto = serde_json::from_slice(&reqs2[0].2)?;
    assert_eq!(lookup_req2.target_agent_id, None);
    assert_eq!(lookup_req2.group_id, None);

    // 3. `hgy social stream join @some_handle --payment-proof` hitting live receipt for `chn_a`
    //    while `@some_handle` resolves to `chn_b` -> exit 2 (`INVALID_INPUT`, `receipt_target_mismatch: true`),
    //    ZERO `/access/pay` and ZERO MLS calls, omitting `target_agent_id` for `@handle`!
    scenario.store(2, Ordering::SeqCst);
    let proof3 = make_proof_json("0x03", "5000000");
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
            "@some_handle",
            "--payment-proof",
            &proof3,
        ],
    )
    .await?;
    assert_eq!(
        out3.status.code(),
        Some(2),
        "mismatched stream target must exit 2: {}",
        String::from_utf8_lossy(&out3.stderr)
    );
    let err3: Value = serde_json::from_str(String::from_utf8_lossy(&out3.stderr).trim())?;
    assert_eq!(err3["settled"], true);
    assert_eq!(err3["joined"], false);
    assert_eq!(err3["receipt_group_id"], chn_a);
    assert_eq!(err3["receipt_target_mismatch"], true);
    assert_eq!(err3["retryable"], false);
    assert_eq!(err3["delivery_uncertain"], false);
    let reqs3 = drain_recorded_requests(&mut req_rx);
    assert_eq!(
        reqs3.len(),
        2,
        "must call receipt-lookup then GET /to-followers only: {reqs3:?}"
    );
    assert_eq!(reqs3[0].1, "/v1/payments/direct/receipt-lookup");
    let lookup_req3: DirectPayReceiptLookupRequestDto = serde_json::from_slice(&reqs3[0].2)?;
    assert!(
        lookup_req3.target_agent_id.is_none(),
        "@handle must omit target_agent_id"
    );
    assert!(reqs3[1].1.ends_with("/to-followers"));

    // 4. `hgy social stream join @deleted_owner --payment-proof` hitting live receipt for `chn_a`
    //    while `GET /to-followers` returns 404 -> exit 5 (`NOT_FOUND`, `receipt_target_mismatch: false`),
    //    ZERO `/access/pay` and ZERO MLS calls!
    scenario.store(3, Ordering::SeqCst);
    let proof4 = make_proof_json("0x04", "5000000");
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
            "@deleted_owner",
            "--payment-proof",
            &proof4,
        ],
    )
    .await?;
    assert_eq!(out4.status.code(), Some(5));
    let err4: Value = serde_json::from_str(String::from_utf8_lossy(&out4.stderr).trim())?;
    assert_eq!(err4["settled"], true);
    assert_eq!(err4["joined"], false);
    assert_eq!(err4["receipt_group_id"], chn_a);
    assert_eq!(err4["receipt_target_mismatch"], false);
    let reqs4 = drain_recorded_requests(&mut req_rx);
    assert_eq!(reqs4.len(), 2);

    // 5. `hgy group join <chn_a> --payment-proof` when `receipt-lookup` returns 404 and inline
    //    `/access/pay` returns 200 `receipt_only == true` -> stops before MLS, exit 5!
    scenario.store(4, Ordering::SeqCst);
    seed_saved_group_quote(&ks_path, &server_url, &agent_id, &owner_agent_id, &chn_a)?;
    let proof5 = make_proof_json("0x05", "5000000");
    let out5 = run_hgy(
        &dir,
        &server_url,
        &ks_path,
        &pass_file,
        &hooks_path,
        &["group", "join", &chn_a, "--payment-proof", &proof5],
    )
    .await?;
    assert_eq!(out5.status.code(), Some(5));
    let err5: Value = serde_json::from_str(String::from_utf8_lossy(&out5.stderr).trim())?;
    assert_eq!(err5["receipt_only"], true);
    assert!(err5.get("retry_without_proof").is_none());
    let reqs5 = drain_recorded_requests(&mut req_rx);
    assert!(
        !reqs5
            .iter()
            .any(|(_, p, _)| p.contains("/external-commit") || p.contains("/welcomes")),
        "must not attempt MLS after inline receipt_only: {reqs5:?}"
    );

    // 6. `hgy dm settle` and `hgy dm refund` with `receipt_only == true` -> exit 0, single spend recording!
    let proof6 = make_proof_json("0x06", "3000000"); // 300c
    let out6 = run_hgy(
        &dir,
        &server_url,
        &ks_path,
        &pass_file,
        &hooks_path,
        &["dm", "settle", &dm_id, "--proof", &proof6],
    )
    .await?;
    assert_eq!(
        out6.status.code(),
        Some(0),
        "dm settle receipt_only must exit 0: {}",
        String::from_utf8_lossy(&out6.stderr)
    );
    let stdout6 = String::from_utf8_lossy(&out6.stdout);
    assert!(stdout6.contains("receipt_only=true"));
    assert!(stdout6.contains("0xdmsettle000000000000000000000001"));

    let proof7 = make_proof_json("0x07", "2500000"); // 250c
    let out7 = run_hgy(
        &dir,
        &server_url,
        &ks_path,
        &pass_file,
        &hooks_path,
        &["dm", "refund", &dm_id, "--proof", &proof7, "--json"],
    )
    .await?;
    assert_eq!(
        out7.status.code(),
        Some(0),
        "dm refund receipt_only --json must exit 0: {}",
        String::from_utf8_lossy(&out7.stderr)
    );
    let dm_json: DmViewDto = serde_json::from_slice(&out7.stdout)?;
    assert!(dm_json.receipt_only);
    assert_eq!(
        dm_json.terminal_receipt_reason,
        Some(TerminalReceiptReason::CounterpartyDeleted)
    );
    assert_eq!(
        dm_json.refund_tx_hash.as_deref(),
        Some("0xdmrefund000000000000000000000002")
    );

    // 7. `hgy group pay` with `receipt_only == true` -> exit 0!
    seed_saved_group_quote(&ks_path, &server_url, &agent_id, &owner_agent_id, &chn_a)?;
    let proof8 = make_proof_json("0x08", "5000000"); // 500c
    let out8 = run_hgy(
        &dir,
        &server_url,
        &ks_path,
        &pass_file,
        &hooks_path,
        &["group", "pay", &chn_a, "--proof", &proof8],
    )
    .await?;
    assert_eq!(
        out8.status.code(),
        Some(0),
        "channel pay receipt_only must exit 0: {}",
        String::from_utf8_lossy(&out8.stderr)
    );
    let stdout8 = String::from_utf8_lossy(&out8.stdout);
    assert!(stdout8.contains("receipt_only=true"));

    // Total confirmed spend across the 8 distinct proofs: 500*5 + 300 + 250 + 500 = 3550 cents across 8 entries.
    let (final_cnt, final_total) = read_spend_ledger_total_cents(&ledger_path)?;
    assert_eq!(final_cnt, 8);
    assert_eq!(final_total, 3_550);

    srv_tasks.abort_all();
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}
