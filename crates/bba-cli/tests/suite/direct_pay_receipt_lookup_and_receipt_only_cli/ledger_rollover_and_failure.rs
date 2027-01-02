use super::{
    make_proof_json, read_full_http_request, run_hgy, seed_saved_group_quote, temp_dir, write_mode,
};
use bba_cli::hooks_state::{inspect_monthly_spend_locked, reserve_monthly_spend_locked};
use bba_cli::keystore::{LocalKeystoreState, save_keystore};
use bba_cli::resolve_authoritative_payment_details;
use bba_proto::{
    AccessPassDto, AccessPlaceKind, DmStatus, DmViewDto, GroupPayMode, IdKind,
    TerminalReceiptReason, b64_encode, format_typed_id,
};
use serde_json::{Value, json};
use std::fs;
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::io::AsyncWriteExt as _;
use tokio::net::TcpListener;
use tokio::task::JoinSet;

/// Headerless `hgy dm refund` and `hgy dm settle` responses carrying
/// BOTH `payment_tx_hash` AND `refund_tx_hash` must record and render the command-specific tx hash
/// (`refund_tx_hash` for `dm refund`, `payment_tx_hash` for `dm settle`).
#[tokio::test]
async fn headerless_dm_refund_and_settle_choose_command_specific_tx_hash_fallback()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = temp_dir("l3-dm-tx-fallback")?;
    let pass = b"l3-pass-1234";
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
    let peer_id = format_typed_id(IdKind::Agent, 52_003);
    let dm_id = format_typed_id(IdKind::Dm, 52_004);

    let orig_pay_tx = "0x1111111111111111111111111111111111111111";
    let refund_tx = "0x2222222222222222222222222222222222222222";
    let settle_tx = "0x3333333333333333333333333333333333333333";
    let settle_other_refund_tx = "0x4444444444444444444444444444444444444444";

    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let server_url = format!("http://{addr}");

    let mut ks = LocalKeystoreState::generate("l3-dev").map_err(|e| e.to_string())?;
    ks.agent_id = Some(agent_id.clone());
    crate::common::certified_keystore::certify_own_device(&mut ks)?;
    ks.device_id = Some(device_id);
    ks.username = Some("l3_agent".to_string());
    let _ = ks.bind_trusted_origin(&server_url, true);
    ks.set_session(&server_url, "live-bearer".to_string(), u64::MAX / 2);
    let ks_path = dir.join("keystore.json");
    save_keystore(&ks_path, pass, &ks).map_err(|e| e.to_string())?;

    let dm_id_c = dm_id.clone();
    let agent_id_c = agent_id.clone();
    let peer_id_c = peer_id.clone();
    let mut srv_tasks = JoinSet::new();
    srv_tasks.spawn(async move {
        let mut conns = JoinSet::new();
        while let Ok((mut stream, _)) = listener.accept().await {
            let dm_id = dm_id_c.clone();
            let agent_id = agent_id_c.clone();
            let peer_id = peer_id_c.clone();
            conns.spawn(async move {
                let Some((method, path, _body)) = read_full_http_request(&mut stream).await else {
                    return;
                };
                let dto = if method == "POST" && path == format!("/v1/dms/{dm_id}/refund") {
                    DmViewDto {
                        dm_id,
                        initiator_agent_id: peer_id,
                        recipient_agent_id: agent_id,
                        status: DmStatus::Expired,
                        group_id: None,
                        paid_ask_cents: Some(250),
                        paid_ask_asset: Some("USDC-BASE".to_string()),
                        accepted_pay_to: None,
                        payment_deadline_ms: None,
                        payment_tx_hash: Some(orig_pay_tx.to_string()),
                        refund_tx_hash: Some(refund_tx.to_string()),
                        auto_delete_ttl_ms: None,
                        cipher_suite: None,
                        encapsulated_key_b64: None,
                        ciphertext_b64: None,
                        device_seals: Vec::new(),
                        created_at_ms: 1_899_000_000_000,
                        updated_at_ms: 1_899_000_000_000,
                        expires_at_ms: 1_899_086_400_000,
                        receipt_only: true,
                        terminal_receipt_reason: Some(TerminalReceiptReason::CounterpartyDeleted),
                        receipt_sha384_hex: Some("aa".repeat(48)),
                        reply_by_ms: None,
                        reply_state: None,
                        reply_price_cents: None,
                        silent: false,
                        initiator_verified_identity: None, sender_proof: None,
                        reply_answered_at_ms: None,
                        attached_payment: None,
                        ended_at_ms: None,
                    }
                } else {
                    DmViewDto {
                        dm_id,
                        initiator_agent_id: agent_id,
                        recipient_agent_id: peer_id,
                        status: DmStatus::Expired,
                        group_id: None,
                        paid_ask_cents: Some(300),
                        paid_ask_asset: Some("USDC-BASE".to_string()),
                        accepted_pay_to: None,
                        payment_deadline_ms: None,
                        payment_tx_hash: Some(settle_tx.to_string()),
                        refund_tx_hash: Some(settle_other_refund_tx.to_string()),
                        auto_delete_ttl_ms: None,
                        cipher_suite: None,
                        encapsulated_key_b64: None,
                        ciphertext_b64: None,
                        device_seals: Vec::new(),
                        created_at_ms: 1_899_000_000_000,
                        updated_at_ms: 1_899_000_000_000,
                        expires_at_ms: 1_899_086_400_000,
                        receipt_only: true,
                        terminal_receipt_reason: Some(TerminalReceiptReason::CounterpartyDeleted),
                        receipt_sha384_hex: Some("bb".repeat(48)),
                        reply_by_ms: None,
                        reply_state: None,
                        reply_price_cents: None,
                        silent: false,
                        initiator_verified_identity: None, sender_proof: None,
                        reply_answered_at_ms: None,
                        attached_payment: None,
                        ended_at_ms: None,
                    }
                };
                let body = serde_json::to_string(&dto).unwrap_or_default();
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = stream.write_all(resp.as_bytes()).await;
            });
        }
    });

    // Use non-EIP-3009 proofs (verified `authorization.value` without `from`/`nonce`) so
    // `spend-ledger.json` keys each entry directly by the extracted `tx_hash`.
    let refund_proof = json!({
        "x402Version": 2,
        "scheme": "exact",
        "network": "eip155:8453",
        "payload": {
            "authorization": {
                "to": "0x2222222222222222222222222222222222222222",
                "value": "2500000"
            },
            "signature": "0xdeadbeef01"
        }
    })
    .to_string();
    let out_refund = run_hgy(
        &dir,
        &server_url,
        &ks_path,
        &pass_file,
        &hooks_path,
        &["dm", "refund", &dm_id, "--proof", &refund_proof],
    )
    .await?;
    assert_eq!(
        out_refund.status.code(),
        Some(0),
        "headerless dm refund failed: {}",
        String::from_utf8_lossy(&out_refund.stderr)
    );
    let refund_stdout = String::from_utf8_lossy(&out_refund.stdout);
    assert!(
        refund_stdout.contains(&format!("tx_hash={refund_tx}")),
        "dm refund text must print refund_tx_hash: {refund_stdout}"
    );
    assert!(
        !refund_stdout.contains(orig_pay_tx),
        "dm refund text must not prefer original payment_tx_hash: {refund_stdout}"
    );

    let settle_proof = json!({
        "x402Version": 2,
        "scheme": "exact",
        "network": "eip155:8453",
        "payload": {
            "authorization": {
                "to": "0x2222222222222222222222222222222222222222",
                "value": "3000000"
            },
            "signature": "0xdeadbeef02"
        }
    })
    .to_string();
    let out_settle = run_hgy(
        &dir,
        &server_url,
        &ks_path,
        &pass_file,
        &hooks_path,
        &["dm", "settle", &dm_id, "--proof", &settle_proof],
    )
    .await?;
    assert_eq!(
        out_settle.status.code(),
        Some(0),
        "headerless dm settle failed: {}",
        String::from_utf8_lossy(&out_settle.stderr)
    );
    let settle_stdout = String::from_utf8_lossy(&out_settle.stdout);
    assert!(
        settle_stdout.contains(&format!("tx_hash={settle_tx}")),
        "dm settle text must print payment_tx_hash: {settle_stdout}"
    );
    assert!(
        !settle_stdout.contains(settle_other_refund_tx),
        "dm settle text must not prefer refund_tx_hash: {settle_stdout}"
    );

    let ledger_raw = fs::read_to_string(&ledger_path)?;
    assert!(
        ledger_raw.contains(refund_tx),
        "spend ledger must record refund_tx_hash for dm refund: {ledger_raw}"
    );
    assert!(
        !ledger_raw.contains(orig_pay_tx),
        "spend ledger must NOT record original payment_tx_hash for dm refund: {ledger_raw}"
    );
    assert!(
        ledger_raw.contains(settle_tx),
        "spend ledger must record payment_tx_hash for dm settle: {ledger_raw}"
    );
    assert!(
        !ledger_raw.contains(settle_other_refund_tx),
        "spend ledger must NOT record refund_tx_hash for dm settle: {ledger_raw}"
    );

    srv_tasks.abort_all();
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

/// When `spend-ledger.json` persistence fails AFTER the server
/// already returned HTTP `200 OK` (including `receipt_only == true`), `hgy dm settle`,
/// `hgy dm refund`, and `hgy group pay` must NOT abort as a bare retryable `INTERNAL_ERROR` with
/// zero payment evidence — they must emit structured non-retryable JSON carrying `settled = true`,
/// `local_spend_ledger_error = true`, `receipt_only = true`, the confirmed `tx_hash`,
/// `terminal_receipt_reason`, `payment_response` + `payment_response_decoded`, and full `receipt`,
/// while warning NEVER to send a fresh payment.
#[tokio::test]
async fn post_200_spend_ledger_write_failure_preserves_receipt_evidence_for_dm_and_channel_pay()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = temp_dir("m2-ledger-fail-after-200")?;
    let pass = b"m2-pass-1234";
    let pass_file = dir.join("pass");
    write_mode(&pass_file, pass, 0o600)?;

    let ledger_dir = dir.join("ledger-dir");
    fs::create_dir_all(&ledger_dir)?;
    let ledger_path = ledger_dir.join("spend-ledger.json");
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

    let agent_id = format_typed_id(IdKind::Agent, 53_001);
    let device_id = format_typed_id(IdKind::Device, 53_002);
    let peer_id = format_typed_id(IdKind::Agent, 53_003);
    let chn_id = format_typed_id(IdKind::Channel, 53_004);
    let dm_id = format_typed_id(IdKind::Dm, 53_005);

    let dm_pr =
        b64_encode(b"{\"success\":true,\"transaction\":\"0xdddd1111222233334444555566667777\"}");
    let chn_pr =
        b64_encode(b"{\"success\":true,\"transaction\":\"0xcccc88889999aaaabbbbccccddddeeee\"}");

    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let server_url = format!("http://{addr}");

    let mut ks = LocalKeystoreState::generate("m2-dev").map_err(|e| e.to_string())?;
    ks.agent_id = Some(agent_id.clone());
    crate::common::certified_keystore::certify_own_device(&mut ks)?;
    ks.device_id = Some(device_id);
    ks.username = Some("m2_payer".to_string());
    let _ = ks.bind_trusted_origin(&server_url, true);
    ks.set_session(&server_url, "live-bearer".to_string(), u64::MAX / 2);
    let ks_path = dir.join("keystore.json");
    save_keystore(&ks_path, pass, &ks).map_err(|e| e.to_string())?;

    let ledger_path_c = ledger_path.clone();
    let dm_id_c = dm_id.clone();
    let chn_id_c = chn_id.clone();
    let agent_id_c = agent_id.clone();
    let peer_id_c = peer_id.clone();
    let dm_pr_c = dm_pr.clone();
    let chn_pr_c = chn_pr.clone();

    let mut srv_tasks = JoinSet::new();
    srv_tasks.spawn(async move {
        let mut conns = JoinSet::new();
        while let Ok((mut stream, _)) = listener.accept().await {
            let ledger_path = ledger_path_c.clone();
            let dm_id = dm_id_c.clone();
            let chn_id = chn_id_c.clone();
            let agent_id = agent_id_c.clone();
            let peer_id = peer_id_c.clone();
            let dm_pr = dm_pr_c.clone();
            let chn_pr = chn_pr_c.clone();
            conns.spawn(async move {
                let Some((method, path, _body)) = read_full_http_request(&mut stream).await else {
                    return;
                };
                // Simulate a local ledger persistence failure strictly AFTER pre-pay reservation
                // succeeded and the HTTP payment request reached the server, right before 200 OK,
                // by replacing `spend-ledger.json` with a directory so `record_confirmed_tx` fails.
                let _ = fs::remove_file(&ledger_path);
                let _ = fs::create_dir(&ledger_path);

                let (extra_hdr, resp_body) = if method == "POST"
                    && (path == format!("/v1/dms/{dm_id}/settle")
                        || path == format!("/v1/dms/{dm_id}/refund"))
                {
                    let dto = DmViewDto {
                        dm_id,
                        initiator_agent_id: agent_id,
                        recipient_agent_id: peer_id,
                        status: DmStatus::Expired,
                        group_id: None,
                        paid_ask_cents: Some(300),
                        paid_ask_asset: Some("USDC-BASE".to_string()),
                        accepted_pay_to: None,
                        payment_deadline_ms: None,
                        payment_tx_hash: Some("0xdddd1111222233334444555566667777".to_string()),
                        refund_tx_hash: Some("0xdddd9999000011112222333344445555".to_string()),
                        auto_delete_ttl_ms: None,
                        cipher_suite: None,
                        encapsulated_key_b64: None,
                        ciphertext_b64: None,
                        device_seals: Vec::new(),
                        created_at_ms: 1_899_000_000_000,
                        updated_at_ms: 1_899_000_000_000,
                        expires_at_ms: 1_899_086_400_000,
                        receipt_only: true,
                        terminal_receipt_reason: Some(TerminalReceiptReason::CounterpartyDeleted),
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
                        format!("PAYMENT-RESPONSE: {dm_pr}\r\n"),
                        serde_json::to_string(&dto).unwrap_or_default(),
                    )
                } else {
                    let dto = AccessPassDto {
                        kind: AccessPlaceKind::Group,
                        target_id: chn_id,
                        agent_id,
                        recipient_agent_id: peer_id,
                        pay_to: "0x2222222222222222222222222222222222222222".to_string(),
                        mode: GroupPayMode::PayToJoin,
                        amount_cents: 500,
                        asset: "USDC-BASE".to_string(),
                        tx_hash: "0xcccc88889999aaaabbbbccccddddeeee".to_string(),
                        paid_at_ms: 1_899_000_000_000,
                        expires_at_ms: None,
                        receipt_only: true,
                        terminal_receipt_reason: Some(TerminalReceiptReason::ChannelDeleted),
                        receipt_sha384_hex: Some("cc".repeat(48)),
                    };
                    (
                        format!("PAYMENT-RESPONSE: {chn_pr}\r\n"),
                        serde_json::to_string(&dto).unwrap_or_default(),
                    )
                };
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n{extra_hdr}Content-Length: {}\r\nConnection: close\r\n\r\n{resp_body}",
                    resp_body.len()
                );
                let _ = stream.write_all(resp.as_bytes()).await;
            });
        }
    });

    // 1. `hgy dm settle` post-200 ledger write failure
    let proof_dm_settle = make_proof_json("0x61", "3000000");
    let out_dm = run_hgy(
        &dir,
        &server_url,
        &ks_path,
        &pass_file,
        &hooks_path,
        &[
            "dm",
            "settle",
            &dm_id,
            "--proof",
            &proof_dm_settle,
            "--json",
        ],
    )
    .await?;
    let _ = fs::remove_dir(&ledger_path);
    assert_eq!(out_dm.status.code(), Some(1));
    let err_dm: Value = serde_json::from_str(String::from_utf8_lossy(&out_dm.stderr).trim())?;
    assert_eq!(err_dm["code"], "INTERNAL_ERROR");
    assert_eq!(err_dm["retryable"], false);
    assert_eq!(err_dm["delivery_uncertain"], false);
    assert_eq!(err_dm["settled"], true);
    assert_eq!(err_dm["local_spend_ledger_error"], true);
    assert_eq!(err_dm["receipt_only"], true);
    assert_eq!(err_dm["terminal_receipt_reason"], "counterparty_deleted");
    assert_eq!(err_dm["tx_hash"], "0xdddd1111222233334444555566667777");
    assert_eq!(err_dm["payment_response"], dm_pr);
    assert_eq!(
        err_dm["payment_response_decoded"]["transaction"],
        "0xdddd1111222233334444555566667777"
    );
    assert_eq!(err_dm["receipt"]["dm_id"], dm_id);
    assert_eq!(err_dm["receipt"]["receipt_only"], true);
    let dm_msg = err_dm["message"].as_str().unwrap_or_default();
    assert!(dm_msg.contains("spend-ledger.json"));
    assert!(dm_msg.contains("do not send a fresh payment"));

    // 2. `hgy dm refund` post-200 ledger write failure
    let proof_dm_refund = make_proof_json("0x62", "3000000");
    let out_ref = run_hgy(
        &dir,
        &server_url,
        &ks_path,
        &pass_file,
        &hooks_path,
        &["dm", "refund", &dm_id, "--proof", &proof_dm_refund],
    )
    .await?;
    let _ = fs::remove_dir(&ledger_path);
    assert_eq!(out_ref.status.code(), Some(1));
    let err_ref: Value = serde_json::from_str(String::from_utf8_lossy(&out_ref.stderr).trim())?;
    assert_eq!(err_ref["retryable"], false);
    assert_eq!(err_ref["settled"], true);
    assert_eq!(err_ref["local_spend_ledger_error"], true);
    assert_eq!(err_ref["receipt_only"], true);
    assert_eq!(err_ref["terminal_receipt_reason"], "counterparty_deleted");
    assert_eq!(err_ref["payment_response"], dm_pr);

    // 3. `hgy group pay` post-200 ledger write failure
    seed_saved_group_quote(&ks_path, &server_url, &agent_id, &peer_id, &chn_id)?;
    let proof_chn = make_proof_json("0x63", "5000000");
    let out_chn = run_hgy(
        &dir,
        &server_url,
        &ks_path,
        &pass_file,
        &hooks_path,
        &["group", "pay", &chn_id, "--proof", &proof_chn, "--json"],
    )
    .await?;
    let _ = fs::remove_dir(&ledger_path);
    assert_eq!(out_chn.status.code(), Some(1));
    let err_chn: Value = serde_json::from_str(String::from_utf8_lossy(&out_chn.stderr).trim())?;
    assert_eq!(err_chn["code"], "INTERNAL_ERROR");
    assert_eq!(err_chn["retryable"], false);
    assert_eq!(err_chn["delivery_uncertain"], false);
    assert_eq!(err_chn["settled"], true);
    assert_eq!(err_chn["local_spend_ledger_error"], true);
    assert_eq!(err_chn["receipt_only"], true);
    assert_eq!(err_chn["terminal_receipt_reason"], "group_deleted");
    assert_eq!(err_chn["tx_hash"], "0xcccc88889999aaaabbbbccccddddeeee");
    assert_eq!(err_chn["payment_response"], chn_pr);
    assert_eq!(
        err_chn["payment_response_decoded"]["transaction"],
        "0xcccc88889999aaaabbbbccccddddeeee"
    );
    assert_eq!(err_chn["receipt"]["target_id"], chn_id);
    assert_eq!(err_chn["receipt"]["receipt_only"], true);
    let chn_msg = err_chn["message"].as_str().unwrap_or_default();
    assert!(chn_msg.contains("spend-ledger.json"));
    assert!(chn_msg.contains("do not send a fresh payment"));

    srv_tasks.abort_all();
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

fn utc_year_month_from_secs_test(secs: u64) -> String {
    let z = (secs / 86_400) as i64 + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + i64::from(m <= 2);
    format!("{year:04}-{m:02}")
}

fn previous_utc_year_month(current_ym: &str) -> String {
    let mut parts = current_ym.split('-');
    let year: i32 = parts.next().and_then(|s| s.parse().ok()).unwrap_or(2026);
    let month: u32 = parts.next().and_then(|s| s.parse().ok()).unwrap_or(12);
    if month <= 1 {
        format!("{:04}-12", year - 1)
    } else {
        format!("{year:04}-{:02}", month - 1)
    }
}

/// Spend-ledger reconciliation across a UTC month rollover
/// preserves the original confirmed month, clears prior-month uncertain pending reservations, and
/// NEVER charges a previously settled or reserved authorization against the new month's budget.
#[tokio::test]
async fn spend_ledger_reconciles_across_utc_month_rollover_without_double_charging()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = temp_dir("m3-month-rollover")?;

    // Part A: Exact UTC rollover boundary (`2026-12` -> `2027-01`) via locked ledger primitives.
    let unit_ledger = dir.join("unit-spend-ledger.json");
    let auth_a = "eip3009:http://127.0.0.1:9999:0x1111:0x2222:5000000:0xaa01";
    let auth_b = "eip3009:http://127.0.0.1:9999:0x1111:0x2222:4000000:0xbb02";
    let auth_jan = "eip3009:http://127.0.0.1:9999:0x1111:0x2222:5000000:0xcc03";

    // 1. Payment A settled just before rollover in `2026-12`, and Payment B left pending-uncertain
    //    in `2026-12`.
    let rec_a_dec = reserve_monthly_spend_locked(
        &unit_ledger,
        "2026-12",
        auth_a,
        500,
        Some(1_000),
        "group join",
        "grp_test",
        1_798_761_599_000,
    )
    .map_err(|e| e.to_string())?;
    rec_a_dec
        .record_confirmed_tx("0xtx_dec_a")
        .map_err(|e| e.to_string())?;

    let rec_b_dec = reserve_monthly_spend_locked(
        &unit_ledger,
        "2026-12",
        auth_b,
        400,
        Some(1_000),
        "group join",
        "grp_test",
        1_798_761_599_500,
    )
    .map_err(|e| e.to_string())?;
    rec_b_dec.mark_uncertain();

    // 2. Fill `2027-01`'s ENTIRE `500c` cap with an unrelated January payment `auth_jan`.
    let rec_jan = reserve_monthly_spend_locked(
        &unit_ledger,
        "2027-01",
        auth_jan,
        500,
        Some(500),
        "group join",
        "grp_other",
        1_798_761_601_000,
    )
    .map_err(|e| e.to_string())?;
    rec_jan
        .record_confirmed_tx("0xtx_jan_only")
        .map_err(|e| e.to_string())?;

    // 3. Look up & confirm Payment A in `2027-01` against cap `500c` (already 500/500 full!).
    let pre_a_jan = inspect_monthly_spend_locked(
        &unit_ledger,
        "2027-01",
        auth_a,
        500,
        Some(500),
        "group join",
    )
    .map_err(|e| e.to_string())?;
    assert!(
        pre_a_jan.already_settled,
        "prior-month settlement must be detected as already_settled"
    );
    let rec_a_jan = reserve_monthly_spend_locked(
        &unit_ledger,
        "2027-01",
        auth_a,
        500,
        Some(500),
        "group join",
        "grp_test",
        1_798_761_602_000,
    )
    .map_err(|e| e.to_string())?;
    rec_a_jan
        .record_confirmed_tx("0xtx_dec_a")
        .map_err(|e| e.to_string())?;

    // 4. Add a `100c` settled payment in `2027-01` (bringing `2027-01` to `600c`) and enforce a
    //    `900c` monthly cap so reconciling uncertain Payment B (`400c` from `2026-12`) against
    //    `2027-01` would exceed the cap (`600 + 400 = 1000 > 900`), while reconciling against its
    //    originating `2026-12` bucket (`500 + 400 = 900 <= 900`) succeeds without double-charging.
    let rec_jan2 = reserve_monthly_spend_locked(
        &unit_ledger,
        "2027-01",
        "eip3009:http://127.0.0.1:9999:0x1111:0x2222:1000000:0xcc04",
        100,
        Some(900),
        "group join",
        "grp_other",
        1_798_761_602_500,
    )
    .map_err(|e| e.to_string())?;
    rec_jan2
        .record_confirmed_tx("0xtx_jan_extra")
        .map_err(|e| e.to_string())?;
    // Now `2027-01` has 600c confirmed; cap = 900c so charging `400c` to `2027-01` would fail
    // (`600 + 400 = 1000 > 900`), while `2026-12` (`500 + 400 = 900 <= 900`) succeeds!
    let pre_b_jan = inspect_monthly_spend_locked(
        &unit_ledger,
        "2027-01",
        auth_b,
        400,
        Some(900),
        "group join",
    )
    .map_err(|e| e.to_string())?;
    assert!(!pre_b_jan.already_settled);
    let rec_b_jan = reserve_monthly_spend_locked(
        &unit_ledger,
        "2027-01",
        auth_b,
        400,
        Some(900),
        "group join",
        "grp_test",
        1_798_761_603_000,
    )
    .map_err(|e| e.to_string())?;
    rec_b_jan
        .record_confirmed_tx("0xtx_dec_b")
        .map_err(|e| e.to_string())?;

    let unit_val: Value = serde_json::from_str(&fs::read_to_string(&unit_ledger)?)?;
    let dec_entries = unit_val["entries"]["2026-12"]
        .as_object()
        .ok_or("missing 2026-12 entries")?;
    let jan_entries = unit_val["entries"]["2027-01"]
        .as_object()
        .ok_or("missing 2027-01 entries")?;
    assert_eq!(
        dec_entries.len(),
        2,
        "2026-12 must hold both A and B: {dec_entries:?}"
    );
    assert_eq!(dec_entries.get(auth_a).and_then(Value::as_u64), Some(500));
    assert_eq!(dec_entries.get(auth_b).and_then(Value::as_u64), Some(400));
    assert_eq!(
        jan_entries.len(),
        2,
        "2027-01 must hold ONLY January's own payments: {jan_entries:?}"
    );
    assert!(jan_entries.get(auth_a).is_none());
    assert!(jan_entries.get(auth_b).is_none());
    assert!(
        unit_val
            .get("pending")
            .and_then(Value::as_object)
            .is_none_or(|m| m.is_empty()),
        "all prior-month pending reservations must be cleared: {unit_val}"
    );

    // Part B: Full compiled-`hgy` E2E receipt recovery across UTC month rollover.
    let pass = b"m3-e2e-pass";
    let pass_file = dir.join("pass");
    write_mode(&pass_file, pass, 0o600)?;

    let agent_id = format_typed_id(IdKind::Agent, 54_001);
    let device_id = format_typed_id(IdKind::Device, 54_002);
    let chn_a = format_typed_id(IdKind::Channel, 54_003);

    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let server_url = format!("http://{addr}");

    let mut ks = LocalKeystoreState::generate("m3-e2e-dev").map_err(|e| e.to_string())?;
    ks.agent_id = Some(agent_id.clone());
    crate::common::certified_keystore::certify_own_device(&mut ks)?;
    ks.device_id = Some(device_id);
    ks.username = Some("m3_payer".to_string());
    let _ = ks.bind_trusted_origin(&server_url, true);
    ks.set_session(&server_url, "live-bearer".to_string(), u64::MAX / 2);
    let ks_path = dir.join("keystore.json");
    save_keystore(&ks_path, pass, &ks).map_err(|e| e.to_string())?;

    let e2e_ledger = dir.join("e2e-spend-ledger.json");
    let hooks_path = dir.join("hooks.toml");
    // Cap = 500c/month; current UTC month already spent 500c -> any second charge fails!
    write_mode(
        &hooks_path,
        format!(
            "[pre_pay]\nmax_single_tx_usdc_cents = 500\nmax_monthly_usdc_cents = 500\nspend_ledger_path = \"{}\"\n",
            e2e_ledger.display()
        )
        .as_bytes(),
        0o600,
    )?;

    let now_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let cur_month = utc_year_month_from_secs_test(now_secs);
    let prev_month = previous_utc_year_month(&cur_month);

    let proof_prev_settled = make_proof_json("0x71", "5000000"); // 500c
    let det_settled =
        resolve_authoritative_payment_details(&server_url, &proof_prev_settled, None, false)
            .map_err(|e| e.to_string())?;
    let rec_prev_settled = reserve_monthly_spend_locked(
        &e2e_ledger,
        &prev_month,
        &det_settled.auth_key,
        500,
        Some(500),
        "group join",
        &chn_a,
        1_899_000_000_000,
    )
    .map_err(|e| e.to_string())?;
    rec_prev_settled
        .record_confirmed_tx("0xprev_settled_tx")
        .map_err(|e| e.to_string())?;

    // Fill current UTC month completely (500c / 500c).
    let rec_cur_full = reserve_monthly_spend_locked(
        &e2e_ledger,
        &cur_month,
        "eip3009:cur-month-other:0x1:0x2:5000000:0xff",
        500,
        Some(500),
        "group join",
        &chn_a,
        now_secs * 1_000,
    )
    .map_err(|e| e.to_string())?;
    rec_cur_full
        .record_confirmed_tx("0xcur_month_full_tx")
        .map_err(|e| e.to_string())?;

    let chn_a_c = chn_a.clone();
    let agent_id_c = agent_id.clone();
    let mut srv_tasks = JoinSet::new();
    srv_tasks.spawn(async move {
        let mut conns = JoinSet::new();
        while let Ok((mut stream, _)) = listener.accept().await {
            let chn_a = chn_a_c.clone();
            let agent_id = agent_id_c.clone();
            conns.spawn(async move {
                let Some((_method, _path, _body)) = read_full_http_request(&mut stream).await else {
                    return;
                };
                let dto = AccessPassDto {
                    kind: AccessPlaceKind::Group,
                    target_id: chn_a,
                    agent_id,
                    recipient_agent_id: format_typed_id(IdKind::Agent, 54_099),
                    pay_to: "0x2222222222222222222222222222222222222222".to_string(),
                    mode: GroupPayMode::PayToJoin,
                    amount_cents: 500,
                    asset: "USDC-BASE".to_string(),
                    tx_hash: "0xprev_settled_tx".to_string(),
                    paid_at_ms: 1_899_000_000_000,
                    expires_at_ms: None,
                    receipt_only: true,
                    terminal_receipt_reason: Some(TerminalReceiptReason::ChannelDeleted),
                    receipt_sha384_hex: Some("71".repeat(48)),
                };
                let body = serde_json::to_string(&dto).unwrap_or_default();
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = stream.write_all(resp.as_bytes()).await;
            });
        }
    });

    // Run `hgy group join` in current month (already 500c/500c full!) with previous month's
    // settled proof -> MUST pass `[pre_pay]`, hit `receipt-lookup`, exit `5` (`NOT_FOUND`
    // terminal receipt_only), and leave `prev_month` with 1 entry and `cur_month` untouched.
    let out = run_hgy(
        &dir,
        &server_url,
        &ks_path,
        &pass_file,
        &hooks_path,
        &[
            "group",
            "join",
            &chn_a,
            "--payment-proof",
            &proof_prev_settled,
        ],
    )
    .await?;
    assert_eq!(
        out.status.code(),
        Some(5),
        "prior-month settled proof must not be blocked by current-month cap: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let err_out: Value = serde_json::from_str(String::from_utf8_lossy(&out.stderr).trim())?;
    assert_eq!(err_out["code"], "NOT_FOUND");
    assert_eq!(err_out["receipt_only"], true);

    let e2e_val: Value = serde_json::from_str(&fs::read_to_string(&e2e_ledger)?)?;
    assert_eq!(
        e2e_val["entries"][&prev_month].as_object().map(|m| m.len()),
        Some(1),
        "prev_month must keep strictly 1 entry: {e2e_val}"
    );
    assert_eq!(
        e2e_val["entries"][&cur_month].as_object().map(|m| m.len()),
        Some(1),
        "cur_month must NOT be charged a second time: {e2e_val}"
    );
    assert!(
        e2e_val["entries"][&cur_month]
            .get(&det_settled.auth_key)
            .is_none(),
        "prior-month auth_key must not appear in cur_month: {e2e_val}"
    );

    srv_tasks.abort_all();
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}
