//! Integration tests for authenticated prior-receipt lookup
//! (`POST /v1/payments/direct/receipt-lookup`) and `receipt_only` terminal reconciliation across
//! all four `hgy` payment consumers:
//! 1. `hgy group join <grp_id> --payment-proof`: calls `receipt-lookup` FIRST before any
//!    eligibility/MLS call; handles `receipt_only == true` (exit `5`, single spend recording, zero
//!    `retry_without_proof`, zero MLS/pay calls) and inline `/access/pay` `receipt_only == true`.
//! 2. `hgy social stream join <@handle|agt_id> --payment-proof`: calls `receipt-lookup` FIRST
//!    before `GET /v1/agents/{owner}/to-followers` (passing `target_agent_id` iff `agt_…` was
//!    supplied); handles `receipt_only == true` (exit `5`, zero owner/MLS calls), live receipt
//!    with mismatched `@handle` channel (exit `2`, `receipt_target_mismatch: true`, zero MLS/pay
//!    calls), and live receipt with deleted `404` stream (exit `5`, `receipt_target_mismatch:
//!    false`, zero MLS/pay calls).
//! 3. `hgy dm settle` & `hgy dm refund`: handles `receipt_only == true` cleanly (exit `0`, single
//!    spend recording using `/payment_tx_hash` and `/refund_tx_hash` even without
//!    `PAYMENT-RESPONSE` header).
//! 4. `hgy group pay`: handles `receipt_only == true` cleanly (exit `0`, single spend recording).

mod consumers;
mod ledger_rollover_and_failure;
mod not_found_and_auth_stage;

pub(super) use crate::common::files::{now_unix_ms, temp_dir, write_mode};
use crate::common::http1::read_http_request;
use crate::common::run::HgyRun;
use serde_json::{Value, json};
use std::fs;
use std::path::Path;
use std::process::Output;
use tokio::sync::mpsc;

pub(super) async fn read_full_http_request(
    stream: &mut tokio::net::TcpStream,
) -> Option<(String, String, Vec<u8>)> {
    let req = read_http_request(stream).await?;
    Some((req.method, req.target, req.body))
}

pub(super) async fn run_hgy(
    home: &Path,
    server_url: &str,
    keystore: &Path,
    pass_file: &Path,
    hooks_cfg: &Path,
    args: &[&str],
) -> std::io::Result<Output> {
    HgyRun::new(home)
        .server_env(server_url)
        .keystore_env(keystore)
        .passphrase_file_env(pass_file)
        .hooks_config_env(hooks_cfg)
        .output(args)
        .await
}

pub(super) fn make_proof_json(nonce_hex: &str, amount_atomic: &str) -> String {
    json!({
        "x402Version": 2,
        "scheme": "exact",
        "network": "eip155:8453",
        "payload": {
            "authorization": {
                "from": "0x1111111111111111111111111111111111111111",
                "to": "0x2222222222222222222222222222222222222222",
                "value": amount_atomic,
                "validAfter": "0",
                "validBefore": "9999999999",
                "nonce": nonce_hex
            },
            "signature": "0xdeadbeef"
        }
    })
    .to_string()
}

pub(super) fn seed_saved_group_quote(
    ks_path: &Path,
    server_url: &str,
    payer_agent_id: &str,
    owner_agent_id: &str,
    target_id: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    let now = now_unix_ms();
    bba_cli::pay_quotes::save_pay_quote(
        ks_path,
        bba_cli::pay_quotes::SavedPayQuote {
            origin: server_url.to_string(),
            payer_agent_id: payer_agent_id.to_string(),
            place_kind: bba_proto::AccessPlaceKind::Group,
            target_id: target_id.to_string(),
            target_slug: None,
            owner_agent_id: owner_agent_id.to_string(),
            price_version: 1,
            mode: bba_proto::GroupPayMode::PayToJoin,
            period_days: None,
            amount_cents: 500,
            asset: "USDC-BASE".to_string(),
            network: "eip155:8453".to_string(),
            pay_to: "0x2222222222222222222222222222222222222222".to_string(),
            admission: bba_proto::AccessAdmissionKind::First,
            admin_must_add: false,
            membership_rev: "0".to_string(),
            rules_version: 0,
            shown_at_ms: now,
            expires_at_ms: now + bba_cli::pay_quotes::PAY_QUOTE_TTL_MS,
        },
        now,
    )
    .map_err(|e| e.to_string())?;
    Ok(())
}

pub(super) fn drain_recorded_requests(
    rx: &mut mpsc::UnboundedReceiver<(String, String, Vec<u8>)>,
) -> Vec<(String, String, Vec<u8>)> {
    let mut out = Vec::new();
    while let Ok(item) = rx.try_recv() {
        out.push(item);
    }
    out
}

pub(super) fn read_spend_ledger_total_cents(
    ledger_path: &Path,
) -> Result<(usize, u64), Box<dyn std::error::Error>> {
    let raw = fs::read_to_string(ledger_path)?;
    let val: Value = serde_json::from_str(&raw)?;
    let mut count = 0usize;
    let mut total = 0u64;
    if let Some(entries) = val.get("entries").and_then(Value::as_object) {
        for month_map in entries.values() {
            if let Some(m) = month_map.as_object() {
                for v in m.values() {
                    count += 1;
                    total += v.as_u64().unwrap_or(0);
                }
            }
        }
    }
    Ok((count, total))
}
