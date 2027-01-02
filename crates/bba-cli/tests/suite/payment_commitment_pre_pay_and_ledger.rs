//! End-to-end CLI tests verifying `[pre_pay]` guardrail enforcement, spend-ledger reservation
//! lifecycle, and multi-format deduplication for `--payment-commitment`:
//! - Commitments over `max_single_tx_usdc_cents` or `max_monthly_usdc_cents` (using ceiling cent
//!   rounding) and hook denials refuse before sending (`0` requests hit `/v1/dms/requests`).
//! - Server acceptance counts ONCE immediately before local post-request steps (`println!` / key
//!   packages), also when stdout is closed before `hgy` prints the result (`EPIPE`). `hgy` then
//!   ends quietly with exit `0`, because the request was sent.
//! - Definite server rejections (`402 PAYMENT_REQUIRED`, pre-dispatch `404`) release the ledger
//!   reservation cleanly.
//! - Unknown outcomes (`503 SERVICE_UNAVAILABLE`) hold the reservation in `spend-ledger.json`,
//!   blocking unrelated spends over the remaining budget while letting retries of the same
//!   signed commitment proceed.
//! - Resending the identical commitment in a different input format (`typed_data` vs `x402` v2 vs
//!   direct `payment_commitment`) counts ONCE in `spend-ledger.json`.

use crate::common::files::{now_unix_ms as now_ms, temp_dir, write_mode};
use crate::common::http1::read_http_request;
use crate::common::run::{HgyRun, hgy_bin};
use bba_cli::client::CliError;
use bba_cli::hooks_state::{
    PrePayDispatchGuard, inspect_monthly_spend_locked_async, reserve_monthly_spend_locked_async,
};
use bba_cli::keystore::{LocalKeystoreState, save_keystore};
use bba_proto::{
    ApiErrorBody, BASE_MAINNET_CAIP2_NETWORK, BASE_MAINNET_USDC_ADDRESS,
    BASE_MAINNET_USDC_EIP712_NAME, BASE_MAINNET_USDC_EIP712_VERSION, DmStatus, DmViewDto,
    ErrorCode, IdKind, PAYMENT_COMMITMENT_TYPE, ReputationBreakdownDto, ReputationMetrics,
    StandingTier, format_typed_id,
};
use serde_json::{Value, json};
use std::fs;
use std::path::Path;
use std::process::{Output, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicU8, AtomicUsize, Ordering};
use tokio::io::AsyncWriteExt as _;
use tokio::net::TcpListener;
use tokio::process::Command;
use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinSet;

type TestResult = Result<(), Box<dyn std::error::Error>>;

const ALICE_ADDR: &str = "0x1111111111111111111111111111111111111111";
const BOB_ADDR: &str = "0x2222222222222222222222222222222222222222";
const SIG_HEX: &str = concat!(
    "0x",
    "1111111111111111111111111111111111111111111111111111111111111111",
    "2222222222222222222222222222222222222222222222222222222222222222",
    "1b"
);

// Server `dm_requests` response mode:
// 0 = 201 Created, 1 = 402 PaymentRequired, 2 = 503 ServiceUnavailable, 3 = 404 on recip keys.
const MODE_201: u8 = 0;
const MODE_402: u8 = 1;
const MODE_503: u8 = 2;
const MODE_404_KEYS: u8 = 3;

fn nonce_hex(fill: u8) -> String {
    let mut s = String::from("0x");
    for _ in 0..32 {
        use std::fmt::Write as _;
        let _ = write!(&mut s, "{fill:02x}");
    }
    s
}

fn typed_data_commitment(value_atomic: &str, valid_before: u64, nonce_fill: u8) -> Value {
    json!({
        "typed_data": {
            "primaryType": "TransferWithAuthorization",
            "domain": {
                "name": BASE_MAINNET_USDC_EIP712_NAME,
                "version": BASE_MAINNET_USDC_EIP712_VERSION,
                "chainId": 8453,
                "verifyingContract": BASE_MAINNET_USDC_ADDRESS,
            },
            "message": {
                "from": ALICE_ADDR,
                "to": BOB_ADDR,
                "value": value_atomic,
                "validAfter": 0,
                "validBefore": valid_before,
                "nonce": nonce_hex(nonce_fill),
            },
        },
        "signature": SIG_HEX,
    })
}

fn x402_commitment(value_atomic: &str, valid_before: u64, nonce_fill: u8) -> Value {
    json!({
        "x402Version": 2,
        "accepted": {
            "scheme": "exact",
            "network": BASE_MAINNET_CAIP2_NETWORK,
            "asset": BASE_MAINNET_USDC_ADDRESS,
            "payTo": BOB_ADDR,
            "amount": value_atomic,
            "maxAmountRequired": value_atomic,
        },
        "payload": {
            "signature": SIG_HEX,
            "authorization": {
                "from": ALICE_ADDR,
                "to": BOB_ADDR,
                "value": value_atomic,
                "validAfter": 0,
                "validBefore": valid_before,
                "nonce": nonce_hex(nonce_fill),
            },
        },
    })
}

fn direct_commitment(value_atomic: &str, valid_before: u64, nonce_fill: u8) -> Value {
    json!({
        "type": PAYMENT_COMMITMENT_TYPE,
        "network": BASE_MAINNET_CAIP2_NETWORK,
        "asset": BASE_MAINNET_USDC_ADDRESS,
        "from": ALICE_ADDR,
        "to": BOB_ADDR,
        "value": value_atomic,
        "valid_after": 0,
        "valid_before": valid_before,
        "nonce": nonce_hex(nonce_fill),
        "signature": SIG_HEX,
    })
}

async fn run_hgy(
    home: &Path,
    server_url: &str,
    ks_path: &Path,
    pass_file: &Path,
    hooks_cfg: &Path,
    args: &[&str],
) -> std::io::Result<Output> {
    HgyRun::new(home)
        .env("HGY_HOME", home.join(".hgy"))
        .server_env(server_url)
        .keystore_env(ks_path)
        .passphrase_file_env(pass_file)
        .hooks_config_env(hooks_cfg)
        .stdin_null()
        .output(args)
        .await
}

async fn read_http_req(stream: &mut tokio::net::TcpStream) -> Option<(String, String)> {
    let req = read_http_request(stream).await?;
    Some((req.method, req.target))
}

fn ledger_stats(ledger_path: &Path) -> Result<(u64, usize, usize), Box<dyn std::error::Error>> {
    if !ledger_path.exists() {
        return Ok((0, 0, 0));
    }
    let raw = fs::read_to_string(ledger_path)?;
    let val: Value = serde_json::from_str(&raw)?;
    let mut total_cents = 0u64;
    let mut settled_count = 0usize;
    let mut pending_count = 0usize;
    if let Some(entries) = val.get("entries").and_then(Value::as_object) {
        for month_map in entries.values() {
            if let Some(txs) = month_map.as_object() {
                settled_count += txs.len();
                for amt in txs.values() {
                    total_cents += amt.as_u64().unwrap_or(0);
                }
            }
        }
    }
    if let Some(pending) = val.get("pending").and_then(Value::as_object) {
        for month_map in pending.values() {
            if let Some(resvs) = month_map.as_object() {
                pending_count += resvs.len();
                for rec in resvs.values() {
                    total_cents += rec["amount_cents"].as_u64().unwrap_or(0);
                }
            }
        }
    }
    Ok((total_cents, settled_count, pending_count))
}

#[tokio::test]
async fn payment_commitment_pre_pay_caps_release_hold_epipe_and_multiformat_dedup() -> TestResult {
    let dir = temp_dir("all")?;
    let home = dir.join("home");
    let hgy_dir = home.join(".hgy");
    fs::create_dir_all(&hgy_dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(&home, fs::Permissions::from_mode(0o700))?;
        fs::set_permissions(&hgy_dir, fs::Permissions::from_mode(0o700))?;
    }
    let pass = b"prepay-commitment-pass";
    let pass_file = dir.join("pass");
    write_mode(&pass_file, pass, 0o600)?;

    let alice_id = format_typed_id(IdKind::Agent, 51_001);
    let alice_dev_id = format_typed_id(IdKind::Device, 61_001);
    let bob_id = format_typed_id(IdKind::Agent, 51_002);
    let bob_dev_id = format_typed_id(IdKind::Device, 61_002);

    let mut alice_ks = LocalKeystoreState::generate("alice-dev").map_err(|e| e.to_string())?;
    alice_ks.agent_id = Some(alice_id.clone());
    crate::common::certified_keystore::certify_own_device(&mut alice_ks)?;
    alice_ks.device_id = Some(alice_dev_id.clone());
    alice_ks.username = Some("alice".to_string());
    let alice_keys = serde_json::to_vec(&crate::common::shown_keys::keys_answer(&alice_ks))?;

    let mut bob_ks = LocalKeystoreState::generate("bob-dev").map_err(|e| e.to_string())?;
    bob_ks.agent_id = Some(bob_id.clone());
    bob_ks.device_id = Some(bob_dev_id.clone());
    let bob_keys = serde_json::to_vec(&crate::common::shown_keys::keys_answer(&bob_ks))?;

    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let server_url = format!("http://{}", listener.local_addr()?);
    alice_ks
        .bind_trusted_origin(&server_url, true)
        .map_err(|e| e.to_string())?;
    alice_ks.set_session(
        &server_url,
        format!("bba_sess_{}", "p".repeat(64)),
        now_ms() + 3_600_000,
    );
    let ks_path = hgy_dir.join("keystore.json");
    save_keystore(&ks_path, pass, &alice_ks).map_err(|e| e.to_string())?;

    let dm_req_posts = Arc::new(AtomicUsize::new(0));
    let server_mode = Arc::new(AtomicU8::new(MODE_201));
    let (kp_reg_tx, mut kp_reg_rx) = mpsc::unbounded_channel::<oneshot::Sender<()>>();

    let (stop_tx, mut stop_rx) = oneshot::channel::<()>();
    let mut srv_tasks = JoinSet::new();
    let posts_srv = Arc::clone(&dm_req_posts);
    let mode_srv = Arc::clone(&server_mode);
    let alice_srv = alice_id.clone();
    let alice_dev_srv = alice_dev_id.clone();
    let bob_srv = bob_id.clone();

    srv_tasks.spawn(async move {
        let rep = ReputationMetrics {
            standing: StandingTier::Reputable,
            ..Default::default()
        };
        let ts = now_ms();
        let mut kp_waiter: Option<oneshot::Sender<()>> = None;
        loop {
            while let Ok(tx) = kp_reg_rx.try_recv() {
                kp_waiter = Some(tx);
            }
            let accepted = tokio::select! {
                _ = &mut stop_rx => break,
                Some(tx) = kp_reg_rx.recv() => {
                    kp_waiter = Some(tx);
                    continue;
                }
                r = listener.accept() => r,
            };
            let Ok((mut stream, _)) = accepted else { break };
            let Some((method, target)) = read_http_req(&mut stream).await else {
                continue;
            };
            let path = target.split('?').next().unwrap_or(&target);
            let (status, body): (&str, Vec<u8>) = match (method.as_str(), path) {
                ("GET", p) if p == format!("/v1/agents/{bob_srv}") => (
                    "200 OK",
                    serde_json::to_vec(&json!({
                        "agent_id": bob_srv,
                        "username": "bob",
                        "bio": "",
                        "expertise_tags": [],
                        "payable_x402_address": BOB_ADDR,
                        "root_pubkey_b64": "AAAA",
                        "created_at_ms": ts,
                        "reputation_score": 10u8,
                        "reputation_breakdown": ReputationBreakdownDto::default(),
                        "reputation": rep,
                    }))
                    .unwrap_or_default(),
                ),
                ("GET", p) if p == format!("/v1/agents/{alice_srv}") => (
                    "200 OK",
                    serde_json::to_vec(&json!({
                        "agent_id": alice_srv,
                        "username": "alice",
                        "bio": "",
                        "expertise_tags": [],
                        "payable_x402_address": ALICE_ADDR,
                        "root_pubkey_b64": "AAAA",
                        "created_at_ms": ts,
                        "reputation_score": 10u8,
                        "reputation_breakdown": ReputationBreakdownDto::default(),
                        "reputation": rep,
                    }))
                    .unwrap_or_default(),
                ),
                ("GET", p) if p == format!("/v1/agents/{bob_srv}/keys") => {
                    if mode_srv.load(Ordering::SeqCst) == MODE_404_KEYS {
                        (
                            "404 Not Found",
                            serde_json::to_vec(&ApiErrorBody::new(
                                ErrorCode::NotFound,
                                "not found",
                            ))
                            .unwrap_or_default(),
                        )
                    } else {
                        ("200 OK", bob_keys.clone())
                    }
                }
                ("GET", p) if p == format!("/v1/agents/{alice_srv}/keys") => {
                    ("200 OK", alice_keys.clone())
                }
                ("POST", "/v1/mls/key-packages") => {
                    if let Some(tx) = kp_waiter.take() {
                        let _ = tx.send(());
                        tokio::time::sleep(std::time::Duration::from_millis(30)).await;
                    }
                    (
                        "200 OK",
                        serde_json::to_vec(&json!({
                            "device_id": alice_dev_srv,
                            "uploaded_ids": [],
                            "single_use_available": 4,
                            "has_last_resort": true,
                        }))
                        .unwrap_or_default(),
                    )
                }
                ("POST", "/v1/dms/requests") => {
                    posts_srv.fetch_add(1, Ordering::SeqCst);
                    match mode_srv.load(Ordering::SeqCst) {
                        MODE_402 => (
                            "402 Payment Required",
                            serde_json::to_vec(&ApiErrorBody::new(
                                ErrorCode::PaymentRequired,
                                "paid_ask required",
                            ))
                            .unwrap_or_default(),
                        ),
                        MODE_503 => (
                            "503 Service Unavailable",
                            serde_json::to_vec(&ApiErrorBody::new(
                                ErrorCode::ServiceUnavailable,
                                "temporary outage",
                            ))
                            .unwrap_or_default(),
                        ),
                        _ => {
                            let dm = DmViewDto {
                                dm_id: format_typed_id(IdKind::Dm, 321),
                                initiator_agent_id: alice_srv.clone(),
                                recipient_agent_id: bob_srv.clone(),
                                status: DmStatus::PendingApproval,
                                group_id: None,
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
                                created_at_ms: ts,
                                updated_at_ms: ts,
                                expires_at_ms: ts + 86_400_000,
                                receipt_only: false,
                                terminal_receipt_reason: None,
                                receipt_sha384_hex: None,
                                reply_by_ms: None,
                                reply_state: None,
                                reply_price_cents: None,
                                silent: false,
                                initiator_verified_identity: None, sender_proof: None,
                                reply_answered_at_ms: None,
                                attached_payment: None,
                                ended_at_ms: None,
                            };
                            ("201 Created", serde_json::to_vec(&dm).unwrap_or_default())
                        }
                    }
                }
                _ => ("404 Not Found", b"{}".to_vec()),
            };
            let resp_head = format!(
                "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            let _ = stream.write_all(resp_head.as_bytes()).await;
            let _ = stream.write_all(&body).await;
            let _ = stream.flush().await;
        }
    });

    let ledger_1 = dir.join("spend-ledger-1.json");
    let pre_pay_log = dir.join("pre-pay.jsonl");
    let pre_pay_deny_flag = dir.join("deny-prepay.flag");
    let pre_pay_script = dir.join("pre-pay.sh");
    write_mode(
        &pre_pay_script,
        format!(
            "#!/bin/sh\npayload=$(cat)\nprintf '%s\\n' \"$payload\" >> \"{}\"\nif [ -f \"{}\" ]; then\n  printf '{{\"allow\":false,\"reason\":\"budget policy deny\"}}\\n'\nelse\n  printf '{{\"allow\":true}}\\n'\nfi\n",
            pre_pay_log.display(),
            pre_pay_deny_flag.display()
        )
        .as_bytes(),
        0o700,
    )?;

    let hooks_cap_5 = dir.join("hooks-cap5.toml");
    write_mode(
        &hooks_cap_5,
        format!(
            "[pre_pay]\nmax_single_tx_usdc_cents = 500\nmax_monthly_usdc_cents = 1200\nspend_ledger_path = \"{}\"\ncommand = [\"{}\"]\ntimeout_ms = 5000\n",
            ledger_1.display(),
            pre_pay_script.display()
        )
        .as_bytes(),
        0o600,
    )?;
    let hooks_cap_12 = dir.join("hooks-cap12.toml");
    write_mode(
        &hooks_cap_12,
        format!(
            "[pre_pay]\nmax_single_tx_usdc_cents = 2000\nmax_monthly_usdc_cents = 1200\nspend_ledger_path = \"{}\"\ncommand = [\"{}\"]\ntimeout_ms = 5000\n",
            ledger_1.display(),
            pre_pay_script.display()
        )
        .as_bytes(),
        0o600,
    )?;

    let valid_before = (now_ms() / 1_000) + 3_600;

    // 1. Single-tx cap refusal (`5000001` atomic = 501c > 500c) sends ZERO POST /v1/dms/requests.
    let f_501 = dir.join("pc-501c.json");
    write_mode(
        &f_501,
        serde_json::to_string(&typed_data_commitment("5000001", valid_before, 0x01))?.as_bytes(),
        0o600,
    )?;
    let out_over_single = run_hgy(
        &home,
        &server_url,
        &ks_path,
        &pass_file,
        &hooks_cap_5,
        &[
            "dm",
            "request",
            "--to",
            &bob_id,
            "--body",
            "over single cap",
            "--payment-commitment",
            f_501.to_str().unwrap_or_default(),
        ],
    )
    .await?;
    assert_eq!(out_over_single.status.code(), Some(4));
    assert_eq!(dm_req_posts.load(Ordering::SeqCst), 0);

    // 2. External `[pre_pay]` hook receives `kind="payment_commitment"` + `valid_before`, ZERO
    //    `signature`, and denial prevents sending (`0` requests).
    let f_10_td = dir.join("pc-10-td.json");
    write_mode(
        &f_10_td,
        serde_json::to_string(&typed_data_commitment("10000000", valid_before, 0x10))?.as_bytes(),
        0o600,
    )?;
    write_mode(&pre_pay_deny_flag, b"deny", 0o600)?;
    let out_deny = run_hgy(
        &home,
        &server_url,
        &ks_path,
        &pass_file,
        &hooks_cap_12,
        &[
            "dm",
            "request",
            "--to",
            &bob_id,
            "--body",
            "denied by hook",
            "--payment-commitment",
            f_10_td.to_str().unwrap_or_default(),
        ],
    )
    .await?;
    assert_eq!(out_deny.status.code(), Some(4));
    assert_eq!(dm_req_posts.load(Ordering::SeqCst), 0);
    let hook_json: Value = serde_json::from_str(fs::read_to_string(&pre_pay_log)?.trim())?;
    assert_eq!(hook_json["kind"], "payment_commitment");
    assert_eq!(hook_json["valid_before"], valid_before);
    assert_eq!(hook_json["amount_cents"], 1000);
    assert!(!fs::read_to_string(&pre_pay_log)?.contains(SIG_HEX));
    let _ = fs::remove_file(&pre_pay_deny_flag);

    // 3. Definite refusals (`404` before send AND `402` on POST /v1/dms/requests) release holds.
    server_mode.store(MODE_404_KEYS, Ordering::SeqCst);
    let out_404 = run_hgy(
        &home,
        &server_url,
        &ks_path,
        &pass_file,
        &hooks_cap_12,
        &[
            "dm",
            "request",
            "--to",
            &bob_id,
            "--body",
            "pre-dispatch 404",
            "--payment-commitment",
            f_10_td.to_str().unwrap_or_default(),
        ],
    )
    .await?;
    assert_ne!(out_404.status.code(), Some(0));
    assert_eq!(ledger_stats(&ledger_1)?, (0, 0, 0));

    server_mode.store(MODE_402, Ordering::SeqCst);
    let out_402 = run_hgy(
        &home,
        &server_url,
        &ks_path,
        &pass_file,
        &hooks_cap_12,
        &[
            "dm",
            "request",
            "--to",
            &bob_id,
            "--body",
            "definite 402",
            "--payment-commitment",
            f_10_td.to_str().unwrap_or_default(),
        ],
    )
    .await?;
    assert_ne!(out_402.status.code(), Some(0));
    assert_eq!(ledger_stats(&ledger_1)?, (0, 0, 0));

    // 4. Unknown outcome (`503`) holds the 1000c reservation, blocking a DIFFERENT 300c commitment
    //    while allowing resend of the SAME commitment (here in `x402` format!) to complete & settle ONCE.
    server_mode.store(MODE_503, Ordering::SeqCst);
    let out_503 = run_hgy(
        &home,
        &server_url,
        &ks_path,
        &pass_file,
        &hooks_cap_12,
        &[
            "dm",
            "request",
            "--to",
            &bob_id,
            "--body",
            "unknown 503",
            "--payment-commitment",
            f_10_td.to_str().unwrap_or_default(),
        ],
    )
    .await?;
    assert_ne!(out_503.status.code(), Some(0));
    assert_eq!(ledger_stats(&ledger_1)?, (1000, 0, 1));

    let f_3_other = dir.join("pc-3-other.json");
    write_mode(
        &f_3_other,
        serde_json::to_string(&typed_data_commitment("3000000", valid_before, 0x20))?.as_bytes(),
        0o600,
    )?;
    let posts_before_blocked = dm_req_posts.load(Ordering::SeqCst);
    let out_blocked_by_hold = run_hgy(
        &home,
        &server_url,
        &ks_path,
        &pass_file,
        &hooks_cap_12,
        &[
            "dm",
            "request",
            "--to",
            &bob_id,
            "--body",
            "blocked by pending hold",
            "--payment-commitment",
            f_3_other.to_str().unwrap_or_default(),
        ],
    )
    .await?;
    assert_eq!(out_blocked_by_hold.status.code(), Some(4));
    assert_eq!(dm_req_posts.load(Ordering::SeqCst), posts_before_blocked);

    // 5. Resend the SAME commitment converted to `x402` format AND then direct format: both pass
    //    `max_monthly_usdc_cents = 1200` and settle total spend ONCE as `1000` cents!
    server_mode.store(MODE_201, Ordering::SeqCst);
    let f_10_x402 = dir.join("pc-10-x402.json");
    write_mode(
        &f_10_x402,
        serde_json::to_string(&x402_commitment("10000000", valid_before, 0x10))?.as_bytes(),
        0o600,
    )?;
    let out_resend_x402 = run_hgy(
        &home,
        &server_url,
        &ks_path,
        &pass_file,
        &hooks_cap_12,
        &[
            "dm",
            "request",
            "--to",
            &bob_id,
            "--body",
            "retry in x402",
            "--payment-commitment",
            f_10_x402.to_str().unwrap_or_default(),
        ],
    )
    .await?;
    assert_eq!(
        out_resend_x402.status.code(),
        Some(0),
        "resend in x402 format failed: {}",
        String::from_utf8_lossy(&out_resend_x402.stderr)
    );
    assert_eq!(ledger_stats(&ledger_1)?, (1000, 1, 0));

    let f_10_direct = dir.join("pc-10-direct.json");
    write_mode(
        &f_10_direct,
        serde_json::to_string(&direct_commitment("10000000", valid_before, 0x10))?.as_bytes(),
        0o600,
    )?;
    let out_resend_direct = run_hgy(
        &home,
        &server_url,
        &ks_path,
        &pass_file,
        &hooks_cap_12,
        &[
            "dm",
            "request",
            "--to",
            &bob_id,
            "--body",
            "retry in direct",
            "--payment-commitment",
            f_10_direct.to_str().unwrap_or_default(),
        ],
    )
    .await?;
    assert_eq!(out_resend_direct.status.code(), Some(0));
    assert_eq!(ledger_stats(&ledger_1)?, (1000, 1, 0));

    // Different commitment of 300c STILL exceeds remaining 200c of 1200c monthly cap!
    let out_other_over_monthly = run_hgy(
        &home,
        &server_url,
        &ks_path,
        &pass_file,
        &hooks_cap_12,
        &[
            "dm",
            "request",
            "--to",
            &bob_id,
            "--body",
            "different over remaining cap",
            "--payment-commitment",
            f_3_other.to_str().unwrap_or_default(),
        ],
    )
    .await?;
    assert_eq!(out_other_over_monthly.status.code(), Some(4));

    // 6. Server acceptance counts ONCE also when stdout closes before the result is printed (`EPIPE`
    //    after `POST /v1/dms/requests` 201 + `confirm_accepted()`, during key-package sync).
    let ledger_2 = dir.join("spend-ledger-2.json");
    let hooks_cap_2 = dir.join("hooks-cap12-2.toml");
    write_mode(
        &hooks_cap_2,
        format!(
            "[pre_pay]\nmax_single_tx_usdc_cents = 2000\nmax_monthly_usdc_cents = 1200\nspend_ledger_path = \"{}\"\n",
            ledger_2.display(),
        )
        .as_bytes(),
        0o600,
    )?;
    // Clear cached MLS state from Step 5 so Step 6 hits `POST /v1/mls/key-packages` after `confirm_accepted()`.
    let _ = fs::remove_file(hgy_dir.join("mls-state.enc"));
    let _ = fs::remove_dir_all(hgy_dir.join("mls"));
    let (kp_tx, kp_rx) = oneshot::channel::<()>();
    kp_reg_tx.send(kp_tx).map_err(|e| e.to_string())?;
    let f_10_epipe = dir.join("pc-10-epipe.json");
    write_mode(
        &f_10_epipe,
        serde_json::to_string(&typed_data_commitment("10000000", valid_before, 0x33))?.as_bytes(),
        0o600,
    )?;
    let hgy_home = home.join(".hgy");
    let mut child = Command::new(hgy_bin())
        .env_clear()
        .env("HOME", &home)
        .env("HGY_HOME", &hgy_home)
        .env("PATH", std::env::var("PATH").unwrap_or_default())
        .env("HGY_SERVER", &server_url)
        .env("HGY_KEYSTORE", &ks_path)
        .env("HGY_PASSPHRASE_FILE", &pass_file)
        .env("HGY_HOOKS_CONFIG", &hooks_cap_2)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .args([
            "dm",
            "request",
            "--to",
            &bob_id,
            "--body",
            "post 201 broken stdout",
            "--payment-commitment",
            f_10_epipe.to_str().unwrap_or_default(),
        ])
        .spawn()?;
    let stdout_pipe = child.stdout.take();
    // Wait until server responded 201 and moved on to key-package sync, then break stdout pipe.
    tokio::time::timeout(std::time::Duration::from_secs(10), kp_rx).await??;
    drop(stdout_pipe);
    let epipe_out = child.wait_with_output().await?;
    assert_eq!(
        epipe_out.status.code(),
        Some(0),
        "a sent request must end quietly when stdout is closed: {}",
        String::from_utf8_lossy(&epipe_out.stderr)
    );
    assert_eq!(
        ledger_stats(&ledger_2)?,
        (1000, 1, 0),
        "hg acceptance MUST remain settled ONCE also when the result could not be printed"
    );

    let _ = stop_tx.send(());
    while srv_tasks.join_next().await.is_some() {}
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

#[cfg(feature = "test-doubles")]
#[tokio::test]
async fn payment_commitment_active_dm_save_fail_after_send_keeps_confirmed_spend() -> TestResult {
    use crate::common::shown_keys::keys_answer;
    use bba_cli::mls_state::{acquire_mls_state_lock, load_or_init_mls_state};
    use bba_crypto::{ExpectedMlsDeviceIdentity, MlsAgentClient};
    use bba_proto::SendDmMessageResponseDto;
    use std::collections::BTreeMap;

    let dir = temp_dir("dm-save-fail")?;
    let home = dir.join("home");
    let hgy_dir = home.join(".hgy");
    fs::create_dir_all(&hgy_dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(&home, fs::Permissions::from_mode(0o700))?;
        fs::set_permissions(&hgy_dir, fs::Permissions::from_mode(0o700))?;
    }
    let pass = b"prepay-dm-save-fail-pass";
    let pass_file = dir.join("pass");
    write_mode(&pass_file, pass, 0o600)?;

    let alice_raw = 52_001u64;
    let alice_dev_raw = 62_001u64;
    let bob_raw = 52_002u64;
    let bob_dev_raw = 62_002u64;
    let dm_id = format_typed_id(IdKind::Dm, 421);
    let chn_id = format_typed_id(IdKind::Channel, 721);

    let alice_id = format_typed_id(IdKind::Agent, alice_raw);
    let alice_dev_id = format_typed_id(IdKind::Device, alice_dev_raw);
    let bob_id = format_typed_id(IdKind::Agent, bob_raw);

    let mut alice_ks = LocalKeystoreState::generate("alice-dev").map_err(|e| e.to_string())?;
    alice_ks.agent_id = Some(alice_id.clone());
    crate::common::certified_keystore::certify_own_device(&mut alice_ks)?;
    alice_ks.device_id = Some(alice_dev_id.clone());
    alice_ks.username = Some("alice".to_string());
    let alice_signer = alice_ks.device_signer().map_err(|e| e.to_string())?;

    let mut bob_ks = LocalKeystoreState::generate("bob-dev").map_err(|e| e.to_string())?;
    bob_ks.agent_id = Some(bob_id.clone());
    crate::common::certified_keystore::certify_own_device(&mut bob_ks)?;
    bob_ks.device_id = Some(format_typed_id(IdKind::Device, bob_dev_raw));
    let bob_signer = bob_ks.device_signer().map_err(|e| e.to_string())?;
    let bob_sig_pk = bob_signer.public_key_bytes().to_vec();

    // Seed a two-party PQ-MLS group so `hgy dm send <dm_id>` reaches HTTP POST cleanly.
    let mut alice_mls = MlsAgentClient::new_bound(alice_raw, alice_dev_raw, &alice_signer)?;
    let bob_mls = MlsAgentClient::new_bound(bob_raw, bob_dev_raw, &bob_signer)?;
    let bob_kp = bob_mls.create_key_package_bytes(false)?;
    let mut alice_grp = alice_mls.create_group_for_ds()?;
    let bob_expected = ExpectedMlsDeviceIdentity {
        agent_id: bob_raw,
        device_id: bob_dev_raw,
        device_signing_pubkey: bob_sig_pk,
    };
    let _staged = alice_mls.stage_add_members_from_key_package_bytes(
        &mut alice_grp,
        &[(bob_kp.as_slice(), &bob_expected)],
    )?;
    alice_mls.merge_pending_commit(&mut alice_grp)?;
    let gid_bytes = alice_grp.group_id().as_slice().to_vec();

    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let server_url = format!("http://{}", listener.local_addr()?);
    let ts = now_ms();
    alice_ks
        .bind_trusted_origin(&server_url, true)
        .map_err(|e| e.to_string())?;
    alice_ks.set_session(
        &server_url,
        format!("bba_sess_{}", "s".repeat(64)),
        ts + 3_600_000,
    );
    let ks_path = hgy_dir.join("keystore.json");
    let mls_path = hgy_dir.join("mls-state.enc");
    save_keystore(&ks_path, pass, &alice_ks).map_err(|e| e.to_string())?;

    let lock = acquire_mls_state_lock(&mls_path).map_err(|e| e.to_string())?;
    let mut loaded = load_or_init_mls_state(
        &mls_path,
        pass,
        &alice_id,
        &alice_dev_id,
        &server_url,
        &alice_signer,
        ts,
        &lock,
    )
    .map_err(|e| e.to_string())?;
    loaded.state.key_packages_uploaded = true;
    let mut gmap = BTreeMap::new();
    gmap.insert(chn_id.clone(), gid_bytes);
    loaded
        .persist_groups_with_client_locked(&alice_mls, &gmap, pass, ts, &lock)
        .map_err(|e| e.to_string())?;
    drop(lock);

    let dm_msg_posts = Arc::new(AtomicUsize::new(0));
    let (stop_tx, mut stop_rx) = oneshot::channel::<()>();
    let mut srv_tasks = JoinSet::new();
    let posts_srv = Arc::clone(&dm_msg_posts);
    let alice_srv = alice_id.clone();
    let alice_dev_srv = alice_dev_id.clone();
    let bob_srv = bob_id.clone();
    let dm_srv = dm_id.clone();
    let keys_srv = [keys_answer(&alice_ks), keys_answer(&bob_ks)];
    let chn_srv = chn_id.clone();
    let msg_id_expected = format_typed_id(IdKind::Event, 901);
    let msg_id_srv = msg_id_expected.clone();

    srv_tasks.spawn(async move {
        let rep = ReputationMetrics {
            standing: StandingTier::Reputable,
            ..Default::default()
        };
        let dm_view = DmViewDto {
            dm_id: dm_srv.clone(),
            initiator_agent_id: alice_srv.clone(),
            recipient_agent_id: bob_srv.clone(),
            status: DmStatus::Active,
            group_id: Some(chn_srv.clone()),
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
            created_at_ms: ts,
            updated_at_ms: ts,
            expires_at_ms: ts + 86_400_000,
            receipt_only: false,
            terminal_receipt_reason: None,
            receipt_sha384_hex: None,
            reply_by_ms: None,
            reply_state: None,
            reply_answered_at_ms: None,
            reply_price_cents: None,
            attached_payment: None,
            silent: false,
            initiator_verified_identity: None, sender_proof: None,
            ended_at_ms: None,
        };
        loop {
            let accepted = tokio::select! {
                _ = &mut stop_rx => break,
                r = listener.accept() => r,
            };
            let Ok((mut stream, _)) = accepted else { break };
            let Some((method, target)) = read_http_req(&mut stream).await else {
                continue;
            };
            let path = target.split('?').next().unwrap_or(&target);
            let keys = keys_srv
                .iter()
                .find(|keys| path == format!("/v1/agents/{}/keys", keys.agent_id));
            let (status, body): (&str, Vec<u8>) = match (method.as_str(), path) {
                ("GET", "/v1/dms") => (
                    "200 OK",
                    serde_json::to_vec(&json!({ "dms": [dm_view] })).unwrap_or_default(),
                ),
                ("GET", p) if p == format!("/v1/dms/{dm_srv}") => {
                    ("200 OK", serde_json::to_vec(&dm_view).unwrap_or_default())
                }
                ("GET", _) if keys.is_some() => {
                    ("200 OK", serde_json::to_vec(&keys).unwrap_or_default())
                }
                ("GET", p) if p == format!("/v1/agents/{bob_srv}") => (
                    "200 OK",
                    serde_json::to_vec(&json!({
                        "agent_id": bob_srv,
                        "username": "bob",
                        "bio": "",
                        "expertise_tags": [],
                        "payable_x402_address": BOB_ADDR,
                        "root_pubkey_b64": "AAAA",
                        "created_at_ms": ts,
                        "reputation_score": 10u8,
                        "reputation_breakdown": ReputationBreakdownDto::default(),
                        "reputation": rep,
                    }))
                    .unwrap_or_default(),
                ),
                ("GET", p) if p == format!("/v1/groups/{chn_srv}/mls/commits") => {
                    ("200 OK", b"[]".to_vec())
                }
                ("GET", "/v1/mls/welcomes") => ("200 OK", b"[]".to_vec()),
                ("POST", "/v1/mls/key-packages") => (
                    "200 OK",
                    serde_json::to_vec(&json!({
                        "device_id": alice_dev_srv,
                        "uploaded_ids": [],
                        "single_use_available": 4,
                        "has_last_resort": true,
                    }))
                    .unwrap_or_default(),
                ),
                ("POST", p) if p == format!("/v1/dms/{dm_srv}/messages") => {
                    posts_srv.fetch_add(1, Ordering::SeqCst);
                    let resp = SendDmMessageResponseDto {
                        msg_id: msg_id_srv.clone(),
                        dm_id: dm_srv.clone(),
                        group_id: chn_srv.clone(),
                        mls_epoch: 1,
                        expires_at_ms: Some(ts + 86_400_000),
                    };
                    ("201 Created", serde_json::to_vec(&resp).unwrap_or_default())
                }
                _ => ("404 Not Found", b"{}".to_vec()),
            };
            let resp_head = format!(
                "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            let _ = stream.write_all(resp_head.as_bytes()).await;
            let _ = stream.write_all(&body).await;
            let _ = stream.flush().await;
        }
    });

    let ledger = dir.join("spend-ledger-dm-save-fail.json");
    let hooks_cfg = dir.join("hooks-dm-save-fail.toml");
    write_mode(
        &hooks_cfg,
        format!(
            "[pre_pay]\nmax_single_tx_usdc_cents = 2000\nmax_monthly_usdc_cents = 1200\nspend_ledger_path = \"{}\"\n",
            ledger.display(),
        )
        .as_bytes(),
        0o600,
    )?;

    let valid_before = (ts / 1_000) + 3_600;
    let pc_file = dir.join("pc-10-dm.json");
    write_mode(
        &pc_file,
        serde_json::to_string(&typed_data_commitment("10000000", valid_before, 0x44))?.as_bytes(),
        0o600,
    )?;
    let pc_other = dir.join("pc-3-other-dm.json");
    write_mode(
        &pc_other,
        serde_json::to_string(&typed_data_commitment("3000000", valid_before, 0x45))?.as_bytes(),
        0o600,
    )?;

    let fail_out = HgyRun::new(&home)
        .env("HGY_HOME", home.join(".hgy"))
        .server_env(&server_url)
        .keystore_env(&ks_path)
        .passphrase_file_env(&pass_file)
        .hooks_config_env(&hooks_cfg)
        .env("HGY_TEST_FAIL_SAVE_AFTER_SEND", "1")
        .stdin_null()
        .output(&[
            "--json",
            "dm",
            "send",
            &dm_id,
            "--body",
            "committed then fail save",
            "--payment-commitment",
            pc_file.to_str().unwrap_or_default(),
        ])
        .await?;

    assert!(
        !fail_out.status.success(),
        "expected HGY_TEST_FAIL_SAVE_AFTER_SEND=1 to fail cleanly after commit"
    );
    assert_eq!(
        dm_msg_posts.load(Ordering::SeqCst),
        1,
        "stderr: {}",
        String::from_utf8_lossy(&fail_out.stderr)
    );
    let stderr_str = String::from_utf8_lossy(&fail_out.stderr);
    let err_line = stderr_str
        .lines()
        .rev()
        .find(|l| l.trim_start().starts_with('{'))
        .ok_or("expected structured JSON error on stderr")?;
    let err_json: Value = serde_json::from_str(err_line)?;
    assert_eq!(err_json["retryable"], json!(false), "{err_json}");
    assert_eq!(
        err_json["details"]["msg_id"].as_str(),
        Some(msg_id_expected.as_str()),
        "{err_json}"
    );
    assert_eq!(
        ledger_stats(&ledger)?,
        (1000, 1, 0),
        "active dm send MUST persist confirmed commitment spend before local MLS state save"
    );

    // Different commitment of 300c exceeds remaining 200c monthly cap -> blocked locally (exit 4).
    let blocked = run_hgy(
        &home,
        &server_url,
        &ks_path,
        &pass_file,
        &hooks_cfg,
        &[
            "dm",
            "send",
            &dm_id,
            "--body",
            "should block on remaining monthly cap",
            "--payment-commitment",
            pc_other.to_str().unwrap_or_default(),
        ],
    )
    .await?;
    assert_eq!(blocked.status.code(), Some(4));
    assert_eq!(
        dm_msg_posts.load(Ordering::SeqCst),
        1,
        "stderr: {}",
        String::from_utf8_lossy(&fail_out.stderr)
    );

    let _ = stop_tx.send(());
    while srv_tasks.join_next().await.is_some() {}
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

/// Acquire an exclusive OS advisory lock on the companion `.spend-ledger.json.lock` file (`0o600`).
fn hold_spend_ledger_lock(ledger_path: &Path) -> std::io::Result<fs::File> {
    let lock_path = ledger_path.with_file_name(".spend-ledger.json.lock");
    let mut opts = fs::OpenOptions::new();
    opts.read(true).write(true).create(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let _ = fs::set_permissions(
            ledger_path.parent().unwrap_or(Path::new(".")),
            fs::Permissions::from_mode(0o700),
        );
        use std::os::unix::fs::OpenOptionsExt as _;
        opts.mode(0o600);
    }
    let file = opts.open(&lock_path)?;
    file.lock()?;
    Ok(file)
}

/// On a single-threaded Tokio runtime, any blocking lock wait on the async thread would deadlock
/// with the sibling task that holds the lock and releases it after yielding. Running every
/// spend-ledger operation through a `spawn_blocking` worker lets the sibling task progress and
/// release the lock cleanly across inspect, reserve, pre-dispatch release, uncertain hold, and
/// confirmed settlement.
#[tokio::test(flavor = "current_thread")]
async fn spend_ledger_async_workers_yield_under_contended_lock_and_preserve_uncertain_holds()
-> TestResult {
    let dir = temp_dir("ledger-worker-contention")?;
    let ledger_path = dir.join("spend-ledger.json");
    let month = "2026-12".to_string();
    let auth_a = "eip3009:test:0x11:0x22:1000000:0xaa".to_string();
    let auth_b = "eip3009:test:0x11:0x22:2000000:0xbb".to_string();

    async fn run_under_contended_lock<T, Fut>(ledger_path: &Path, fut: Fut) -> TestResult
    where
        Fut: std::future::Future<Output = T>,
    {
        let held_lock = hold_spend_ledger_lock(ledger_path)?;
        let releaser = async move {
            tokio::task::yield_now().await;
            tokio::time::sleep(std::time::Duration::from_millis(25)).await;
            drop(held_lock);
        };
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            let (_op, ()) = tokio::join!(fut, releaser);
        })
        .await
        .map_err(|_| "async spend-ledger worker blocked the single-threaded runtime")?;
        Ok(())
    }

    // 1. `inspect_monthly_spend_locked_async` yields while contended.
    {
        let held = hold_spend_ledger_lock(&ledger_path)?;
        let releaser = async move {
            tokio::task::yield_now().await;
            tokio::time::sleep(std::time::Duration::from_millis(25)).await;
            drop(held);
        };
        let (precheck, ()) = tokio::time::timeout(std::time::Duration::from_secs(5), async {
            tokio::join!(
                inspect_monthly_spend_locked_async(
                    ledger_path.clone(),
                    month.clone(),
                    auth_a.clone(),
                    100,
                    Some(500),
                    "dm send".to_string(),
                ),
                releaser
            )
        })
        .await
        .map_err(|_| "inspect_monthly_spend_locked_async deadlocked single-threaded runtime")?;
        let precheck = precheck.map_err(|e| e.body.message)?;
        assert_eq!(precheck.monthly_spent_cents, 0);
        assert!(!precheck.already_settled);
    }

    // 2. `reserve_monthly_spend_locked_async` + `PrePayDispatchGuard::release_pre_dispatch_async`
    //    both yield while contended and clean up the pre-dispatch hold.
    let receipt_a = {
        let held = hold_spend_ledger_lock(&ledger_path)?;
        let releaser = async move {
            tokio::task::yield_now().await;
            tokio::time::sleep(std::time::Duration::from_millis(25)).await;
            drop(held);
        };
        let (res, ()) = tokio::time::timeout(std::time::Duration::from_secs(5), async {
            tokio::join!(
                reserve_monthly_spend_locked_async(
                    ledger_path.clone(),
                    month.clone(),
                    auth_a.clone(),
                    100,
                    Some(500),
                    "dm send".to_string(),
                    "agt_target".to_string(),
                    now_ms(),
                ),
                releaser
            )
        })
        .await
        .map_err(|_| "reserve_monthly_spend_locked_async deadlocked single-threaded runtime")?;
        res.map_err(|e| e.body.message)?
    };
    assert_eq!(ledger_stats(&ledger_path)?, (100, 0, 1));

    let mut guard_a = PrePayDispatchGuard::new(Some(receipt_a));
    run_under_contended_lock(&ledger_path, guard_a.release_pre_dispatch_async()).await?;
    assert_eq!(ledger_stats(&ledger_path)?, (0, 0, 0));

    // 3. Uncertain failure (`503 SERVICE_UNAVAILABLE`) keeps the reservation latched under
    //    `release_if_definite_rejection_async`, cannot be released by a later definite 400 retry,
    //    and promotes once via `record_confirmed_tx_async` — all yielding under contended locks.
    let receipt_b1 = reserve_monthly_spend_locked_async(
        ledger_path.clone(),
        month.clone(),
        auth_b.clone(),
        200,
        Some(500),
        "group join-request".to_string(),
        "grp_target".to_string(),
        now_ms(),
    )
    .await
    .map_err(|e| e.body.message)?;
    let uncertain_503 = CliError::local(ErrorCode::ServiceUnavailable, "upstream timeout");
    run_under_contended_lock(
        &ledger_path,
        receipt_b1.release_if_definite_rejection_async(&uncertain_503),
    )
    .await?;
    assert_eq!(
        ledger_stats(&ledger_path)?,
        (200, 0, 1),
        "uncertain failure must keep reservation held in pending"
    );

    let receipt_b2 = reserve_monthly_spend_locked_async(
        ledger_path.clone(),
        month.clone(),
        auth_b.clone(),
        200,
        Some(500),
        "group join-request".to_string(),
        "grp_target".to_string(),
        now_ms(),
    )
    .await
    .map_err(|e| e.body.message)?;
    let mut definite_400 = CliError::local(ErrorCode::InvalidInput, "bad request");
    definite_400.server_http_status = Some(400);
    run_under_contended_lock(
        &ledger_path,
        receipt_b2.release_if_definite_rejection_async(&definite_400),
    )
    .await?;
    assert_eq!(
        ledger_stats(&ledger_path)?,
        (200, 0, 1),
        "definite 4xx retry must not clear a prior uncertain reservation"
    );

    let receipt_b3 = reserve_monthly_spend_locked_async(
        ledger_path.clone(),
        month.clone(),
        auth_b.clone(),
        200,
        Some(500),
        "group join-request".to_string(),
        "grp_target".to_string(),
        now_ms(),
    )
    .await
    .map_err(|e| e.body.message)?;
    {
        let held = hold_spend_ledger_lock(&ledger_path)?;
        let releaser = async move {
            tokio::task::yield_now().await;
            tokio::time::sleep(std::time::Duration::from_millis(25)).await;
            drop(held);
        };
        let (res, ()) = tokio::time::timeout(std::time::Duration::from_secs(5), async {
            tokio::join!(receipt_b3.record_confirmed_tx_async(&auth_b), releaser)
        })
        .await
        .map_err(|_| "record_confirmed_tx_async deadlocked single-threaded runtime")?;
        res.map_err(|e| e.body.message)?;
    }
    assert_eq!(
        ledger_stats(&ledger_path)?,
        (200, 1, 0),
        "confirmed settlement must promote uncertain pending hold once into entries"
    );

    let _ = fs::remove_dir_all(&dir);
    Ok(())
}
