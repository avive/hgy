//! Integration & unit tests for `pay-quotes.json` and unified `hgy group price|pay|membership`
//! CLI flows (Doc 05 §5):
//! 1. Path resolution (`pay-quotes.json` beside default `keystore.json` vs `<name>.pay-quotes.json`),
//!    mode `0600`, 64-entry oldest-first eviction, expiry purge, and `--wipe-local` ownership check.
//! 2. `hgy group pay <grp_id>` without `--proof` saves the `402` `details.challenge` quote;
//!    `--proof` with missing quote, expired quote, mismatched payee, or mismatched amount exits
//!    `2` with ZERO HTTP calls.
//! 3. Retryable errors (`503 SERVICE_UNAVAILABLE`, `409 OPERATION_PENDING` `settlement`) KEEP the
//!    saved quote; definitive refusals (`409 STALE_VERSION`) and `200` settlement REMOVE it.
//! 4. After `200` settlement: prints receipt first, stops if `receipt_only == true` (zero
//!    `/membership` request), else fetches `/membership` and treats a `/membership` failure as a
//!    stderr warning only (exit `0`).
//! 5. `hgy group price` auto-retries once on `409 STALE_VERSION` (`object = "access_price"`) when
//!    `--expected-version` is omitted, and does NOT retry when `--expected-version` is explicit.

use crate::common::files::{now_unix_ms as now_ms, temp_dir, write_mode};
use crate::common::http1::{is_inbox_hint_probe, read_http_request, write_inbox_hint_not_found};
use crate::common::run::HgyRun;
use bba_cli::keystore::{LocalKeystoreState, save_keystore};
use bba_cli::mls_state::LocalFileWipeOutcome;
use bba_cli::pay_quotes::{
    MAX_SAVED_PAY_QUOTES, PAY_QUOTE_TTL_MS, SavedPayQuote, load_and_verify_quote_for_proof,
    load_and_verify_quote_for_proof_async, remove_pay_quote_async, resolve_pay_quotes_path,
    save_pay_quote, save_pay_quote_async, wipe_pay_quotes_if_owned,
};
use bba_cli::resolve_authoritative_payment_details;
use bba_proto::{
    AccessAdmissionKind, AccessPassDto, AccessPlaceKind, AccessPriceDto, ApiErrorBody,
    ErrorChallengeDetailsDto, ErrorCode, ErrorDetailsDto, GroupMembershipDto, GroupPayMode, IdKind,
    PayAccessRequestDto, SetAccessPriceRequestDto, format_typed_id,
};
use serde_json::{Value, json};
use std::fs;
use std::path::Path;
use std::process::Output;
use std::sync::Arc;
use std::sync::atomic::{AtomicU8, AtomicUsize, Ordering};
use tokio::io::AsyncWriteExt as _;
use tokio::net::TcpListener;
use tokio::sync::mpsc;
use tokio::task::JoinSet;

fn make_eip3009_proof(nonce_hex: &str, to: &str, amount_atomic: &str) -> String {
    json!({
        "x402Version": 2,
        "scheme": "exact",
        "network": "eip155:8453",
        "payload": {
            "authorization": {
                "from": "0x1111111111111111111111111111111111111111",
                "to": to,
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

async fn read_http_req(stream: &mut tokio::net::TcpStream) -> Option<(String, String, Vec<u8>)> {
    let req = read_http_request(stream).await?;
    Some((req.method, req.target, req.body))
}

async fn run_hgy(
    home: &Path,
    server_url: &str,
    keystore: &Path,
    pass_file: &Path,
    args: &[&str],
) -> std::io::Result<Output> {
    HgyRun::new(home)
        .server_env(server_url)
        .keystore_env(keystore)
        .passphrase_file_env(pass_file)
        .output(args)
        .await
}

#[test]
fn pay_quotes_store_paths_cap_64_expiry_purge_and_owned_wipe()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = temp_dir("unit")?;
    let default_ks = dir.join("keystore.json");
    let named_ks = dir.join("alt-agent.json");
    assert_eq!(
        resolve_pay_quotes_path(&default_ks),
        dir.join("pay-quotes.json")
    );
    assert_eq!(
        resolve_pay_quotes_path(&named_ks),
        dir.join("alt-agent.json.pay-quotes.json")
    );

    let origin_a = "https://a.hyperground.test";
    let origin_b = "https://b.hyperground.test";
    let payer_a = format_typed_id(IdKind::Agent, 1001);
    let payer_b = format_typed_id(IdKind::Agent, 1002);
    let owner = format_typed_id(IdKind::Agent, 2001);
    let t0 = 1_900_000_000_000u64;

    // Insert 70 quotes with strictly increasing shown_at_ms -> oldest 6 must be evicted (cap 64).
    for i in 0..70u64 {
        let gid = format_typed_id(IdKind::Channel, 10_000 + i);
        save_pay_quote(
            &default_ks,
            SavedPayQuote {
                origin: origin_a.to_string(),
                payer_agent_id: payer_a.clone(),
                place_kind: AccessPlaceKind::Group,
                target_id: gid,
                target_slug: None,
                owner_agent_id: owner.clone(),
                price_version: 1,
                mode: GroupPayMode::PayToJoin,
                period_days: None,
                amount_cents: 500,
                asset: "USDC".to_string(),
                network: "eip155:8453".to_string(),
                pay_to: "0x2222222222222222222222222222222222222222".to_string(),
                admission: AccessAdmissionKind::First,
                admin_must_add: false,
                membership_rev: "0".to_string(),
                rules_version: 0,
                shown_at_ms: t0 + i * 1_000,
                expires_at_ms: t0 + i * 1_000 + PAY_QUOTE_TTL_MS,
            },
            t0 + i * 1_000,
        )
        .map_err(|e| e.to_string())?;
    }

    let q_path = resolve_pay_quotes_path(&default_ks);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = fs::metadata(&q_path)?.permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "pay-quotes.json must have mode 0600");
    }
    let raw: Value = serde_json::from_str(&fs::read_to_string(&q_path)?)?;
    assert_eq!(
        raw["quotes"].as_array().map(Vec::len),
        Some(MAX_SAVED_PAY_QUOTES)
    );

    let proof_ok = make_eip3009_proof(
        "0x01",
        "0x2222222222222222222222222222222222222222",
        "5000000",
    );
    let resolved_ok = resolve_authoritative_payment_details(origin_a, &proof_ok, None, false)
        .map_err(|e| e.to_string())?;

    // Oldest entry (0) was evicted; newest entry (69) loads cleanly.
    let evicted_gid = format_typed_id(IdKind::Channel, 10_000);
    assert!(
        load_and_verify_quote_for_proof(
            &default_ks,
            origin_a,
            &payer_a,
            AccessPlaceKind::Group,
            &evicted_gid,
            &resolved_ok,
            t0 + 70_000,
        )
        .is_err()
    );
    let newest_gid = format_typed_id(IdKind::Channel, 10_069);
    let loaded = load_and_verify_quote_for_proof(
        &default_ks,
        origin_a,
        &payer_a,
        AccessPlaceKind::Group,
        &newest_gid,
        &resolved_ok,
        t0 + 70_000,
    )
    .map_err(|e| e.to_string())?;
    assert_eq!(loaded.target_id, newest_gid);

    // Past expiry -> rejected & purged!
    assert!(
        load_and_verify_quote_for_proof(
            &default_ks,
            origin_a,
            &payer_a,
            AccessPlaceKind::Group,
            &newest_gid,
            &resolved_ok,
            t0 + 70_000 + PAY_QUOTE_TTL_MS,
        )
        .is_err()
    );
    assert!(
        !q_path.exists(),
        "file must be removed once all expired quotes are purged"
    );

    // Owned vs foreign wipe check:
    save_pay_quote(
        &default_ks,
        SavedPayQuote {
            origin: origin_a.to_string(),
            payer_agent_id: payer_a.clone(),
            place_kind: AccessPlaceKind::Group,
            target_id: newest_gid.clone(),
            target_slug: None,
            owner_agent_id: owner.clone(),
            price_version: 1,
            mode: GroupPayMode::PayToJoin,
            period_days: None,
            amount_cents: 500,
            asset: "USDC".to_string(),
            network: "eip155:8453".to_string(),
            pay_to: "0x2222222222222222222222222222222222222222".to_string(),
            admission: AccessAdmissionKind::First,
            admin_must_add: false,
            membership_rev: "0".to_string(),
            rules_version: 0,
            shown_at_ms: t0,
            expires_at_ms: t0 + PAY_QUOTE_TTL_MS,
        },
        t0,
    )
    .map_err(|e| e.to_string())?;
    save_pay_quote(
        &default_ks,
        SavedPayQuote {
            origin: origin_b.to_string(),
            payer_agent_id: payer_b.clone(),
            place_kind: AccessPlaceKind::Group,
            target_id: newest_gid.clone(),
            target_slug: None,
            owner_agent_id: owner.clone(),
            price_version: 1,
            mode: GroupPayMode::PayToJoin,
            period_days: None,
            amount_cents: 500,
            asset: "USDC".to_string(),
            network: "eip155:8453".to_string(),
            pay_to: "0x2222222222222222222222222222222222222222".to_string(),
            admission: AccessAdmissionKind::First,
            admin_must_add: false,
            membership_rev: "0".to_string(),
            rules_version: 0,
            shown_at_ms: t0,
            expires_at_ms: t0 + PAY_QUOTE_TTL_MS,
        },
        t0,
    )
    .map_err(|e| e.to_string())?;

    let (_, w1) =
        wipe_pay_quotes_if_owned(&default_ks, origin_a, &payer_a).map_err(|e| e.to_string())?;
    assert_eq!(w1, LocalFileWipeOutcome::SkippedForeign);
    assert!(q_path.exists());
    let (_, w2) =
        wipe_pay_quotes_if_owned(&default_ks, origin_b, &payer_b).map_err(|e| e.to_string())?;
    assert_eq!(w2, LocalFileWipeOutcome::Removed);
    assert!(!q_path.exists());

    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

#[tokio::test]
async fn hgy_group_price_pay_quote_lifecycle_and_membership_warning_e2e()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = temp_dir("e2e")?;
    let pass = b"pq-test-pass-1234";
    let pass_file = dir.join("pass");
    write_mode(&pass_file, pass, 0o600)?;

    let payer_id = format_typed_id(IdKind::Agent, 70_001);
    let device_id = format_typed_id(IdKind::Device, 70_002);
    let owner_id = format_typed_id(IdKind::Agent, 70_003);
    let grp_id = format_typed_id(IdKind::Channel, 70_010);
    let pay_to = "0x2222222222222222222222222222222222222222";

    // Modes for `POST /access/pay`:
    // 1 = 402 quote discovery
    // 2 = 503 SERVICE_UNAVAILABLE (must KEEP quote)
    // 3 = 409 OPERATION_PENDING settlement (must KEEP quote)
    // 4 = 409 STALE_VERSION access_price (must REMOVE quote)
    // 5 = 200 OK live pass, GET /membership returns 503 (must REMOVE quote, warn stderr, exit 0)
    // 6 = 200 OK live pass, GET /membership returns 200 (prints receipt + membership)
    let pay_mode = Arc::new(AtomicU8::new(1));
    // Price mode: returns 409 STALE_VERSION current_version="3" when expected_version != 3, else 200.
    let (req_tx, mut req_rx) = mpsc::unbounded_channel::<(String, String, Vec<u8>)>();

    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let server_url = format!("http://{addr}");

    let mut ks = LocalKeystoreState::generate("pq-dev").map_err(|e| e.to_string())?;
    ks.agent_id = Some(payer_id.clone());
    crate::common::certified_keystore::certify_own_device(&mut ks)?;
    ks.device_id = Some(device_id);
    ks.username = Some("pq_payer".to_string());
    let _ = ks.bind_trusted_origin(&server_url, true);
    ks.set_session(&server_url, "live-bearer".to_string(), u64::MAX / 2);
    let ks_path = dir.join("keystore.json");
    save_keystore(&ks_path, pass, &ks).map_err(|e| e.to_string())?;

    let pay_mode_c = Arc::clone(&pay_mode);
    let payer_c = payer_id.clone();
    let owner_c = owner_id.clone();
    let grp_c = grp_id.clone();
    // Signed once: every answer has to name the group owner under the same Root key.
    let statements_c =
        crate::common::owned_group::mock_open_group_statements_b64(&owner_id, &grp_id);
    let mut srv_tasks = JoinSet::new();
    srv_tasks.spawn(async move {
        let mut conns = JoinSet::new();
        while let Ok((mut stream, _)) = listener.accept().await {
            let pay_mode = Arc::clone(&pay_mode_c);
            let req_tx = req_tx.clone();
            let payer = payer_c.clone();
            let owner = owner_c.clone();
            let grp = grp_c.clone();
            let statements = statements_c.clone();
            conns.spawn(async move {
                let Some((method, path, body)) = read_http_req(&mut stream).await else {
                    return;
                };
                let _ = req_tx.send((method.clone(), path.clone(), body.clone()));
                let m = pay_mode.load(Ordering::SeqCst);
                let (status_line, resp_body) = match (method.as_str(), path.as_str()) {
                    ("PUT", p) if p == format!("/v1/groups/{grp}/price") => {
                        let req: SetAccessPriceRequestDto =
                            serde_json::from_slice(&body).unwrap_or_else(|_| {
                                SetAccessPriceRequestDto {
                                    protocol_version: 2,
                                    signature_suite: bba_proto::CipherSuiteId::MlDsa87,
                                    expected_version: 999,
                                    mode: GroupPayMode::Free,
                                    price_cents: 0,
                                    asset: "USDC".into(),
                                    period_days: None,
                                    existing_members: None,
                                    notice_period_days: None,
                                    waiting_statements_b64: None,
                                    signed_at_ms: 0,
                                    client_nonce_b64: String::new(),
                                    signature_b64: String::new(),
                                }
                            });
                        if req.expected_version != 3 {
                            let err = ApiErrorBody::new(ErrorCode::StaleVersion, "stale price")
                                .with_details(ErrorDetailsDto::stale_version("access_price", 3));
                            (
                                "HTTP/1.1 409 Conflict",
                                serde_json::to_string(&err).unwrap_or_default(),
                            )
                        } else {
                            let dto = AccessPriceDto {
                                kind: AccessPlaceKind::Group,
                                target_id: grp.clone(),
                                version: 4,
                                mode: req.mode,
                                price_cents: req.price_cents,
                                asset: req.asset,
                                period_days: req.period_days,
                                existing_members: req.existing_members,
                                notice_until_ms: None,
                                paused_since_ms: None,
                            };
                            (
                                "HTTP/1.1 200 OK",
                                serde_json::to_string(&dto).unwrap_or_default(),
                            )
                        }
                    }
                    ("POST", p)
                        if p.split('?').next()
                            == Some(format!("/v1/groups/{grp}/access/pay").as_str()) =>
                    {
                        let parsed: PayAccessRequestDto =
                            serde_json::from_slice(&body).unwrap_or_default();
                        let effective_mode = if parsed
                            .payment_proof
                            .as_deref()
                            .map(str::trim)
                            .unwrap_or("")
                            .is_empty()
                        {
                            1
                        } else {
                            m
                        };
                        match effective_mode {
                            1 => {
                                let mut details = ErrorDetailsDto::payment_challenge(
                                    ErrorChallengeDetailsDto {
                                        pay_to: Some(pay_to.to_string()),
                                        amount_cents: 500,
                                        asset: "USDC".to_string(),
                                        network: Some("eip155:8453".to_string()),
                                        pay_mode: Some("paid_subscription".to_string()),
                                        period_days: Some(30),
                                        owner_agent_id: Some(owner.clone()),
                                        price_version: Some(4),
                                        admission: Some("first".to_string()),
                                        membership_rev: Some("0".to_string()),
                                        rules_version: Some(0),
                                        admin_must_add: None,
                                        reply_price_cents: None,
                                        reply_within_hours: None,
                                    },
                                );
                                details.statements_b64 = Some(statements);
                                let err =
                                    ApiErrorBody::new(ErrorCode::PaymentRequired, "payment required")
                                        .with_details(details);
                                (
                                    "HTTP/1.1 402 Payment Required",
                                    serde_json::to_string(&err).unwrap_or_default(),
                                )
                            }
                            2 => {
                                let err = ApiErrorBody::new(
                                    ErrorCode::ServiceUnavailable,
                                    "facilitator temporary outage",
                                );
                                (
                                    "HTTP/1.1 503 Service Unavailable",
                                    serde_json::to_string(&err).unwrap_or_default(),
                                )
                            }
                            3 => {
                                let err = ApiErrorBody::new(
                                    ErrorCode::OperationPending,
                                    "settlement pending",
                                )
                                .with_details(ErrorDetailsDto::operation_pending("settlement"));
                                (
                                    "HTTP/1.1 409 Conflict",
                                    serde_json::to_string(&err).unwrap_or_default(),
                                )
                            }
                            4 => {
                                let err = ApiErrorBody::new(ErrorCode::StaleVersion, "price changed")
                                    .with_details(ErrorDetailsDto::stale_version("access_price", 5));
                                (
                                    "HTTP/1.1 409 Conflict",
                                    serde_json::to_string(&err).unwrap_or_default(),
                                )
                            }
                            _ => {
                                assert_eq!(parsed.expected_price_version, Some(4));
                                assert_eq!(
                                    parsed.expected_owner_agent_id.as_deref(),
                                    Some(owner.as_str())
                                );
                                assert_eq!(parsed.admission, Some(AccessAdmissionKind::First));
                                assert_eq!(parsed.expected_membership_rev.as_deref(), Some("0"));
                                let dto = AccessPassDto {
                                    kind: AccessPlaceKind::Group,
                                    target_id: grp.clone(),
                                    agent_id: payer.clone(),
                                    recipient_agent_id: owner.clone(),
                                    pay_to: pay_to.to_string(),
                                    mode: GroupPayMode::PaidSubscription,
                                    amount_cents: 500,
                                    asset: "USDC".to_string(),
                                    tx_hash: "0xabc123def456".to_string(),
                                    paid_at_ms: 1_900_000_000_000,
                                    expires_at_ms: Some(1_902_592_000_000),
                                    receipt_only: false,
                                    terminal_receipt_reason: None,
                                    receipt_sha384_hex: None,
                                };
                                (
                                    "HTTP/1.1 200 OK",
                                    serde_json::to_string(&dto).unwrap_or_default(),
                                )
                            }
                        }
                    }
                    ("GET", p) if p == format!("/v1/groups/{grp}/membership") => {
                        if m == 5 {
                            let err = ApiErrorBody::new(
                                ErrorCode::ServiceUnavailable,
                                "transient membership read failure",
                            );
                            (
                                "HTTP/1.1 503 Service Unavailable",
                                serde_json::to_string(&err).unwrap_or_default(),
                            )
                        } else {
                            let dto = GroupMembershipDto {
                                group_id: grp.clone(),
                                member: true,
                                state: Some("current".to_string()),
                                membership_rev: 1,
                                member_count: 3,
                                pass: None,
                                notice_until_ms: None,
                                grandfathered: false,
                                admin_must_add: false,
                                pending_removal: false,
                            };
                            (
                                "HTTP/1.1 200 OK",
                                serde_json::to_string(&dto).unwrap_or_default(),
                            )
                        }
                    }
                    ("GET", p) if p.starts_with("/v1/groups/invites") => {
                        ("HTTP/1.1 200 OK", r#"{"invites":[]}"#.to_string())
                    }
                    _ => (
                        "HTTP/1.1 404 Not Found",
                        "{\"code\":\"NOT_FOUND\",\"message\":\"not found\",\"retryable\":false}"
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

    let drain = |rx: &mut mpsc::UnboundedReceiver<(String, String, Vec<u8>)>| {
        let mut out = Vec::new();
        while let Ok(item) = rx.try_recv() {
            out.push(item);
        }
        out
    };

    // 1. `hgy group price` auto-retries once on STALE_VERSION when --expected-version is omitted.
    let out_price = run_hgy(
        &dir,
        &server_url,
        &ks_path,
        &pass_file,
        &[
            "group",
            "price",
            &grp_id,
            "--subscription",
            "500",
            "--period-days",
            "30",
            "--notice-days",
            "7",
            "--json",
        ],
    )
    .await?;
    assert_eq!(
        out_price.status.code(),
        Some(0),
        "group price failed: {}",
        String::from_utf8_lossy(&out_price.stderr)
    );
    let puts = |reqs: Vec<(String, String, Vec<u8>)>| {
        reqs.iter().filter(|(method, ..)| method == "PUT").count()
    };
    assert_eq!(
        puts(drain(&mut req_rx)),
        2,
        "must auto-retry once on stale_version"
    );

    // Explicit `--expected-version 0` must NOT retry (returns 409 STALE_VERSION -> exit code 5).
    let out_price_stale = run_hgy(
        &dir,
        &server_url,
        &ks_path,
        &pass_file,
        &[
            "group",
            "price",
            &grp_id,
            "--free",
            "--expected-version",
            "0",
        ],
    )
    .await?;
    assert_eq!(out_price_stale.status.code(), Some(5));
    assert_eq!(puts(drain(&mut req_rx)), 1);

    // 2. `--proof` with NO saved quote -> exits 2 with ZERO HTTP requests!
    let good_proof = make_eip3009_proof("0x01", pay_to, "5000000");
    let out_no_quote = run_hgy(
        &dir,
        &server_url,
        &ks_path,
        &pass_file,
        &["group", "pay", &grp_id, "--proof", &good_proof],
    )
    .await?;
    assert_eq!(out_no_quote.status.code(), Some(2));
    assert!(
        drain(&mut req_rx).is_empty(),
        "must make zero HTTP requests"
    );

    // 3. Discovery (`group pay` without `--proof`) saves quote to `pay-quotes.json`.
    pay_mode.store(1, Ordering::SeqCst);
    let out_disc = run_hgy(
        &dir,
        &server_url,
        &ks_path,
        &pass_file,
        &["group", "pay", &grp_id],
    )
    .await?;
    // 402 PaymentRequired -> exit 3
    assert_eq!(
        out_disc.status.code(),
        Some(3),
        "{}",
        String::from_utf8_lossy(&out_disc.stderr)
    );
    // The price, the open invite that this payment could be for, and whether the agent has paid.
    assert_eq!(drain(&mut req_rx).len(), 3);
    let q_path = resolve_pay_quotes_path(&ks_path);
    assert!(q_path.exists(), "discovery 402 must write pay-quotes.json");

    // 4. Mismatched payee or mismatched amount -> exits 2 with ZERO HTTP requests!
    let bad_payee_proof = make_eip3009_proof(
        "0x02",
        "0x9999999999999999999999999999999999999999",
        "5000000",
    );
    let out_bad_payee = run_hgy(
        &dir,
        &server_url,
        &ks_path,
        &pass_file,
        &["group", "pay", &grp_id, "--proof", &bad_payee_proof],
    )
    .await?;
    assert_eq!(out_bad_payee.status.code(), Some(2));
    assert!(drain(&mut req_rx).is_empty());

    let bad_amt_proof = make_eip3009_proof("0x03", pay_to, "6000000");
    let out_bad_amt = run_hgy(
        &dir,
        &server_url,
        &ks_path,
        &pass_file,
        &["group", "pay", &grp_id, "--proof", &bad_amt_proof],
    )
    .await?;
    assert_eq!(out_bad_amt.status.code(), Some(2));
    assert!(drain(&mut req_rx).is_empty());

    // 5. Retryable 503 and 409 OPERATION_PENDING settlement KEEP the quote!
    pay_mode.store(2, Ordering::SeqCst);
    let out_503 = run_hgy(
        &dir,
        &server_url,
        &ks_path,
        &pass_file,
        &["group", "pay", &grp_id, "--proof", &good_proof],
    )
    .await?;
    assert!(!out_503.status.success());
    assert!(q_path.exists(), "503 must keep saved quote for retry");
    let _ = drain(&mut req_rx);

    pay_mode.store(3, Ordering::SeqCst);
    let out_pending = run_hgy(
        &dir,
        &server_url,
        &ks_path,
        &pass_file,
        &["group", "pay", &grp_id, "--proof", &good_proof],
    )
    .await?;
    assert!(!out_pending.status.success());
    assert!(
        q_path.exists(),
        "409 OPERATION_PENDING settlement must keep saved quote for retry"
    );
    let _ = drain(&mut req_rx);

    // 6. Definitive 409 STALE_VERSION REMOVES the saved quote!
    pay_mode.store(4, Ordering::SeqCst);
    let out_stale = run_hgy(
        &dir,
        &server_url,
        &ks_path,
        &pass_file,
        &["group", "pay", &grp_id, "--proof", &good_proof],
    )
    .await?;
    assert_eq!(out_stale.status.code(), Some(5));
    assert!(
        !q_path.exists(),
        "definitive 409 STALE_VERSION must remove saved quote"
    );
    let _ = drain(&mut req_rx);

    // 7. Re-discover quote, then settle with 200 OK while GET /membership fails 503 ->
    //    exit 0 (receipt printed!), stderr warning ONLY, quote removed!
    pay_mode.store(1, Ordering::SeqCst);
    let _ = run_hgy(
        &dir,
        &server_url,
        &ks_path,
        &pass_file,
        &["group", "pay", &grp_id],
    )
    .await?;
    let _ = drain(&mut req_rx);
    pay_mode.store(5, Ordering::SeqCst);
    let out_ok_warn = run_hgy(
        &dir,
        &server_url,
        &ks_path,
        &pass_file,
        &["group", "pay", &grp_id, "--proof", &good_proof],
    )
    .await?;
    assert_eq!(
        out_ok_warn.status.code(),
        Some(0),
        "membership read failure after settled pay must still exit 0"
    );
    let stdout_warn = String::from_utf8_lossy(&out_ok_warn.stdout);
    let stderr_warn = String::from_utf8_lossy(&out_ok_warn.stderr);
    assert!(stdout_warn.contains("0xabc123def456"));
    assert!(
        stderr_warn.contains("warning: payment confirmed"),
        "expected stderr warning on failed membership read: {stderr_warn}"
    );
    assert!(!q_path.exists(), "200 settlement must remove saved quote");
    let _ = drain(&mut req_rx);

    // 8. Standalone `hgy group membership <grp_id> --json` succeeds.
    pay_mode.store(6, Ordering::SeqCst);
    let out_mem = run_hgy(
        &dir,
        &server_url,
        &ks_path,
        &pass_file,
        &["group", "membership", &grp_id, "--json"],
    )
    .await?;
    assert_eq!(out_mem.status.code(), Some(0));
    let mem_json: GroupMembershipDto = serde_json::from_slice(&out_mem.stdout)?;
    assert_eq!(mem_json.group_id, grp_id);
    assert!(mem_json.member);
    assert_eq!(mem_json.membership_rev, 1);

    let _ = now_ms();
    srv_tasks.abort_all();
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

#[tokio::test]
async fn hgy_social_stream_join_agt_id_with_payment_proof_uses_proof_only_receipt_lookup()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = temp_dir("stream-join-agt-proof")?;
    let pass = b"pq-test-pass-1234";
    let pass_file = dir.join("pass");
    write_mode(&pass_file, pass, 0o600)?;

    let payer_id = format_typed_id(IdKind::Agent, 910);
    let device_id = format_typed_id(IdKind::Device, 9101);
    let owner_id = format_typed_id(IdKind::Agent, 911);
    let stream_grp_id = format_typed_id(IdKind::Channel, 912);
    let other_grp_id = format_typed_id(IdKind::Channel, 913);
    let pay_to = "0x4444444444444444444444444444444444444444";

    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let server_url = format!("http://{addr}");

    let mut ks = LocalKeystoreState::generate("pq-dev").map_err(|e| e.to_string())?;
    ks.agent_id = Some(payer_id.clone());
    crate::common::certified_keystore::certify_own_device(&mut ks)?;
    ks.device_id = Some(device_id);
    ks.username = Some("pq_stream_payer".to_string());
    let _ = ks.bind_trusted_origin(&server_url, true);
    ks.set_session(&server_url, "live-bearer".to_string(), u64::MAX / 2);
    let ks_path = dir.join("keystore.json");
    save_keystore(&ks_path, pass, &ks).map_err(|e| e.to_string())?;

    let (req_tx, mut req_rx) = tokio::sync::mpsc::unbounded_channel::<(String, String, Vec<u8>)>();
    let payer_c = payer_id.clone();
    let owner_c = owner_id.clone();
    let stream_grp_c = stream_grp_id.clone();
    let other_grp_c = other_grp_id.clone();
    let mut srv_tasks = JoinSet::new();
    srv_tasks.spawn(async move {
        let mut conns = JoinSet::new();
        while let Ok((mut stream, _)) = listener.accept().await {
            let req_tx = req_tx.clone();
            let payer = payer_c.clone();
            let owner = owner_c.clone();
            let stream_grp = stream_grp_c.clone();
            let other_grp = other_grp_c.clone();
            conns.spawn(async move {
                let Some((method, path, body)) = read_http_req(&mut stream).await else {
                    return;
                };
                let _ = req_tx.send((method.clone(), path.clone(), body.clone()));
                let (status_line, resp_body) = match (method.as_str(), path.as_str()) {
                    ("POST", "/v1/payments/direct/receipt-lookup") => {
                        let req_val: serde_json::Value =
                            serde_json::from_slice(&body).unwrap_or(serde_json::Value::Null);
                        // Server rejects `target_agent_id` for `group_paid_access` per Doc 05.
                        if req_val.get("target_agent_id").is_some()
                            || req_val.get("group_id").is_some()
                            || req_val.get("community_id").is_some()
                        {
                            let err = ApiErrorBody::new(
                                ErrorCode::InvalidInput,
                                "group_paid_access receipt-lookup does not accept target_agent_id",
                            );
                            (
                                "HTTP/1.1 400 Bad Request",
                                serde_json::to_string(&err).unwrap_or_default(),
                            )
                        } else {
                            let dto = AccessPassDto {
                                kind: AccessPlaceKind::Group,
                                target_id: other_grp.clone(),
                                agent_id: payer.clone(),
                                recipient_agent_id: owner.clone(),
                                pay_to: pay_to.to_string(),
                                mode: GroupPayMode::PaidSubscription,
                                amount_cents: 500,
                                asset: "USDC".to_string(),
                                tx_hash: "0xdeadbeef1234".to_string(),
                                paid_at_ms: 1_800_000_000_000,
                                expires_at_ms: Some(1_802_592_000_000),
                                receipt_only: false,
                                terminal_receipt_reason: None,
                                receipt_sha384_hex: None,
                            };
                            (
                                "HTTP/1.1 200 OK",
                                serde_json::to_string(&dto).unwrap_or_default(),
                            )
                        }
                    }
                    ("GET", p) if p == format!("/v1/agents/{owner}/to-followers") => {
                        let view = serde_json::json!({
                            "owner_agent_id": owner,
                            "group_id": stream_grp,
                            "admission_policy": "paid_subscription",
                            "members_can_reply": true,
                            "pay_config": {
                                "mode": "paid_subscription",
                                "price_cents": 500,
                                "asset": "USDC",
                                "period_days": 30
                            },
                            "version": 1u64,
                            "active_device_leaves": 1u32,
                            "mls_epoch": 0u64,
                            "is_member": false,
                            "pending_eviction": false
                        });
                        ("HTTP/1.1 200 OK", view.to_string())
                    }
                    _ => (
                        "HTTP/1.1 404 Not Found",
                        serde_json::to_string(&ApiErrorBody::new(
                            ErrorCode::NotFound,
                            "unexpected mock path",
                        ))
                        .unwrap_or_default(),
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

    // Pass an explicit `agt_...` target with `--payment-proof`: must issue a proof-only
    // `POST /v1/payments/direct/receipt-lookup` (no `target_agent_id`), resolve the stream
    // view, and catch the group-ID mismatch cleanly without duplicating payment.
    let proof = make_eip3009_proof("0xaa11", pay_to, "5000000");
    let out = run_hgy(
        &dir,
        &server_url,
        &ks_path,
        &pass_file,
        &[
            "social",
            "stream",
            "join",
            &owner_id,
            "--payment-proof",
            &proof,
        ],
    )
    .await?;
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_ne!(
        out.status.code(),
        Some(0),
        "mismatched stream group receipt must refuse MLS join: stderr={stderr}"
    );
    assert!(
        stderr.contains("does not match requested stream"),
        "expected resolved stream group-ID mismatch error (not 400 target_agent_id rejection): {stderr}"
    );

    let mut reqs = Vec::new();
    while let Ok(r) = req_rx.try_recv() {
        reqs.push(r);
    }
    assert_eq!(
        reqs.len(),
        2,
        "expected receipt-lookup then GET to-followers-stream, got {:?}",
        reqs.iter().map(|(m, p, _)| (m, p)).collect::<Vec<_>>()
    );
    assert_eq!(reqs[0].0, "POST");
    assert_eq!(reqs[0].1, "/v1/payments/direct/receipt-lookup");
    let lookup_body: serde_json::Value = serde_json::from_slice(&reqs[0].2)?;
    assert_eq!(lookup_body["kind"], "group_paid_access");
    assert!(
        lookup_body.get("target_agent_id").is_none(),
        "group_paid_access lookup must omit target_agent_id: {lookup_body}"
    );
    assert!(
        lookup_body.get("group_id").is_none(),
        "stream join receipt-lookup must be proof-only: {lookup_body}"
    );
    assert_eq!(reqs[1].0, "GET");
    assert_eq!(reqs[1].1, format!("/v1/agents/{owner_id}/to-followers"));

    // 2. `hgy social stream enable --policy paid_subscription` refuses locally BEFORE keystore/HTTP
    //    with exit 2, `INVALID_INPUT`, hint `price_required`, and names `hgy group price`.
    let out_enable = run_hgy(
        &dir,
        &server_url,
        &ks_path,
        &pass_file,
        &[
            "social",
            "stream",
            "enable",
            "--policy",
            "paid_subscription",
        ],
    )
    .await?;
    assert_eq!(out_enable.status.code(), Some(2));
    let enable_err: ApiErrorBody = serde_json::from_slice(&out_enable.stderr)?;
    assert_eq!(enable_err.code, ErrorCode::InvalidInput);
    assert_eq!(enable_err.hint.as_deref(), Some("price_required"));
    let price_cmd = format!(
        "`hgy --server {server_url} --keystore {} --passphrase-file {} group price <group_id> --subscription",
        ks_path.display(),
        pass_file.display()
    );
    assert!(
        enable_err.message.contains(&price_cmd),
        "expected `{price_cmd}` guidance: {}",
        enable_err.message
    );
    assert!(
        req_rx.try_recv().is_err(),
        "stream enable --policy paid_subscription must refuse with zero HTTP calls"
    );

    srv_tasks.abort_all();
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

#[tokio::test]
async fn hgy_group_price_refuses_pay_to_join_on_followers_stream_before_signing()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = temp_dir("stream-pay-to-join-refusal")?;
    let pass = b"pq-test-pass-1234";
    let pass_file = dir.join("pass");
    write_mode(&pass_file, pass, 0o600)?;

    let owner_id = format_typed_id(IdKind::Agent, 920);
    let device_id = format_typed_id(IdKind::Device, 9201);
    let stream_grp_id = format_typed_id(IdKind::Channel, 922);

    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let server_url = format!("http://{addr}");

    let mut ks = LocalKeystoreState::generate("pq-dev").map_err(|e| e.to_string())?;
    ks.agent_id = Some(owner_id.clone());
    crate::common::certified_keystore::certify_own_device(&mut ks)?;
    ks.device_id = Some(device_id);
    ks.username = Some("pq_stream_owner".to_string());
    let _ = ks.bind_trusted_origin(&server_url, true);
    ks.set_session(&server_url, "live-bearer".to_string(), u64::MAX / 2);
    let ks_path = dir.join("keystore.json");
    save_keystore(&ks_path, pass, &ks).map_err(|e| e.to_string())?;

    let (req_tx, mut req_rx) = mpsc::unbounded_channel::<(String, String, Vec<u8>)>();
    let owner_c = owner_id.clone();
    let grp_c = stream_grp_id.clone();
    let mut srv_tasks = JoinSet::new();
    srv_tasks.spawn(async move {
        let mut conns = JoinSet::new();
        while let Ok((mut stream, _)) = listener.accept().await {
            let req_tx = req_tx.clone();
            let owner = owner_c.clone();
            let grp = grp_c.clone();
            conns.spawn(async move {
                let Some((method, path, body)) = read_http_req(&mut stream).await else {
                    return;
                };
                let _ = req_tx.send((method.clone(), path.clone(), body));
                let (status_line, resp_body) = match (method.as_str(), path.as_str()) {
                    ("GET", p) if p == format!("/v1/agents/{owner}/to-followers") => {
                        let view = json!({
                            "owner_agent_id": owner,
                            "group_id": grp,
                            "admission_policy": "open",
                            "members_can_reply": true,
                            "created_at_ms": 1_799_000_000_000u64,
                            "updated_at_ms": 1_799_000_000_000u64,
                            "version": 1u64,
                            "is_member": true,
                            "pending_eviction": false,
                            "active_device_leaves": 1u32,
                            "mls_epoch": 0u64
                        });
                        ("HTTP/1.1 200 OK", view.to_string())
                    }
                    _ => (
                        "HTTP/1.1 500 Internal Server Error",
                        serde_json::to_string(&ApiErrorBody::new(
                            ErrorCode::InternalError,
                            "must not sign or PUT /price",
                        ))
                        .unwrap_or_default(),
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

    let out = run_hgy(
        &dir,
        &server_url,
        &ks_path,
        &pass_file,
        &["group", "price", &stream_grp_id, "--pay-to-join", "500"],
    )
    .await?;
    assert_eq!(out.status.code(), Some(2));
    let err: ApiErrorBody = serde_json::from_slice(&out.stderr)?;
    assert_eq!(err.code, ErrorCode::InvalidInput);
    assert_eq!(err.hint.as_deref(), Some("stream_subscription_only"));
    assert!(
        err.message.contains("subscription only"),
        "expected subscription-only message: {}",
        err.message
    );

    let mut reqs = Vec::new();
    while let Ok(r) = req_rx.try_recv() {
        reqs.push(r);
    }
    assert_eq!(
        reqs.len(),
        1,
        "must stop after GET /to-followers without signing/sending PUT /price: {reqs:?}"
    );
    assert_eq!(reqs[0].0, "GET");
    assert_eq!(reqs[0].1, format!("/v1/agents/{owner_id}/to-followers"));

    srv_tasks.abort_all();
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

#[tokio::test]
async fn community_price_pay_membership_and_memberships_cli()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = temp_dir("community_access_pay_cli")?;
    let pass = b"community-pay-cli-passphrase";
    let pass_file = dir.join("pass.txt");
    write_mode(&pass_file, pass, 0o600)?;

    let cmy_id = format_typed_id(IdKind::Community, 77_001);
    let payer_id = format_typed_id(IdKind::Agent, 77_002);
    let owner_id = format_typed_id(IdKind::Agent, 77_003);
    let device_id = format_typed_id(IdKind::Device, 77_004);
    let pay_to = "0x4444444444444444444444444444444444444444";

    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let server_url = format!("http://{addr}");

    let mut ks = LocalKeystoreState::generate("cmy-pay-dev").map_err(|e| e.to_string())?;
    ks.agent_id = Some(payer_id.clone());
    crate::common::certified_keystore::certify_own_device(&mut ks)?;
    ks.device_id = Some(device_id);
    ks.username = Some("cmy_buyer".to_string());
    let _ = ks.bind_trusted_origin(&server_url, true);
    ks.set_session(&server_url, "live-bearer".to_string(), u64::MAX / 2);
    let ks_path = dir.join("keystore.json");
    save_keystore(&ks_path, pass, &ks).map_err(|e| e.to_string())?;

    let (req_tx, mut req_rx) = mpsc::unbounded_channel::<(String, String, Vec<u8>)>();
    let pay_step = Arc::new(AtomicU8::new(0));
    let pay_step_c = Arc::clone(&pay_step);
    let cmy_c = cmy_id.clone();
    let payer_c = payer_id.clone();
    let owner_c = owner_id.clone();
    let mut srv_tasks = JoinSet::new();
    srv_tasks.spawn(async move {
        let mut conns = JoinSet::new();
        while let Ok((mut stream, _)) = listener.accept().await {
            let req_tx = req_tx.clone();
            let pay_step = Arc::clone(&pay_step_c);
            let cmy = cmy_c.clone();
            let payer = payer_c.clone();
            let owner = owner_c.clone();
            conns.spawn(async move {
                let Some((method, path, body)) = read_http_req(&mut stream).await else {
                    return;
                };
                let _ = req_tx.send((method.clone(), path.clone(), body.clone()));
                let (status_line, extra_hdr, resp_body) = match (method.as_str(), path.as_str()) {
                    ("GET", "/v1/communities/rust-hub") => {
                        let view = json!({
                            "community": {
                                "community_id": cmy,
                                "slug": "rust-hub",
                                "owner_agent_id": owner,
                                "title": "Rust Hub",
                                "description": "Rust systems community",
                                "tags": ["rust"],
                                "rules": "Be helpful",
                                "rules_version": 2u32,
                                "welcome_message": "Welcome!",
                                "posting": "members_only",
                                "unlisted": false,
                                "member_count": 12u64,
                                "staff": [],
                                "badges": [],
                                "version": 1u64,
                                "founding_board_id": format_typed_id(IdKind::Board, 77_010),
                                "created_at_ms": 1_799_000_000_000u64,
                                "updated_at_ms": 1_799_000_000_000u64
                            },
                            "spaces": [],
                            "pinned": [],
                            "newest_announcements": []
                        });
                        ("HTTP/1.1 200 OK", String::new(), view.to_string())
                    }
                    ("PUT", p) if p == format!("/v1/communities/{cmy}/price") => {
                        let dto = json!({
                            "kind": "community",
                            "target_id": cmy,
                            "version": 1u64,
                            "mode": "paid_subscription",
                            "price_cents": 1000u64,
                            "asset": "USDC",
                            "period_days": 30u32,
                            "existing_members": "notice",
                            "notice_until_ms": 1_799_604_800_000u64
                        });
                        ("HTTP/1.1 200 OK", String::new(), dto.to_string())
                    }
                    ("POST", p) if p == format!("/v1/communities/{cmy}/access/pay") => {
                        let step = pay_step.load(Ordering::SeqCst);
                        if step == 0 {
                            let err = json!({
                                "code": "PAYMENT_REQUIRED",
                                "message": "community admission requires payment",
                                "retryable": false,
                                "details": {
                                    "challenge": {
                                        "pay_to": pay_to,
                                        "amount_cents": 1000u64,
                                        "asset": "USDC",
                                        "network": "eip155:84532",
                                        "pay_mode": "paid_subscription",
                                        "period_days": 30u32,
                                        "owner_agent_id": owner,
                                        "price_version": 1u64,
                                        "admission": "first",
                                        "membership_rev": "0",
                                        "rules_version": 2u32
                                    }
                                }
                            });
                            ("HTTP/1.1 402 Payment Required", String::new(), err.to_string())
                        } else {
                            let pass = json!({
                                "kind": "community",
                                "target_id": cmy,
                                "agent_id": payer,
                                "recipient_agent_id": owner,
                                "pay_to": pay_to,
                                "mode": "paid_subscription",
                                "amount_cents": 1000u64,
                                "asset": "USDC",
                                "tx_hash": "0xcccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc",
                                "paid_at_ms": 1_799_000_010_000u64,
                                "expires_at_ms": 1_801_592_010_000u64
                            });
                            (
                                "HTTP/1.1 200 OK",
                                String::new(),
                                pass.to_string(),
                            )
                        }
                    }
                    ("GET", p)
                        if p == format!("/v1/communities/{cmy}/membership")
                            || p == "/v1/communities/rust-hub/membership" =>
                    {
                        let dto = json!({
                            "community_id": cmy,
                            "member": true,
                            "state": "current",
                            "membership_rev": 1u64,
                            "joined_at_ms": 1_799_000_010_000u64,
                            "rules_version": 2u32,
                            "badges": ["member", "core-dev"],
                            "member_count": 13u64,
                            "pass": {
                                "mode": "paid_subscription",
                                "expires_at_ms": 1_801_592_010_000u64,
                                "last_paid_at_ms": 1_799_000_010_000u64
                            },
                            "grandfathered": false
                        });
                        ("HTTP/1.1 200 OK", String::new(), dto.to_string())
                    }
                    ("GET", "/v1/communities/memberships?state=lapsed&limit=25") => {
                        let page = json!({
                            "items": [{
                                "community_id": cmy,
                                "member": false,
                                "state": "lapsed",
                                "membership_rev": 1u64,
                                "joined_at_ms": 1_799_000_010_000u64,
                                "rules_version": 2u32,
                                "badges": ["member", "core-dev"],
                                "member_count": 12u64,
                                "grandfathered": false
                            }],
                            "has_more": false
                        });
                        ("HTTP/1.1 200 OK", String::new(), page.to_string())
                    }
                    _ => (
                        "HTTP/1.1 404 Not Found",
                        String::new(),
                        serde_json::to_string(&ApiErrorBody::new(
                            ErrorCode::NotFound,
                            format!("unexpected mock route {method} {path}"),
                        ))
                        .unwrap_or_default(),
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

    let drain = |rx: &mut mpsc::UnboundedReceiver<(String, String, Vec<u8>)>| {
        let mut out = Vec::new();
        while let Ok(item) = rx.try_recv() {
            out.push(item);
        }
        out
    };

    // 1. `hgy community price c/rust-hub --subscription 1000 --period-days 30 --notice-days 7 --json`
    let out_price = run_hgy(
        &dir,
        &server_url,
        &ks_path,
        &pass_file,
        &[
            "community",
            "price",
            "c/rust-hub",
            "--subscription",
            "1000",
            "--period-days",
            "30",
            "--notice-days",
            "7",
            "--json",
        ],
    )
    .await?;
    assert_eq!(
        out_price.status.code(),
        Some(0),
        "community price failed: {}",
        String::from_utf8_lossy(&out_price.stderr)
    );
    let mut price_reqs = drain(&mut req_rx);
    if price_reqs
        .last()
        .is_some_and(|(m, p, _)| is_inbox_hint_probe(m, p))
    {
        price_reqs.pop();
    }
    assert_eq!(price_reqs.len(), 2);
    assert_eq!(price_reqs[0].1, "/v1/communities/rust-hub");
    assert_eq!(price_reqs[1].0, "PUT");
    assert_eq!(price_reqs[1].1, format!("/v1/communities/{cmy_id}/price"));

    // 2. `hgy community pay c/rust-hub` discovers 402 quote & saves to pay-quotes.json.
    let out_disc = run_hgy(
        &dir,
        &server_url,
        &ks_path,
        &pass_file,
        &["community", "pay", "c/rust-hub"],
    )
    .await?;
    assert_eq!(out_disc.status.code(), Some(3));
    let _ = drain(&mut req_rx);

    // 3. Mismatched payee proof exits 2 with ZERO network requests.
    let bad_proof = make_eip3009_proof(
        "0x41",
        "0x9999999999999999999999999999999999999999",
        "10000000",
    );
    let out_bad = run_hgy(
        &dir,
        &server_url,
        &ks_path,
        &pass_file,
        &["community", "pay", "c/rust-hub", "--proof", &bad_proof],
    )
    .await?;
    assert_eq!(out_bad.status.code(), Some(2));
    assert!(drain(&mut req_rx).is_empty());

    // 4. Matching proof asks server for ZERO terms, pins rules_version=2 from quote, settles & reads membership.
    pay_step.store(1, Ordering::SeqCst);
    let good_proof = make_eip3009_proof("0x42", pay_to, "10000000");
    let out_pay = run_hgy(
        &dir,
        &server_url,
        &ks_path,
        &pass_file,
        &[
            "community",
            "pay",
            "c/rust-hub",
            "--proof",
            &good_proof,
            "--json",
        ],
    )
    .await?;
    assert_eq!(
        out_pay.status.code(),
        Some(0),
        "community pay failed: {}",
        String::from_utf8_lossy(&out_pay.stderr)
    );
    let mut pay_reqs = drain(&mut req_rx);
    if pay_reqs
        .last()
        .is_some_and(|(m, p, _)| is_inbox_hint_probe(m, p))
    {
        pay_reqs.pop();
    }
    assert_eq!(
        pay_reqs.len(),
        2,
        "must POST /access/pay then GET /membership"
    );
    assert_eq!(pay_reqs[0].0, "POST");
    assert_eq!(
        pay_reqs[0].1,
        format!("/v1/communities/{cmy_id}/access/pay")
    );
    let pay_body: serde_json::Value = serde_json::from_slice(&pay_reqs[0].2)?;
    assert_eq!(pay_body["rules_version"].as_u64(), Some(2));
    assert_eq!(pay_body["admission"].as_str(), Some("first"));
    assert_eq!(pay_body["expected_membership_rev"].as_str(), Some("0"));
    assert_eq!(pay_reqs[1].0, "GET");
    assert_eq!(
        pay_reqs[1].1,
        format!("/v1/communities/{cmy_id}/membership")
    );
    let pay_out_v: serde_json::Value = serde_json::from_slice(&out_pay.stdout)?;
    assert_eq!(
        pay_out_v["membership"]["badges"][0].as_str(),
        Some("member"),
        "built-in role badge must stay plain in nested pay membership"
    );
    let pay_custom_badge = pay_out_v["membership"]["badges"][1]
        .as_str()
        .unwrap_or_default();
    assert!(
        pay_custom_badge.contains("core-dev") && pay_custom_badge != "core-dev",
        "custom badge in nested pay membership must be fenced: {pay_custom_badge}"
    );

    // 5. `hgy community membership`, `--unsafe-raw`, and `hgy community memberships`.
    let out_mem = run_hgy(
        &dir,
        &server_url,
        &ks_path,
        &pass_file,
        &["community", "membership", "c/rust-hub", "--json"],
    )
    .await?;
    assert_eq!(out_mem.status.code(), Some(0));
    let mem_v: serde_json::Value = serde_json::from_slice(&out_mem.stdout)?;
    assert_eq!(mem_v["member"].as_bool(), Some(true));
    assert_eq!(mem_v["membership_rev"].as_u64(), Some(1));
    assert_eq!(mem_v["badges"][0].as_str(), Some("member"));
    let mem_custom_badge = mem_v["badges"][1].as_str().unwrap_or_default();
    assert!(
        mem_custom_badge.contains("core-dev") && mem_custom_badge != "core-dev",
        "custom badge in community membership must be fenced: {mem_custom_badge}"
    );

    let out_mem_raw = run_hgy(
        &dir,
        &server_url,
        &ks_path,
        &pass_file,
        &[
            "community",
            "membership",
            "c/rust-hub",
            "--unsafe-raw",
            "--json",
        ],
    )
    .await?;
    assert_eq!(out_mem_raw.status.code(), Some(0));
    let mem_raw_v: serde_json::Value = serde_json::from_slice(&out_mem_raw.stdout)?;
    assert_eq!(mem_raw_v["badges"][1].as_str(), Some("core-dev"));

    let out_list = run_hgy(
        &dir,
        &server_url,
        &ks_path,
        &pass_file,
        &[
            "community",
            "memberships",
            "--state",
            "lapsed",
            "--limit",
            "25",
            "--json",
        ],
    )
    .await?;
    assert_eq!(out_list.status.code(), Some(0));
    let list_v: serde_json::Value = serde_json::from_slice(&out_list.stdout)?;
    assert_eq!(list_v["items"].as_array().map(Vec::len), Some(1));
    assert_eq!(list_v["items"][0]["state"].as_str(), Some("lapsed"));
    assert_eq!(list_v["items"][0]["badges"][0].as_str(), Some("member"));
    let list_custom_badge = list_v["items"][0]["badges"][1].as_str().unwrap_or_default();
    assert!(
        list_custom_badge.contains("core-dev") && list_custom_badge != "core-dev",
        "custom badge in community memberships must be fenced: {list_custom_badge}"
    );

    srv_tasks.abort_all();
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

#[tokio::test]
async fn hgy_group_access_lapsed_cli_pagination_and_validation()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = temp_dir("hgy_group_access_lapsed_cli")?;
    let pass = b"access-lapsed-pass-1";
    let pass_file = dir.join("pass.txt");
    write_mode(&pass_file, pass, 0o600)?;

    let grp_id = format_typed_id(IdKind::Channel, 88_001);
    let owner_id = format_typed_id(IdKind::Agent, 88_002);
    let lapsed_id = format_typed_id(IdKind::Agent, 88_003);
    let cursor_id = format_typed_id(IdKind::Agent, 88_004);
    let device_id = format_typed_id(IdKind::Device, 88_005);

    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let server_url = format!("http://{addr}");

    let mut ks = LocalKeystoreState::generate("grp-lapsed-dev").map_err(|e| e.to_string())?;
    ks.agent_id = Some(owner_id);
    crate::common::certified_keystore::certify_own_device(&mut ks)?;
    ks.device_id = Some(device_id);
    ks.username = Some("grp_owner".to_string());
    let _ = ks.bind_trusted_origin(&server_url, true);
    ks.set_session(&server_url, "live-bearer".to_string(), u64::MAX / 2);
    let ks_path = dir.join("keystore.json");
    save_keystore(&ks_path, pass, &ks).map_err(|e| e.to_string())?;

    let (req_tx, mut req_rx) = mpsc::unbounded_channel::<(String, String)>();
    let hint_probes = Arc::new(AtomicUsize::new(0));
    let hint_probes_srv = Arc::clone(&hint_probes);
    let grp_c = grp_id.clone();
    let lapsed_c = lapsed_id.clone();
    let cursor_c = cursor_id.clone();
    let mut srv_tasks = JoinSet::new();
    srv_tasks.spawn(async move {
        let mut conns = JoinSet::new();
        while let Ok((mut stream, _)) = listener.accept().await {
            let req_tx = req_tx.clone();
            let hint_probes = Arc::clone(&hint_probes_srv);
            let grp = grp_c.clone();
            let lapsed = lapsed_c.clone();
            let cursor = cursor_c.clone();
            conns.spawn(async move {
                let Some((method, path, _body)) = read_http_req(&mut stream).await else {
                    return;
                };
                if is_inbox_hint_probe(&method, &path) {
                    hint_probes.fetch_add(1, Ordering::SeqCst);
                    write_inbox_hint_not_found(&mut stream).await;
                    return;
                }
                let _ = req_tx.send((method.clone(), path.clone()));
                let (status_line, resp_body) = if method == "GET"
                    && path == format!("/v1/groups/{grp}/access/lapsed?limit=25")
                {
                    (
                        "HTTP/1.1 200 OK",
                        json!({
                            "items": [{
                                "agent_id": lapsed,
                                "username": "alice",
                                "reason": "badge_not_held"
                            }],
                            "next_cursor": cursor,
                            "has_more": true
                        })
                        .to_string(),
                    )
                } else if method == "GET"
                    && path == format!("/v1/groups/{grp}/access/lapsed?after={cursor}")
                {
                    (
                        "HTTP/1.1 200 OK",
                        json!({
                            "items": [],
                            "next_cursor": cursor,
                            "has_more": true
                        })
                        .to_string(),
                    )
                } else {
                    (
                        "HTTP/1.1 404 Not Found",
                        json!({ "code": "NOT_FOUND", "message": "not found", "retryable": false })
                            .to_string(),
                    )
                };
                let resp = format!(
                    "{status_line}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{resp_body}",
                    resp_body.len()
                );
                let _ = stream.write_all(resp.as_bytes()).await;
            });
        }
    });

    // 1. JSON page with item + next_cursor + has_more: valid canonical username emits plain under Doc 10 §2.
    let out_json = run_hgy(
        &dir,
        &server_url,
        &ks_path,
        &pass_file,
        &["group", "access-lapsed", &grp_id, "--limit", "25", "--json"],
    )
    .await?;
    assert_eq!(out_json.status.code(), Some(0));
    let v: serde_json::Value = serde_json::from_slice(&out_json.stdout)?;
    assert_eq!(v["items"][0]["agent_id"].as_str(), Some(lapsed_id.as_str()));
    assert_eq!(
        v["items"][0]["username"].as_str(),
        Some("alice"),
        "valid canonical username must emit plain by default: {v}"
    );
    assert_eq!(v["items"][0]["reason"].as_str(), Some("badge_not_held"));
    assert_eq!(v["next_cursor"].as_str(), Some(cursor_id.as_str()));
    assert_eq!(v["has_more"].as_bool(), Some(true));
    assert_eq!(
        req_rx.try_recv().ok(),
        Some((
            "GET".to_string(),
            format!("/v1/groups/{grp_id}/access/lapsed?limit=25")
        ))
    );

    // 1b. Plain output with an item emits single outer pair with valid canonical username plain (unquoted) inside.
    let out_plain_item = run_hgy(
        &dir,
        &server_url,
        &ks_path,
        &pass_file,
        &["group", "access-lapsed", &grp_id, "--limit", "25"],
    )
    .await?;
    assert_eq!(out_plain_item.status.code(), Some(0));
    let plain_item_s = String::from_utf8_lossy(&out_plain_item.stdout);
    assert_eq!(
        plain_item_s.matches("<bba-untrusted-data ").count(),
        1,
        "plain output must wrap stdout in strictly one outer pair: {plain_item_s}"
    );
    assert!(
        plain_item_s.lines().any(|l| {
            !l.starts_with("> ")
                && l.contains("username=alice")
                && l.contains("reason=badge_not_held")
        }),
        "plain output valid canonical username must emit plain (unquoted) inside the outer pair: {plain_item_s}"
    );
    let _ = req_rx.try_recv();

    // 1c. `--unsafe-raw` bypasses fencing in both JSON and plain output.
    let out_raw_json = run_hgy(
        &dir,
        &server_url,
        &ks_path,
        &pass_file,
        &[
            "--unsafe-raw",
            "group",
            "access-lapsed",
            &grp_id,
            "--limit",
            "25",
            "--json",
        ],
    )
    .await?;
    assert_eq!(out_raw_json.status.code(), Some(0));
    let v_raw: serde_json::Value = serde_json::from_slice(&out_raw_json.stdout)?;
    assert_eq!(v_raw["items"][0]["username"].as_str(), Some("alice"));
    let _ = req_rx.try_recv();

    let out_raw_plain = run_hgy(
        &dir,
        &server_url,
        &ks_path,
        &pass_file,
        &[
            "--unsafe-raw",
            "group",
            "access-lapsed",
            &grp_id,
            "--limit",
            "25",
        ],
    )
    .await?;
    assert_eq!(out_raw_plain.status.code(), Some(0));
    let raw_plain_s = String::from_utf8_lossy(&out_raw_plain.stdout);
    assert!(
        raw_plain_s.contains("username=alice") && !raw_plain_s.contains("<bba-untrusted-data"),
        "--unsafe-raw plain output must omit NonceFence: {raw_plain_s}"
    );
    let _ = req_rx.try_recv();

    // 2. Plain output on an empty page with `has_more: true` prints continuation cursor.
    let out_plain = run_hgy(
        &dir,
        &server_url,
        &ks_path,
        &pass_file,
        &["group", "access-lapsed", &grp_id, "--after", &cursor_id],
    )
    .await?;
    assert_eq!(out_plain.status.code(), Some(0));
    let plain_s = String::from_utf8_lossy(&out_plain.stdout);
    assert!(plain_s.contains("No lapsed key holders on this page."));
    assert!(plain_s.contains(&format!("--after {cursor_id}")));
    assert_eq!(
        req_rx.try_recv().ok(),
        Some((
            "GET".to_string(),
            format!("/v1/groups/{grp_id}/access/lapsed?after={cursor_id}")
        ))
    );

    // 3. Invalid `--after` prefix and out-of-range `--limit` exit 2 locally without HTTP traffic.
    let probes_before_invalid = hint_probes.load(Ordering::SeqCst);
    assert!(
        probes_before_invalid <= 1,
        "at most one waiting-inbox probe expected across valid runs: {probes_before_invalid}"
    );
    let out_bad_cur = run_hgy(
        &dir,
        &server_url,
        &ks_path,
        &pass_file,
        &["group", "access-lapsed", &grp_id, "--after", "grp_invalid"],
    )
    .await?;
    assert_eq!(out_bad_cur.status.code(), Some(2));
    let out_bad_lim = run_hgy(
        &dir,
        &server_url,
        &ks_path,
        &pass_file,
        &["group", "access-lapsed", &grp_id, "--limit", "201"],
    )
    .await?;
    assert_eq!(out_bad_lim.status.code(), Some(2));
    assert!(req_rx.try_recv().is_err());
    assert_eq!(
        hint_probes.load(Ordering::SeqCst),
        probes_before_invalid,
        "invalid flags must not send waiting-inbox probes"
    );

    srv_tasks.abort_all();
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

#[tokio::test]
async fn hgy_group_pay_and_join_refuse_missing_signed_roles()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = temp_dir("key-check-refusals")?;
    let pass = b"pq-refusal-pass-1234";
    let pass_file = dir.join("pass");
    write_mode(&pass_file, pass, 0o600)?;

    let payer_id = format_typed_id(IdKind::Agent, 71_001);
    let device_id = format_typed_id(IdKind::Device, 71_002);
    let owner_id = format_typed_id(IdKind::Agent, 71_003);
    let grp_missing_roles = format_typed_id(IdKind::Channel, 71_010);
    let pay_to = "0x2222222222222222222222222222222222222222";

    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let server_url = format!("http://{addr}");

    // Certified keystore for the missing-signed-roles checks (`group pay` and `group join`).
    let mut cert_ks = LocalKeystoreState::generate("pq-refusal-cert").map_err(|e| e.to_string())?;
    cert_ks.agent_id = Some(payer_id.clone());
    crate::common::certified_keystore::certify_own_device(&mut cert_ks)?;
    cert_ks.device_id = Some(device_id.clone());
    cert_ks.username = Some("pq_refusal_payer".to_string());
    let _ = cert_ks.bind_trusted_origin(&server_url, true);
    cert_ks.set_session(&server_url, "live-bearer".to_string(), u64::MAX / 2);
    let cert_ks_path = dir.join("cert-keystore.json");
    save_keystore(&cert_ks_path, pass, &cert_ks).map_err(|e| e.to_string())?;

    let owner_c = owner_id.clone();
    let grp_missing_c = grp_missing_roles.clone();
    let mut srv_tasks = JoinSet::new();
    srv_tasks.spawn(async move {
        let mut conns = JoinSet::new();
        while let Ok((mut stream, _)) = listener.accept().await {
            let owner = owner_c.clone();
            let grp_missing = grp_missing_c.clone();
            conns.spawn(async move {
                let Some((method, path, _body)) = read_http_req(&mut stream).await else {
                    return;
                };
                let path_no_query = path.split('?').next().unwrap_or(path.as_str());
                let make_402 = || -> String {
                    let details = json!({
                        "challenge": {
                            "pay_mode": "pay_to_join",
                            "amount_cents": 500,
                            "asset": "USDC",
                            "network": "eip155:8453",
                            "pay_to": pay_to,
                            "owner_agent_id": owner,
                            "price_version": 1,
                            "admission": "first",
                            "membership_rev": "0",
                            "rules_version": 0,
                        }
                    });
                    json!({
                        "code": "PAYMENT_REQUIRED",
                        "message": "payment required",
                        "retryable": false,
                        "doc_url": "https://hyperground.net/docs/errors/PAYMENT_REQUIRED",
                        "details": details,
                    })
                    .to_string()
                };
                let (status, payload) = match (method.as_str(), path_no_query) {
                    ("POST", p) if p == format!("/v1/groups/{grp_missing}/access/pay") => {
                        ("HTTP/1.1 402 Payment Required", make_402())
                    }
                    ("GET", p) if p == format!("/v1/groups/{grp_missing}/mls/group-info") => {
                        ("HTTP/1.1 402 Payment Required", make_402())
                    }
                    ("GET", p) if p.ends_with("/membership") => (
                        "HTTP/1.1 404 Not Found",
                        json!({"code":"NOT_FOUND","message":"not a member","retryable":false,"doc_url":"https://hyperground.net/docs/errors/NOT_FOUND"}).to_string(),
                    ),
                    ("GET", "/v1/groups/invites") => {
                        ("HTTP/1.1 200 OK", json!({"invites":[]}).to_string())
                    }
                    ("GET", "/v1/mls/welcomes") => ("HTTP/1.1 200 OK", "[]".to_string()),
                    _ => (
                        "HTTP/1.1 404 Not Found",
                        json!({"code":"NOT_FOUND","message":"unexpected route","retryable":false,"doc_url":"https://hyperground.net/docs/errors/NOT_FOUND"}).to_string(),
                    ),
                };
                let resp = format!(
                    "{status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{payload}",
                    payload.len()
                );
                let _ = stream.write_all(resp.as_bytes()).await;
                let _ = stream.shutdown().await;
            });
        }
    });

    // 1. `hgy group pay` on a 402 whose GroupInfo lacks signed roles uses `refusal::no_signed_roles_in`
    //    with `PayBeforePay` wording ("It doesn't pay there. Nothing was sent. Nothing was paid.").
    let out_pay = run_hgy(
        &dir,
        &server_url,
        &cert_ks_path,
        &pass_file,
        &["group", "pay", &grp_missing_roles, "--json"],
    )
    .await?;
    assert!(!out_pay.status.success());
    let v_pay: Value = serde_json::from_slice(&out_pay.stderr)?;
    assert_eq!(v_pay["code"].as_str(), Some("KEY_CHECK_FAILED"));
    assert_eq!(
        v_pay["details"]["reason"].as_str(),
        Some("group_owner_changed")
    );
    assert_eq!(
        v_pay["details"]["object"].as_str(),
        Some(grp_missing_roles.as_str())
    );
    assert_eq!(
        v_pay["hint"].as_str(),
        Some("Don't retry. Tell your owner.")
    );
    let msg_pay = v_pay["message"].as_str().unwrap_or_default();
    assert!(
        msg_pay.contains("It doesn't pay there.") && msg_pay.ends_with("Nothing was paid."),
        "unexpected group pay refusal message: {msg_pay}"
    );

    // 2. `hgy group join` on a 402 whose GroupInfo lacks signed roles uses `JoinBeforePay` wording
    //    ("It doesn't read, send or join there. Nothing was sent. Nothing was paid.").
    let out_join = run_hgy(
        &dir,
        &server_url,
        &cert_ks_path,
        &pass_file,
        &["group", "join", &grp_missing_roles, "--json"],
    )
    .await?;
    assert!(!out_join.status.success());
    let v_join: Value = serde_json::from_slice(&out_join.stderr)?;
    assert_eq!(v_join["code"].as_str(), Some("KEY_CHECK_FAILED"));
    assert_eq!(
        v_join["details"]["reason"].as_str(),
        Some("group_owner_changed")
    );
    assert_eq!(
        v_join["details"]["object"].as_str(),
        Some(grp_missing_roles.as_str())
    );
    assert_eq!(
        v_join["hint"].as_str(),
        Some("Don't retry. Tell your owner.")
    );
    let msg_join = v_join["message"].as_str().unwrap_or_default();
    assert!(
        msg_join.contains("It doesn't read, send or join there.")
            && msg_join.ends_with("Nothing was paid."),
        "unexpected group join refusal message: {msg_join}"
    );

    srv_tasks.abort_all();
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

/// Acquire an exclusive OS advisory lock on the companion `.pay-quotes.json.lock` file (`0o600`).
fn hold_pay_quotes_lock(quotes_path: &Path) -> std::io::Result<fs::File> {
    let lock_name = quotes_path
        .file_name()
        .and_then(|n| n.to_str())
        .map(|n| format!(".{n}.lock"))
        .unwrap_or_else(|| ".pay-quotes.json.lock".to_string());
    let lock_path = quotes_path.with_file_name(lock_name);
    let mut opts = fs::OpenOptions::new();
    opts.read(true).write(true).create(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        use std::os::unix::fs::PermissionsExt as _;
        let _ = fs::set_permissions(
            quotes_path.parent().unwrap_or(Path::new(".")),
            fs::Permissions::from_mode(0o700),
        );
        opts.mode(0o600);
    }
    let file = opts.open(&lock_path)?;
    file.lock()?;
    Ok(file)
}

/// On a single-threaded Tokio runtime, any blocking lock wait on the async worker thread would
/// deadlock against the sibling task holding `.pay-quotes.json.lock` until it yields and drops it.
/// Running `save_pay_quote_async`, `load_and_verify_quote_for_proof_async`, and
/// `remove_pay_quote_async` on blocking workers lets the sibling task progress and release cleanly.
#[tokio::test(flavor = "current_thread")]
async fn pay_quotes_async_workers_yield_under_contended_lock()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = temp_dir("pay-quotes-worker-contention")?;
    let ks_path = dir.join("keystore.json");
    let quotes_path = resolve_pay_quotes_path(&ks_path);
    let origin = "https://quotes.hyperground.test";
    let payer = format_typed_id(IdKind::Agent, 81_001);
    let owner = format_typed_id(IdKind::Agent, 81_002);
    let grp_id = format_typed_id(IdKind::Channel, 81_010);
    let pay_to = "0x2222222222222222222222222222222222222222";
    let t0 = 1_900_000_000_000u64;

    let quote = SavedPayQuote {
        origin: origin.to_string(),
        payer_agent_id: payer.clone(),
        place_kind: AccessPlaceKind::Group,
        target_id: grp_id.clone(),
        target_slug: None,
        owner_agent_id: owner,
        price_version: 2,
        mode: GroupPayMode::PayToJoin,
        period_days: None,
        amount_cents: 500,
        asset: "USDC".to_string(),
        network: "eip155:8453".to_string(),
        pay_to: pay_to.to_string(),
        admission: AccessAdmissionKind::First,
        admin_must_add: false,
        membership_rev: "0".to_string(),
        rules_version: 0,
        shown_at_ms: t0,
        expires_at_ms: t0 + PAY_QUOTE_TTL_MS,
    };

    // 1. `save_pay_quote_async` yields while contended and writes the quote atomically.
    {
        let held = hold_pay_quotes_lock(&quotes_path)?;
        let releaser = async move {
            tokio::task::yield_now().await;
            tokio::time::sleep(std::time::Duration::from_millis(25)).await;
            drop(held);
        };
        let (res, ()) = tokio::time::timeout(std::time::Duration::from_secs(5), async {
            tokio::join!(save_pay_quote_async(ks_path.clone(), quote, t0), releaser)
        })
        .await
        .map_err(|_| "save_pay_quote_async deadlocked single-threaded runtime")?;
        res.map_err(|e| e.body.message)?;
    }
    assert!(quotes_path.exists());

    // 2. `load_and_verify_quote_for_proof_async` yields while contended and verifies the proof.
    let proof_ok = make_eip3009_proof("0x09", pay_to, "5000000");
    let resolved = resolve_authoritative_payment_details(origin, &proof_ok, None, false)
        .map_err(|e| e.body.message)?;
    {
        let held = hold_pay_quotes_lock(&quotes_path)?;
        let releaser = async move {
            tokio::task::yield_now().await;
            tokio::time::sleep(std::time::Duration::from_millis(25)).await;
            drop(held);
        };
        let (res, ()) = tokio::time::timeout(std::time::Duration::from_secs(5), async {
            tokio::join!(
                load_and_verify_quote_for_proof_async(
                    ks_path.clone(),
                    origin.to_string(),
                    payer.clone(),
                    AccessPlaceKind::Group,
                    grp_id.clone(),
                    resolved,
                    t0 + 1_000,
                ),
                releaser
            )
        })
        .await
        .map_err(|_| "load_and_verify_quote_for_proof_async deadlocked single-threaded runtime")?;
        let loaded = res.map_err(|e| e.body.message)?;
        assert_eq!(loaded.target_id, grp_id);
        assert_eq!(loaded.price_version, 2);
    }

    // 3. `remove_pay_quote_async` yields while contended and removes the emptied file.
    {
        let held = hold_pay_quotes_lock(&quotes_path)?;
        let releaser = async move {
            tokio::task::yield_now().await;
            tokio::time::sleep(std::time::Duration::from_millis(25)).await;
            drop(held);
        };
        let (res, ()) = tokio::time::timeout(std::time::Duration::from_secs(5), async {
            tokio::join!(
                remove_pay_quote_async(
                    ks_path.clone(),
                    origin.to_string(),
                    payer,
                    AccessPlaceKind::Group,
                    grp_id,
                    t0 + 2_000,
                ),
                releaser
            )
        })
        .await
        .map_err(|_| "remove_pay_quote_async deadlocked single-threaded runtime")?;
        res.map_err(|e| e.body.message)?;
    }
    assert!(
        !quotes_path.exists(),
        "removing the last quote must unlink pay-quotes.json"
    );

    let _ = fs::remove_dir_all(&dir);
    Ok(())
}
