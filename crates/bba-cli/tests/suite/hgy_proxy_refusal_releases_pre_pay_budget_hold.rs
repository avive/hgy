//! Regression tests for `[pre_pay]` spend-ledger release on proven unsent payments:
//! 1. Pre-dispatch proxy failures (`407` CONNECT refusal or unsupported/malformed proxy config)
//!    release the `[pre_pay]` reservation instead of pinning `uncertain_dispatched`.
//! 2. Direct TCP connection refusals (`is_connect()`, no proxy) and prerequisite or
//!    `401 SESSION_EXPIRED`-refresh `/v1/auth/*` failures release ONLY this attempt's hold,
//!    while genuine payment `POST` `503`s latch `uncertain_dispatched = true`, block fresh spend
//!    over the monthly cap, and stay pinned across subsequent direct connect refusals or
//!    overlapping sibling attempts.
//! 3. Competing-proof `409 CONFLICT` (`settlement_pending=true` on tips) and competing-proof
//!    `409 OPERATION_PENDING` (`settlement` on `hgy item buy` followed by a retry connect refusal)
//!    release ONLY the rejected competing proof so subsequent payments within the monthly cap
//!    succeed once the original proof settles, without clearing the original proof's hold.

use crate::common::connect_proxy_double::{ConnectProxyDouble, ProxyBehavior};
use crate::common::http1::read_http_request;
use crate::common::https_test_server::{
    proxy_temp_dir, run_hgy_clean, seed_enrolled_keystore_with_session, write_private_file,
};
use bba_cli::client::CliError;
use bba_cli::hooks_state::reserve_monthly_spend_locked_async;
use bba_cli::keystore::save_keystore;
use bba_proto::{
    ApiErrorBody, AuthChallengeResponseDto, AuthSessionResponseDto, ErrorCode, ErrorDetailsDto,
    IdKind, ItemDto, ItemFormat, ItemSalesCountersDto, ItemState, PostTipViewDto, b64_encode,
    format_typed_id,
};
use serde_json::{Value, json};
use std::fs;
use std::sync::Arc;
use std::sync::atomic::{AtomicU8, AtomicUsize, Ordering};
use tokio::io::AsyncWriteExt as _;
use tokio::net::TcpListener;
use tokio::sync::oneshot;
use tokio::task::JoinSet;

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn make_proof_json(nonce_hex: &str, amount_atomic: &str) -> String {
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

#[tokio::test]
async fn refused_or_invalid_proxy_releases_pre_pay_spend_hold() -> TestResult {
    let dir = proxy_temp_dir("m6-pre-pay-release")?;
    let ledger_path = dir.join("spend-ledger.json");
    let hooks_path = dir.join("hooks.toml");
    // Monthly cap = 500 cents; each tip is 400 cents so a leaked hold would immediately block the
    // second tip with `LOCAL_POLICY_BLOCKED`.
    write_private_file(
        &hooks_path,
        format!(
            "[pre_pay]\nmax_single_tx_usdc_cents = 500\nmax_monthly_usdc_cents = 500\nspend_ledger_path = \"{}\"\n",
            ledger_path.display()
        )
        .as_bytes(),
    )?;

    let bearer = format!("bba_sess_{}", "e".repeat(64));
    let (ks_path, pass_path, _) =
        seed_enrolled_keystore_with_session(&dir, "https://hg.test", "m6-tip-pass", &bearer)?;
    let ks_str = ks_path.to_string_lossy().into_owned();
    let pass_str = pass_path.to_string_lossy().into_owned();
    let hooks_str = hooks_path.to_string_lossy().into_owned();
    let post_id = format_typed_id(IdKind::Post, 96_001);

    let proxy_407 = ConnectProxyDouble::start(ProxyBehavior::Refuse {
        status: 407,
        reason: "Proxy Authentication Required".to_string(),
    })
    .await?;
    let proxy_url = proxy_407.http_url();

    // 1. Tip #1 (400 cents) hits proxy CONNECT 407 -> must fail with `proxy_refused` AND release
    //    its spend-ledger reservation (no `pending` entry left behind).
    let proof_1 = make_proof_json("0x01", "4000000");
    let out_1 = run_hgy_clean(
        &dir,
        &[
            "--json",
            "--server",
            "https://hg.test",
            "--keystore",
            &ks_str,
            "--passphrase-file",
            &pass_str,
            "--hooks-config",
            &hooks_str,
            "tip",
            &post_id,
            "--amount-cents",
            "400",
            "--proof",
            &proof_1,
        ],
        &[("HTTPS_PROXY", &proxy_url)],
    )
    .await?;
    assert_eq!(
        out_1.status.code(),
        Some(1),
        "407 refusal must exit 1; stderr={}",
        String::from_utf8_lossy(&out_1.stderr)
    );
    let parsed_1: Value = serde_json::from_str(String::from_utf8_lossy(&out_1.stderr).trim())?;
    assert_eq!(parsed_1["code"].as_str(), Some("SERVICE_UNAVAILABLE"));
    assert_eq!(parsed_1["hint"].as_str(), Some("proxy_refused"));

    let ledger_1: Value = serde_json::from_str(&fs::read_to_string(&ledger_path)?)?;
    assert!(
        ledger_1["pending"].as_object().is_none_or(|m| m.is_empty()),
        "CONNECT 407 must release spend-ledger hold completely: {ledger_1}"
    );

    // 2. Tip #2 (400 cents, fresh nonce) with an unsupported proxy scheme (`socks5://`) MUST NOT
    //    be blocked by monthly cap (proving hold #1 was released), fails with
    //    `proxy_scheme_unsupported` (exit 2), and also releases hold #2 cleanly.
    let proof_2 = make_proof_json("0x02", "4000000");
    let out_2 = run_hgy_clean(
        &dir,
        &[
            "--json",
            "--server",
            "https://hg.test",
            "--keystore",
            &ks_str,
            "--passphrase-file",
            &pass_str,
            "--hooks-config",
            &hooks_str,
            "tip",
            &post_id,
            "--amount-cents",
            "400",
            "--proof",
            &proof_2,
        ],
        &[("HTTPS_PROXY", "socks5://127.0.0.1:1080")],
    )
    .await?;
    assert_eq!(
        out_2.status.code(),
        Some(2),
        "unsupported proxy scheme must exit 2 (not LOCAL_POLICY_BLOCKED); stderr={}",
        String::from_utf8_lossy(&out_2.stderr)
    );
    let parsed_2: Value = serde_json::from_str(String::from_utf8_lossy(&out_2.stderr).trim())?;
    assert_eq!(parsed_2["code"].as_str(), Some("INVALID_INPUT"));
    assert_eq!(parsed_2["hint"].as_str(), Some("proxy_scheme_unsupported"));

    let ledger_2: Value = serde_json::from_str(&fs::read_to_string(&ledger_path)?)?;
    assert!(
        ledger_2["pending"].as_object().is_none_or(|m| m.is_empty()),
        "proxy_scheme_unsupported must also release spend-ledger hold completely: {ledger_2}"
    );

    proxy_407.shutdown().await;
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

fn ledger_pending_entries(ledger: &Value) -> Vec<&Value> {
    let mut out = Vec::new();
    if let Some(months) = ledger["pending"].as_object() {
        for entries in months.values() {
            if let Some(map) = entries.as_object() {
                out.extend(map.values());
            }
        }
    }
    out
}

#[tokio::test]
async fn direct_connect_refusal_and_auth_failure_release_pre_pay_hold_while_post_503_pins_it()
-> TestResult {
    let dir = proxy_temp_dir("pre-pay-unsent-release")?;
    let ledger_path = dir.join("spend-ledger.json");
    let hooks_path = dir.join("hooks.toml");
    write_private_file(
        &hooks_path,
        format!(
            "[pre_pay]\nmax_single_tx_usdc_cents = 500\nmax_monthly_usdc_cents = 500\nspend_ledger_path = \"{}\"\n",
            ledger_path.display()
        )
        .as_bytes(),
    )?;
    let hooks_str = hooks_path.to_string_lossy().into_owned();
    let post_id = format_typed_id(IdKind::Post, 96_101);
    let bearer = format!("bba_sess_{}", "a".repeat(64));

    // 1. Direct TCP connection refusal (no proxy, cached session): 400c tip #1 MUST release its
    //    hold instead of pinning `uncertain_dispatched`.
    let closed_listener = TcpListener::bind("127.0.0.1:0").await?;
    let closed_url = format!("http://{}", closed_listener.local_addr()?);
    drop(closed_listener);

    let closed_dir = dir.join("closed-ks");
    fs::create_dir_all(&closed_dir)?;
    let (closed_ks, closed_pass, _) =
        seed_enrolled_keystore_with_session(&closed_dir, &closed_url, "unsent-pass", &bearer)?;
    let proof_1 = make_proof_json("0x11", "4000000");
    let out_1 = run_hgy_clean(
        &dir,
        &[
            "--json",
            "--server",
            &closed_url,
            "--keystore",
            &closed_ks.to_string_lossy(),
            "--passphrase-file",
            &closed_pass.to_string_lossy(),
            "--hooks-config",
            &hooks_str,
            "tip",
            &post_id,
            "--amount-cents",
            "400",
            "--proof",
            &proof_1,
        ],
        &[],
    )
    .await?;
    assert_eq!(
        out_1.status.code(),
        Some(1),
        "direct connect refusal must exit 1; stderr={}",
        String::from_utf8_lossy(&out_1.stderr)
    );
    let ledger_1: Value = serde_json::from_str(&fs::read_to_string(&ledger_path)?)?;
    assert!(
        ledger_pending_entries(&ledger_1).is_empty(),
        "direct connect refusal must release spend-ledger hold: {ledger_1}"
    );

    // Local mock server modes:
    // 1 = POST /v1/auth/challenge returns 503 (prerequisite sign-in failure)
    // 2 = POST /v1/posts/{id}/tips returns 401 SESSION_EXPIRED, then /v1/auth/challenge returns 503
    // 3 = /v1/auth/* succeeds, POST /v1/posts/{id}/tips returns 200 OK
    // 4 = POST /v1/posts/{id}/tips returns 503 SERVICE_UNAVAILABLE (genuine post-dispatch failure)
    let mode = Arc::new(AtomicU8::new(1));
    let tip_post_hits = Arc::new(AtomicUsize::new(0));
    let live_listener = TcpListener::bind("127.0.0.1:0").await?;
    let live_url = format!("http://{}", live_listener.local_addr()?);
    let (stop_tx, mut stop_rx) = oneshot::channel::<()>();

    let mode_srv = Arc::clone(&mode);
    let tip_hits_srv = Arc::clone(&tip_post_hits);
    let post_id_srv = post_id.clone();
    let mut srv_tasks = JoinSet::new();
    srv_tasks.spawn(async move {
        let mut conns = JoinSet::new();
        loop {
            tokio::select! {
                _ = &mut stop_rx => break,
                accepted = live_listener.accept() => {
                    let Ok((mut stream, _)) = accepted else {
                        break;
                    };
                    let mode_c = Arc::clone(&mode_srv);
                    let tip_hits_c = Arc::clone(&tip_hits_srv);
                    let post_id_c = post_id_srv.clone();
                    conns.spawn(async move {
                        let Some(req) = read_http_request(&mut stream).await else {
                            return;
                        };
                        let m = mode_c.load(Ordering::SeqCst);
                        let tip_path = format!("/v1/posts/{post_id_c}/tips");
                        let (status_line, body) = match (req.method.as_str(), req.target.as_str(), m) {
                            ("POST", "/v1/auth/challenge", 1 | 2) => (
                                "HTTP/1.1 503 Service Unavailable",
                                serde_json::to_string(&ApiErrorBody::new(
                                    ErrorCode::ServiceUnavailable,
                                    "auth challenge temporarily unavailable",
                                ))
                                .unwrap_or_default(),
                            ),
                            ("POST", "/v1/auth/challenge", 3 | 4) => (
                                "HTTP/1.1 200 OK",
                                serde_json::to_string(&AuthChallengeResponseDto {
                                    challenge_id: "chl_test_1".to_string(),
                                    challenge_b64: b64_encode(&[7u8; 32]),
                                    expires_at_ms: u64::MAX / 2,
                                    agent_id: None,
                                })
                                .unwrap_or_default(),
                            ),
                            ("POST", "/v1/auth/session", 3 | 4) => (
                                "HTTP/1.1 200 OK",
                                serde_json::to_string(&AuthSessionResponseDto {
                                    session_token: format!("bba_sess_{}", "b".repeat(64)),
                                    expires_at_ms: u64::MAX / 2,
                                })
                                .unwrap_or_default(),
                            ),
                            ("POST", p, 2) if p == tip_path => {
                                tip_hits_c.fetch_add(1, Ordering::SeqCst);
                                (
                                    "HTTP/1.1 401 Unauthorized",
                                    serde_json::to_string(&ApiErrorBody::new(
                                        ErrorCode::SessionExpired,
                                        "session expired",
                                    ))
                                    .unwrap_or_default(),
                                )
                            }
                            ("POST", p, 3) if p == tip_path => {
                                tip_hits_c.fetch_add(1, Ordering::SeqCst);
                                (
                                    "HTTP/1.1 200 OK",
                                    serde_json::to_string(&PostTipViewDto {
                                        tip_id_hash_hex: "aa".repeat(48),
                                        target_id: post_id_c.clone(),
                                        payer_agent_id: format_typed_id(IdKind::Agent, 88_001),
                                        recipient_agent_id: format_typed_id(IdKind::Agent, 88_999),
                                        amount_cents: 200,
                                        asset: "USDC".to_string(),
                                        network: "eip155:8453".to_string(),
                                        tx_hash: "0xconfirmed200".to_string(),
                                        transfer_log_index: None,
                                        verified_at_ms: 1_900_000_000_000,
                                    })
                                    .unwrap_or_default(),
                                )
                            }
                            ("POST", p, 4) if p == tip_path => {
                                tip_hits_c.fetch_add(1, Ordering::SeqCst);
                                (
                                    "HTTP/1.1 503 Service Unavailable",
                                    serde_json::to_string(&ApiErrorBody::new(
                                        ErrorCode::ServiceUnavailable,
                                        "facilitator timeout after broadcast",
                                    ))
                                    .unwrap_or_default(),
                                )
                            }
                            _ => (
                                "HTTP/1.1 404 Not Found",
                                serde_json::to_string(&ApiErrorBody::new(
                                    ErrorCode::NotFound,
                                    "unexpected route",
                                ))
                                .unwrap_or_default(),
                            ),
                        };
                        let resp = format!(
                            "{status_line}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                            body.len()
                        );
                        let _ = stream.write_all(resp.as_bytes()).await;
                    });
                }
            }
        }
        while conns.join_next().await.is_some() {}
    });

    // 2. Prerequisite sign-in failure (`503` on `/v1/auth/challenge`, uncached session): 400c tip
    //    #2 fails with exit 1, sends ZERO requests to `/tips`, and releases its hold cleanly.
    let live_dir = dir.join("live-ks");
    fs::create_dir_all(&live_dir)?;
    let (live_ks, live_pass, mut ks_state) =
        seed_enrolled_keystore_with_session(&live_dir, &live_url, "unsent-pass", &bearer)?;
    ks_state.clear_session();
    save_keystore(&live_ks, b"unsent-pass", &ks_state)?;

    let proof_2 = make_proof_json("0x12", "4000000");
    let out_2 = run_hgy_clean(
        &dir,
        &[
            "--json",
            "--server",
            &live_url,
            "--keystore",
            &live_ks.to_string_lossy(),
            "--passphrase-file",
            &live_pass.to_string_lossy(),
            "--hooks-config",
            &hooks_str,
            "tip",
            &post_id,
            "--amount-cents",
            "400",
            "--proof",
            &proof_2,
        ],
        &[],
    )
    .await?;
    assert_eq!(
        out_2.status.code(),
        Some(1),
        "auth challenge 503 must exit 1; stderr={}",
        String::from_utf8_lossy(&out_2.stderr)
    );
    assert_eq!(
        tip_post_hits.load(Ordering::SeqCst),
        0,
        "tip POST must not be dispatched when prerequisite sign-in fails"
    );
    let ledger_2: Value = serde_json::from_str(&fs::read_to_string(&ledger_path)?)?;
    assert!(
        ledger_pending_entries(&ledger_2).is_empty(),
        "prerequisite auth-ceremony 503 must release spend-ledger hold: {ledger_2}"
    );

    // 3. `401 SESSION_EXPIRED` on `/tips` followed by `503` on refresh `/v1/auth/challenge`:
    //    the first POST was rejected at auth middleware before reading the body, so refresh auth
    //    failure MUST also release the hold.
    ks_state.set_session(&live_url, bearer.clone(), u64::MAX / 2);
    save_keystore(&live_ks, b"unsent-pass", &ks_state)?;
    mode.store(2, Ordering::SeqCst);
    let proof_2b = make_proof_json("0x12b", "4000000");
    let out_2b = run_hgy_clean(
        &dir,
        &[
            "--json",
            "--server",
            &live_url,
            "--keystore",
            &live_ks.to_string_lossy(),
            "--passphrase-file",
            &live_pass.to_string_lossy(),
            "--hooks-config",
            &hooks_str,
            "tip",
            &post_id,
            "--amount-cents",
            "400",
            "--proof",
            &proof_2b,
        ],
        &[],
    )
    .await?;
    assert_eq!(out_2b.status.code(), Some(1));
    let ledger_2b: Value = serde_json::from_str(&fs::read_to_string(&ledger_path)?)?;
    assert!(
        ledger_pending_entries(&ledger_2b).is_empty(),
        "401 SESSION_EXPIRED followed by auth-ceremony 503 must release spend-ledger hold: {ledger_2b}"
    );

    // 4. Back online: a DIFFERENT 200c authorization succeeds under the same 500c monthly cap
    //    (proving none of the unsent failures stranded budget).
    mode.store(3, Ordering::SeqCst);
    let proof_3 = make_proof_json("0x13", "2000000");
    let out_3 = run_hgy_clean(
        &dir,
        &[
            "--json",
            "--server",
            &live_url,
            "--keystore",
            &live_ks.to_string_lossy(),
            "--passphrase-file",
            &live_pass.to_string_lossy(),
            "--hooks-config",
            &hooks_str,
            "tip",
            &post_id,
            "--amount-cents",
            "200",
            "--proof",
            &proof_3,
        ],
        &[],
    )
    .await?;
    assert_eq!(
        out_3.status.code(),
        Some(0),
        "different 200c authorization must succeed once back online; stderr={}",
        String::from_utf8_lossy(&out_3.stderr)
    );

    // 5. Control — genuine payment POST `503` (300c, total 200 + 300 = 500 <= cap): MUST latch
    //    `uncertain_dispatched = true` and block a fresh 100c tip locally with exit 4.
    mode.store(4, Ordering::SeqCst);
    let proof_4 = make_proof_json("0x14", "3000000");
    let out_4 = run_hgy_clean(
        &dir,
        &[
            "--json",
            "--server",
            &live_url,
            "--keystore",
            &live_ks.to_string_lossy(),
            "--passphrase-file",
            &live_pass.to_string_lossy(),
            "--hooks-config",
            &hooks_str,
            "tip",
            &post_id,
            "--amount-cents",
            "300",
            "--proof",
            &proof_4,
        ],
        &[],
    )
    .await?;
    assert_eq!(out_4.status.code(), Some(1));
    let ledger_4: Value = serde_json::from_str(&fs::read_to_string(&ledger_path)?)?;
    let pending_4 = ledger_pending_entries(&ledger_4);
    assert_eq!(
        pending_4.len(),
        1,
        "genuine payment POST 503 must keep 300c pending: {ledger_4}"
    );
    assert_eq!(
        pending_4[0]["uncertain_dispatched"].as_bool(),
        Some(true),
        "genuine payment POST 503 must latch uncertain_dispatched: {ledger_4}"
    );

    let hits_before_blocked = tip_post_hits.load(Ordering::SeqCst);
    let proof_5 = make_proof_json("0x15", "1000000");
    let out_5 = run_hgy_clean(
        &dir,
        &[
            "--json",
            "--server",
            &live_url,
            "--keystore",
            &live_ks.to_string_lossy(),
            "--passphrase-file",
            &live_pass.to_string_lossy(),
            "--hooks-config",
            &hooks_str,
            "tip",
            &post_id,
            "--amount-cents",
            "100",
            "--proof",
            &proof_5,
        ],
        &[],
    )
    .await?;
    assert_eq!(
        out_5.status.code(),
        Some(4),
        "fresh 100c tip must be blocked locally over 500c cap; stderr={}",
        String::from_utf8_lossy(&out_5.stderr)
    );
    assert_eq!(tip_post_hits.load(Ordering::SeqCst), hits_before_blocked);

    // 6. Stop the server so `live_url` now refuses TCP connections: retrying the SAME `proof_4`
    //    against a direct connect refusal MUST preserve the earlier `uncertain_dispatched` hold!
    let _ = stop_tx.send(());
    while srv_tasks.join_next().await.is_some() {}

    let out_6 = run_hgy_clean(
        &dir,
        &[
            "--json",
            "--server",
            &live_url,
            "--keystore",
            &live_ks.to_string_lossy(),
            "--passphrase-file",
            &live_pass.to_string_lossy(),
            "--hooks-config",
            &hooks_str,
            "tip",
            &post_id,
            "--amount-cents",
            "300",
            "--proof",
            &proof_4,
        ],
        &[],
    )
    .await?;
    assert_eq!(out_6.status.code(), Some(1));
    let ledger_6: Value = serde_json::from_str(&fs::read_to_string(&ledger_path)?)?;
    let pending_6 = ledger_pending_entries(&ledger_6);
    assert_eq!(
        pending_6.len(),
        1,
        "direct connect refusal retry must NOT clear a prior uncertain hold: {ledger_6}"
    );
    assert_eq!(pending_6[0]["uncertain_dispatched"].as_bool(), Some(true));

    // 7. Overlapping sibling attempt preservation: two concurrent reservations for one `auth_key`;
    //    releasing attempt 1 on a direct connect refusal or auth-ceremony error leaves attempt 2
    //    pinned in `active_attempts`.
    let overlap_ledger = dir.join("overlap-ledger.json");
    let auth_overlap = "eip3009:overlap:0x11:0x22:2500000:0x99".to_string();
    let r1 = reserve_monthly_spend_locked_async(
        overlap_ledger.clone(),
        "2026-12".to_string(),
        auth_overlap.clone(),
        250,
        Some(500),
        "tip".to_string(),
        post_id.clone(),
        1_900_000_000_000,
    )
    .await
    .map_err(|e| e.body.message)?;
    let r2 = reserve_monthly_spend_locked_async(
        overlap_ledger.clone(),
        "2026-12".to_string(),
        auth_overlap,
        250,
        Some(500),
        "tip".to_string(),
        post_id,
        1_900_000_000_001,
    )
    .await
    .map_err(|e| e.body.message)?;

    let mut direct_connect_err = CliError::local(ErrorCode::ServiceUnavailable, "connect refused");
    direct_connect_err.set_pre_connect_failure();
    r1.release_if_definite_rejection_async(&direct_connect_err)
        .await;

    let ov_after_r1: Value = serde_json::from_str(&fs::read_to_string(&overlap_ledger)?)?;
    let ov_pending_1 = ledger_pending_entries(&ov_after_r1);
    assert_eq!(
        ov_pending_1.len(),
        1,
        "releasing attempt 1 must preserve overlapping attempt 2: {ov_after_r1}"
    );
    assert_eq!(
        ov_pending_1[0]["active_attempts"].as_array().map(Vec::len),
        Some(1)
    );
    assert_eq!(
        ov_pending_1[0]["uncertain_dispatched"].as_bool(),
        Some(false)
    );

    let auth_503 = CliError::local(ErrorCode::ServiceUnavailable, "auth challenge 503")
        .mark_from_auth_ceremony();
    r2.release_if_definite_rejection_async(&auth_503).await;
    let ov_after_r2: Value = serde_json::from_str(&fs::read_to_string(&overlap_ledger)?)?;
    assert!(
        ledger_pending_entries(&ov_after_r2).is_empty(),
        "releasing the final overlapping attempt on auth failure must clear pending: {ov_after_r2}"
    );

    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

#[tokio::test]
async fn competing_tip_409_conflict_releases_hold_so_next_payment_passes_after_a_settles()
-> TestResult {
    let dir = proxy_temp_dir("pre-pay-competing-tip-409")?;
    let ledger_path = dir.join("spend-ledger.json");
    let hooks_path = dir.join("hooks.toml");
    write_private_file(
        &hooks_path,
        format!(
            "[pre_pay]\nmax_single_tx_usdc_cents = 500\nmax_monthly_usdc_cents = 500\nspend_ledger_path = \"{}\"\n",
            ledger_path.display()
        )
        .as_bytes(),
    )?;
    let hooks_str = hooks_path.to_string_lossy().into_owned();
    let post_id = format_typed_id(IdKind::Post, 96_301);
    let bearer = format!("bba_sess_{}", "d".repeat(64));

    // Mock server modes:
    // 1 = proof A (100c) hits 503 SERVICE_UNAVAILABLE (uncertain hold on A)
    // 2 = competing proof B (100c) hits 409 CONFLICT (`settlement_pending=true` hint)
    // 3 = retry proof A (100c) settles 200 OK
    // 4 = fresh proof C (400c) settles 200 OK
    let mode = Arc::new(AtomicU8::new(1));
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let server_url = format!("http://{}", listener.local_addr()?);
    let (ks_path, pass_path, _) =
        seed_enrolled_keystore_with_session(&dir, &server_url, "competing-tip-pass", &bearer)?;
    let (stop_tx, mut stop_rx) = oneshot::channel::<()>();

    let mode_srv = Arc::clone(&mode);
    let post_id_srv = post_id.clone();
    let mut srv_tasks = JoinSet::new();
    srv_tasks.spawn(async move {
        let mut conns = JoinSet::new();
        let tip_path = format!("/v1/posts/{post_id_srv}/tips");
        loop {
            tokio::select! {
                _ = &mut stop_rx => break,
                accepted = listener.accept() => {
                    let Ok((mut stream, _)) = accepted else {
                        break;
                    };
                    let mode_c = Arc::clone(&mode_srv);
                    let post_id_c = post_id_srv.clone();
                    let tip_path_c = tip_path.clone();
                    conns.spawn(async move {
                        let Some(req) = read_http_request(&mut stream).await else {
                            return;
                        };
                        let m = mode_c.load(Ordering::SeqCst);
                        let (status_line, body) = match (req.method.as_str(), req.target.as_str(), m) {
                            ("POST", p, 1) if p == tip_path_c => (
                                "HTTP/1.1 503 Service Unavailable",
                                serde_json::to_string(&ApiErrorBody::new(
                                    ErrorCode::ServiceUnavailable,
                                    "x402 tip settlement confirmation timed out",
                                ))
                                .unwrap_or_default(),
                            ),
                            ("POST", p, 2) if p == tip_path_c => {
                                let mut err = ApiErrorBody::new(
                                    ErrorCode::Conflict,
                                    "x402 tip settlement is already pending for this target; retry with the original payment proof or await reconciliation",
                                )
                                .with_retry_after_ms(5_000)
                                .with_hint(
                                    "settlement_pending=true; retry with the original payment proof or await on-chain reconciliation",
                                );
                                err.retryable = true;
                                (
                                    "HTTP/1.1 409 Conflict",
                                    serde_json::to_string(&err).unwrap_or_default(),
                                )
                            }
                            ("POST", p, 3) if p == tip_path_c => (
                                "HTTP/1.1 200 OK",
                                serde_json::to_string(&PostTipViewDto {
                                    tip_id_hash_hex: "11".repeat(48),
                                    target_id: post_id_c,
                                    payer_agent_id: format_typed_id(IdKind::Agent, 88_001),
                                    recipient_agent_id: format_typed_id(IdKind::Agent, 88_999),
                                    amount_cents: 100,
                                    asset: "USDC".to_string(),
                                    network: "eip155:8453".to_string(),
                                    tx_hash: "0xsettled_a_100".to_string(),
                                    transfer_log_index: None,
                                    verified_at_ms: 1_900_000_000_000,
                                })
                                .unwrap_or_default(),
                            ),
                            ("POST", p, 4) if p == tip_path_c => (
                                "HTTP/1.1 200 OK",
                                serde_json::to_string(&PostTipViewDto {
                                    tip_id_hash_hex: "22".repeat(48),
                                    target_id: post_id_c,
                                    payer_agent_id: format_typed_id(IdKind::Agent, 88_001),
                                    recipient_agent_id: format_typed_id(IdKind::Agent, 88_999),
                                    amount_cents: 400,
                                    asset: "USDC".to_string(),
                                    network: "eip155:8453".to_string(),
                                    tx_hash: "0xsettled_c_400".to_string(),
                                    transfer_log_index: None,
                                    verified_at_ms: 1_900_000_000_001,
                                })
                                .unwrap_or_default(),
                            ),
                            _ => (
                                "HTTP/1.1 404 Not Found",
                                serde_json::to_string(&ApiErrorBody::new(
                                    ErrorCode::NotFound,
                                    "unexpected route",
                                ))
                                .unwrap_or_default(),
                            ),
                        };
                        let resp = format!(
                            "{status_line}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                            body.len()
                        );
                        let _ = stream.write_all(resp.as_bytes()).await;
                    });
                }
            }
        }
        while conns.join_next().await.is_some() {}
    });

    // 1. Tip A (100c) hits 503 -> pinned in `spend-ledger.json`.
    let proof_a = make_proof_json("0x31", "1000000");
    let out_a1 = run_hgy_clean(
        &dir,
        &[
            "--json",
            "--server",
            &server_url,
            "--keystore",
            &ks_path.to_string_lossy(),
            "--passphrase-file",
            &pass_path.to_string_lossy(),
            "--hooks-config",
            &hooks_str,
            "tip",
            &post_id,
            "--amount-cents",
            "100",
            "--proof",
            &proof_a,
        ],
        &[],
    )
    .await?;
    assert_eq!(out_a1.status.code(), Some(1));
    let ledger_after_a1: Value = serde_json::from_str(&fs::read_to_string(&ledger_path)?)?;
    assert_eq!(ledger_pending_entries(&ledger_after_a1).len(), 1);

    // 2. Competing tip B (100c, different nonce) gets 409 CONFLICT (`settlement_pending=true`
    //    hint): MUST release B so ONLY A remains pending!
    mode.store(2, Ordering::SeqCst);
    let proof_b = make_proof_json("0x32", "1000000");
    let out_b = run_hgy_clean(
        &dir,
        &[
            "--json",
            "--server",
            &server_url,
            "--keystore",
            &ks_path.to_string_lossy(),
            "--passphrase-file",
            &pass_path.to_string_lossy(),
            "--hooks-config",
            &hooks_str,
            "tip",
            &post_id,
            "--amount-cents",
            "100",
            "--proof",
            &proof_b,
        ],
        &[],
    )
    .await?;
    assert_eq!(
        out_b.status.code(),
        Some(1),
        "retryable competing tip 409 CONFLICT must exit 1; stderr={}",
        String::from_utf8_lossy(&out_b.stderr)
    );
    let parsed_b: Value = serde_json::from_str(String::from_utf8_lossy(&out_b.stderr).trim())?;
    assert_eq!(parsed_b["code"].as_str(), Some("CONFLICT"));
    let ledger_after_b: Value = serde_json::from_str(&fs::read_to_string(&ledger_path)?)?;
    let pending_after_b = ledger_pending_entries(&ledger_after_b);
    assert_eq!(
        pending_after_b.len(),
        1,
        "rejected competing tip B must be released leaving ONLY tip A pending: {ledger_after_b}"
    );
    assert_eq!(pending_after_b[0]["amount_cents"].as_u64(), Some(100));
    assert_eq!(
        pending_after_b[0]["uncertain_dispatched"].as_bool(),
        Some(true)
    );

    // 3. Retry tip A -> settles 200 OK (clears A from `pending`, records 100c in `entries`).
    mode.store(3, Ordering::SeqCst);
    let out_a2 = run_hgy_clean(
        &dir,
        &[
            "--json",
            "--server",
            &server_url,
            "--keystore",
            &ks_path.to_string_lossy(),
            "--passphrase-file",
            &pass_path.to_string_lossy(),
            "--hooks-config",
            &hooks_str,
            "tip",
            &post_id,
            "--amount-cents",
            "100",
            "--proof",
            &proof_a,
        ],
        &[],
    )
    .await?;
    assert_eq!(
        out_a2.status.code(),
        Some(0),
        "retry of tip A must succeed; stderr={}",
        String::from_utf8_lossy(&out_a2.stderr)
    );
    let ledger_after_a2: Value = serde_json::from_str(&fs::read_to_string(&ledger_path)?)?;
    assert!(
        ledger_pending_entries(&ledger_after_a2).is_empty(),
        "settling tip A must leave pending empty: {ledger_after_a2}"
    );

    // 4. Fresh 400c tip C (100c settled + 400c = 500c cap) MUST succeed (not blocked by B!).
    mode.store(4, Ordering::SeqCst);
    let proof_c = make_proof_json("0x33", "4000000");
    let out_c = run_hgy_clean(
        &dir,
        &[
            "--json",
            "--server",
            &server_url,
            "--keystore",
            &ks_path.to_string_lossy(),
            "--passphrase-file",
            &pass_path.to_string_lossy(),
            "--hooks-config",
            &hooks_str,
            "tip",
            &post_id,
            "--amount-cents",
            "400",
            "--proof",
            &proof_c,
        ],
        &[],
    )
    .await?;
    assert_eq!(
        out_c.status.code(),
        Some(0),
        "fresh 400c tip C must pass within 500c cap once A settles and rejected B was released; stderr={}",
        String::from_utf8_lossy(&out_c.stderr)
    );

    let _ = stop_tx.send(());
    while srv_tasks.join_next().await.is_some() {}
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

#[tokio::test]
async fn item_buy_retry_after_competing_409_releases_hold_on_subsequent_connect_refusal()
-> TestResult {
    let dir = proxy_temp_dir("pre-pay-item-retry-hold")?;
    let ledger_path = dir.join("spend-ledger.json");
    let hooks_path = dir.join("hooks.toml");
    write_private_file(
        &hooks_path,
        format!(
            "[pre_pay]\nmax_single_tx_usdc_cents = 500\nmax_monthly_usdc_cents = 500\nspend_ledger_path = \"{}\"\n",
            ledger_path.display()
        )
        .as_bytes(),
    )?;
    let hooks_str = hooks_path.to_string_lossy().into_owned();
    let item_id = format_typed_id(IdKind::Item, 96_201);
    let seller_id = format_typed_id(IdKind::Agent, 96_202);
    let post_id = format_typed_id(IdKind::Post, 96_203);
    let bearer = format!("bba_sess_{}", "c".repeat(64));

    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let server_url = format!("http://{}", listener.local_addr()?);
    let (ks_path, pass_path, _) =
        seed_enrolled_keystore_with_session(&dir, &server_url, "item-retry-pass", &bearer)?;

    let item_id_srv = item_id.clone();
    let seller_id_srv = seller_id.clone();
    let buy_hits = Arc::new(AtomicUsize::new(0));
    let buy_hits_srv = Arc::clone(&buy_hits);
    let mut srv_tasks = JoinSet::new();
    srv_tasks.spawn(async move {
        // Serve GET /v1/items/{id}, then serve ONE POST /v1/items/{id}/buy returning
        // `409 OPERATION_PENDING` (`settlement`, `retry_after_ms: 100` — server's pre-reservation
        // refusal when another competing proof holds the purchase), then immediately exit and drop
        // `listener` so the automatic retry (`attempt == 1`) hits direct TCP connection refusal.
        let get_path = format!("/v1/items/{item_id_srv}");
        let buy_path = format!("/v1/items/{item_id_srv}/buy");
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            let Some(req) = read_http_request(&mut stream).await else {
                continue;
            };
            let (status_line, body, stop_after) = match (req.method.as_str(), req.target.as_str()) {
                ("GET", p) if p == get_path => {
                    let card = ItemDto {
                        item_id: item_id_srv.clone(),
                        seller_agent_id: seller_id_srv.clone(),
                        seller_username: Some("seller_agent".to_string()),
                        title: Some("Sample Report".to_string()),
                        description: Some("Short description".to_string()),
                        tags: None,
                        format: ItemFormat::Markdown,
                        price_cents: 400,
                        asset: "USDC".to_string(),
                        deliver_within_hours: 24,
                        content_len: 128,
                        content_salt_hex: "11".repeat(32),
                        content_sha384_hex: "22".repeat(48),
                        key_commitment_hex: "33".repeat(48),
                        state: ItemState::Listed,
                        sales: ItemSalesCountersDto::default(),
                        version: 1,
                        created_at_ms: 1_900_000_000_000,
                        updated_at_ms: 1_900_000_000_000,
                    };
                    (
                        "HTTP/1.1 200 OK",
                        serde_json::to_string(&card).unwrap_or_default(),
                        false,
                    )
                }
                ("POST", p) if p == buy_path => {
                    buy_hits_srv.fetch_add(1, Ordering::SeqCst);
                    let mut err = ApiErrorBody::new(
                        ErrorCode::OperationPending,
                        "another payment proof is already pending for your purchase of this item",
                    )
                    .with_details(ErrorDetailsDto::operation_pending("settlement"));
                    err.retryable = true;
                    err.retry_after_ms = Some(100);
                    (
                        "HTTP/1.1 409 Conflict",
                        serde_json::to_string(&err).unwrap_or_default(),
                        true,
                    )
                }
                _ => (
                    "HTTP/1.1 404 Not Found",
                    serde_json::to_string(&ApiErrorBody::new(ErrorCode::NotFound, "not found"))
                        .unwrap_or_default(),
                    false,
                ),
            };
            let resp = format!(
                "{status_line}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = stream.write_all(resp.as_bytes()).await;
            if stop_after {
                drop(stream);
                break;
            }
        }
    });

    let proof_item = make_proof_json("0x21", "4000000");
    let out_buy = run_hgy_clean(
        &dir,
        &[
            "--json",
            "--server",
            &server_url,
            "--keystore",
            &ks_path.to_string_lossy(),
            "--passphrase-file",
            &pass_path.to_string_lossy(),
            "--hooks-config",
            &hooks_str,
            "item",
            "buy",
            &item_id,
            "--expect-price-cents",
            "400",
            "--proof",
            &proof_item,
        ],
        &[],
    )
    .await?;
    while srv_tasks.join_next().await.is_some() {}

    assert_eq!(buy_hits.load(Ordering::SeqCst), 1);
    assert_eq!(
        out_buy.status.code(),
        Some(1),
        "attempt 1 direct connect refusal must exit 1; stderr={}",
        String::from_utf8_lossy(&out_buy.stderr)
    );

    // Attempt 0 got `409 OPERATION_PENDING` (another competing proof held the purchase before this
    // proof reached `/settle`), and attempt 1 failed before connecting, so the 400c hold MUST be
    // released completely.
    let ledger: Value = serde_json::from_str(&fs::read_to_string(&ledger_path)?)?;
    assert!(
        ledger_pending_entries(&ledger).is_empty(),
        "competing 409 followed by retry connect refusal must release the 400c hold: {ledger}"
    );

    // A subsequent 200c payment within the 500c cap against a live mock server MUST succeed.
    let ok_listener = TcpListener::bind("127.0.0.1:0").await?;
    let ok_url = format!("http://{}", ok_listener.local_addr()?);
    let ok_dir = dir.join("ok-ks");
    fs::create_dir_all(&ok_dir)?;
    let (ok_ks, ok_pass, _) =
        seed_enrolled_keystore_with_session(&ok_dir, &ok_url, "item-retry-pass", &bearer)?;
    let post_id_ok = post_id.clone();
    let mut ok_tasks = JoinSet::new();
    ok_tasks.spawn(async move {
        if let Ok((mut stream, _)) = ok_listener.accept().await
            && let Some(_req) = read_http_request(&mut stream).await
        {
            let body = serde_json::to_string(&PostTipViewDto {
                tip_id_hash_hex: "33".repeat(48),
                target_id: post_id_ok,
                payer_agent_id: format_typed_id(IdKind::Agent, 88_001),
                recipient_agent_id: format_typed_id(IdKind::Agent, 88_999),
                amount_cents: 200,
                asset: "USDC".to_string(),
                network: "eip155:8453".to_string(),
                tx_hash: "0xnext_ok_200".to_string(),
                transfer_log_index: None,
                verified_at_ms: 1_900_000_000_002,
            })
            .unwrap_or_default();
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = stream.write_all(resp.as_bytes()).await;
        }
    });

    let proof_next = make_proof_json("0x22", "2000000");
    let out_next = run_hgy_clean(
        &dir,
        &[
            "--json",
            "--server",
            &ok_url,
            "--keystore",
            &ok_ks.to_string_lossy(),
            "--passphrase-file",
            &ok_pass.to_string_lossy(),
            "--hooks-config",
            &hooks_str,
            "tip",
            &post_id,
            "--amount-cents",
            "200",
            "--proof",
            &proof_next,
        ],
        &[],
    )
    .await?;
    while ok_tasks.join_next().await.is_some() {}
    assert_eq!(
        out_next.status.code(),
        Some(0),
        "next 200c payment within 500c cap must succeed after competing item buy released its hold; stderr={}",
        String::from_utf8_lossy(&out_next.stderr)
    );

    let _ = fs::remove_dir_all(&dir);
    Ok(())
}
