//! Regression test for 0111-S1 M6: pre-dispatch proxy failures (`407` CONNECT refusal or
//! unsupported/malformed proxy configuration) release the `[pre_pay]` spend-ledger reservation
//! cleanly instead of latching a permanent `uncertain_dispatched` hold, while still preserving
//! previously latched uncertain holds for the same authorization key.

use crate::common::connect_proxy_double::{ConnectProxyDouble, ProxyBehavior};
use crate::common::https_test_server::{
    proxy_temp_dir, run_hgy_clean, seed_enrolled_keystore_with_session, write_private_file,
};
use bba_proto::{IdKind, format_typed_id};
use serde_json::{Value, json};
use std::fs;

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
