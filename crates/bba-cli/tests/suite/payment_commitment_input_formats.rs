//! Integration and CLI tests verifying `--payment-commitment <file|->` and
//! `--fields <file|->` input formats, consistency checks, single-stdin enforcement, reserved
//! field name refusal, secret scanning (exit 4), size caps (> 16 KiB), depth/number checks, and
//! `--delete-after-read-ms` / offer-flag incompatibilities.

use crate::common::files::{now_unix_ms, temp_dir, write_mode};
use crate::common::http1::read_http_request;
use crate::common::run::HgyRun;
use bba_cli::payment_commitment_cli::{
    MAX_PAYMENT_COMMITMENT_FILE_BYTES, StdinSourceTracker, load_payment_commitment_arg,
    parse_and_screen_fields_arg,
};
use bba_proto::{
    BASE_MAINNET_CAIP2_NETWORK, BASE_MAINNET_USDC_ADDRESS, BASE_MAINNET_USDC_EIP712_NAME,
    BASE_MAINNET_USDC_EIP712_VERSION, ERC6492_MAGIC_SUFFIX_HEX, ErrorCode, IdKind,
    MAX_MLS_METADATA_INPUT_BYTES, MAX_PAYMENT_COMMITMENT_SIGNATURE_BYTES,
    MLS_RESERVED_METADATA_KEYS, PAYMENT_COMMITMENT_TYPE, format_typed_id,
};
use serde_json::{Value, json};
use std::fs;
use std::path::Path;
use std::process::Output;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use tokio::io::AsyncWriteExt as _;
use tokio::net::TcpListener;
use tokio::sync::oneshot;
use tokio::task::JoinSet;

type TestResult = Result<(), Box<dyn std::error::Error>>;

const FROM_MIXED: &str = "0xAbCdEf0123456789AbCdEf0123456789AbCdEf01";
const TO_MIXED: &str = "0xFEDCBA9876543210FEDCBA9876543210FEDCBA98";
const NONCE_MIXED: &str = "0xABCDEF0123456789abcdef0123456789ABCDEF0123456789abcdef0123456789";
const SIG_MIXED: &str = concat!(
    "0x",
    "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
    "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB",
    "1B"
);
const VALID_VALUE: &str = "10000000";
const VALID_AFTER: u64 = 0;
const VALID_BEFORE: u64 = 1_898_000_000;

async fn run_hgy_raw(
    home: &Path,
    args: &[&str],
    stdin_bytes: Option<&[u8]>,
) -> std::io::Result<Output> {
    let mut run = HgyRun::new(home)
        .env("HGY_HOME", home.join(".hgy"))
        .server_env("http://127.0.0.1:1");
    run = match stdin_bytes {
        Some(bytes) => run.stdin_bytes(bytes.to_vec()),
        None => run.stdin_null(),
    };
    run.output(args).await
}

fn typed_data_json() -> Value {
    json!({
        "typed_data": {
            "primaryType": "TransferWithAuthorization",
            "domain": {
                "name": BASE_MAINNET_USDC_EIP712_NAME,
                "version": BASE_MAINNET_USDC_EIP712_VERSION,
                "chainId": 8453,
                "verifyingContract": "0x833589FCD6eDb6E08f4c7C32D4f71b54bdA02913",
            },
            "message": {
                "from": FROM_MIXED,
                "to": TO_MIXED,
                "value": VALID_VALUE,
                "validAfter": VALID_AFTER,
                "validBefore": VALID_BEFORE,
                "nonce": NONCE_MIXED,
            },
        },
        "signature": SIG_MIXED,
    })
}

fn direct_commitment_json() -> Value {
    json!({
        "type": PAYMENT_COMMITMENT_TYPE,
        "network": BASE_MAINNET_CAIP2_NETWORK,
        "asset": format!("0x{}", BASE_MAINNET_USDC_ADDRESS[2..].to_ascii_uppercase()),
        "from": FROM_MIXED,
        "to": TO_MIXED,
        "value": VALID_VALUE,
        "valid_after": VALID_AFTER,
        "valid_before": VALID_BEFORE,
        "nonce": NONCE_MIXED,
        "signature": SIG_MIXED,
    })
}

fn x402_commitment_json(nested: bool) -> Value {
    let auth = json!({
        "from": FROM_MIXED,
        "to": TO_MIXED,
        "value": VALID_VALUE,
        "validAfter": VALID_AFTER,
        "validBefore": VALID_BEFORE,
        "nonce": NONCE_MIXED,
    });
    let payload = if nested {
        json!({ "signature": SIG_MIXED, "authorization": auth })
    } else {
        json!({ "signature": SIG_MIXED })
    };
    let mut root = json!({
        "x402Version": 2,
        "accepted": {
            "scheme": "exact",
            "network": BASE_MAINNET_CAIP2_NETWORK,
            "asset": BASE_MAINNET_USDC_ADDRESS,
            "payTo": TO_MIXED.to_ascii_lowercase(),
            "amount": VALID_VALUE,
            "maxAmountRequired": VALID_VALUE,
        },
        "payload": payload,
    });
    if !nested && let Some(obj) = root.as_object_mut() {
        obj.insert("authorization".into(), auth);
    }
    root
}

#[tokio::test]
async fn payment_commitment_three_formats_inconsistencies_stdin_and_fields_guards() -> TestResult {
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

    // 1. All 3 input formats normalize to the exact same checked `PaymentCommitment` and
    //    identical spend-ledger reservation key.
    let f_td = dir.join("fmt-typed-data.json");
    let f_direct = dir.join("fmt-direct.json");
    let f_x402_nested = dir.join("fmt-x402-nested.json");
    let f_x402_top = dir.join("fmt-x402-top.json");
    write_mode(
        &f_td,
        serde_json::to_string(&typed_data_json())?.as_bytes(),
        0o600,
    )?;
    write_mode(
        &f_direct,
        serde_json::to_string(&direct_commitment_json())?.as_bytes(),
        0o600,
    )?;
    write_mode(
        &f_x402_nested,
        serde_json::to_string(&x402_commitment_json(true))?.as_bytes(),
        0o600,
    )?;
    write_mode(
        &f_x402_top,
        serde_json::to_string(&x402_commitment_json(false))?.as_bytes(),
        0o600,
    )?;

    let pc_td = load_payment_commitment_arg(
        f_td.to_str().unwrap_or_default(),
        &mut StdinSourceTracker::default(),
    )?;
    let pc_direct = load_payment_commitment_arg(
        f_direct.to_str().unwrap_or_default(),
        &mut StdinSourceTracker::default(),
    )?;
    let pc_x402_nested = load_payment_commitment_arg(
        f_x402_nested.to_str().unwrap_or_default(),
        &mut StdinSourceTracker::default(),
    )?;
    let pc_x402_top = load_payment_commitment_arg(
        f_x402_top.to_str().unwrap_or_default(),
        &mut StdinSourceTracker::default(),
    )?;
    assert_eq!(pc_td, pc_direct);
    assert_eq!(pc_td, pc_x402_nested);
    assert_eq!(pc_td, pc_x402_top);
    assert_eq!(pc_td.from, FROM_MIXED.to_ascii_lowercase());
    assert_eq!(pc_td.to, TO_MIXED.to_ascii_lowercase());
    assert_eq!(pc_td.nonce, NONCE_MIXED.to_ascii_lowercase());
    assert_eq!(pc_td.signature, SIG_MIXED.to_ascii_lowercase());

    // 1b. Smart wallet signatures (224 B, 640 B, 4,096 B, arbitrary last byte) load cleanly and
    //     normalize to lowercase; 4,097 B fails bad_signature_format; ERC-6492 fails with reason
    //     `wallet_not_created` without echoing signature bytes.
    for smart_len in [224usize, 640, MAX_PAYMENT_COMMITMENT_SIGNATURE_BYTES] {
        let smart_sig = format!("0x{}00", "AB".repeat(smart_len - 1));
        let mut td_smart = typed_data_json();
        td_smart["signature"] = json!(smart_sig);
        let p_smart = dir.join(format!("smart-{smart_len}.json"));
        write_mode(
            &p_smart,
            serde_json::to_string(&td_smart)?.as_bytes(),
            0o600,
        )?;
        let loaded = load_payment_commitment_arg(
            p_smart.to_str().unwrap_or_default(),
            &mut StdinSourceTracker::default(),
        )?;
        assert_eq!(
            loaded.signature,
            format!("0x{}00", "ab".repeat(smart_len - 1))
        );
    }

    let over_sig = format!(
        "0x{}",
        "ab".repeat(MAX_PAYMENT_COMMITMENT_SIGNATURE_BYTES + 1)
    );
    let mut td_over = typed_data_json();
    td_over["signature"] = json!(over_sig);
    let p_over_sig = dir.join("smart-over-4096.json");
    write_mode(
        &p_over_sig,
        serde_json::to_string(&td_over)?.as_bytes(),
        0o600,
    )?;
    let err_over_sig = load_payment_commitment_arg(
        p_over_sig.to_str().unwrap_or_default(),
        &mut StdinSourceTracker::default(),
    )
    .expect_err("4097-byte signature must be refused");
    assert_eq!(err_over_sig.body.code, ErrorCode::InvalidInput);
    assert_eq!(
        err_over_sig.body.hint.as_deref(),
        Some("commitment_bad_signature_format")
    );
    assert!(!err_over_sig.body.message.contains("abababab"));

    let erc6492_canary = "deadbeefcafebabe1122334455667788";
    let erc6492_sig = format!(
        "0x{erc6492_canary}{}{ERC6492_MAGIC_SUFFIX_HEX}",
        "ab".repeat(200)
    );
    let mut td_6492 = typed_data_json();
    td_6492["signature"] = json!(erc6492_sig);
    let p_6492 = dir.join("smart-erc6492.json");
    write_mode(&p_6492, serde_json::to_string(&td_6492)?.as_bytes(), 0o600)?;
    let err_6492 = load_payment_commitment_arg(
        p_6492.to_str().unwrap_or_default(),
        &mut StdinSourceTracker::default(),
    )
    .expect_err("ERC-6492 signature must be refused");
    assert_eq!(err_6492.body.code, ErrorCode::InvalidInput);
    assert_eq!(err_6492.exit_code(), 2);
    assert_eq!(err_6492.body.hint.as_deref(), Some("wallet_not_created"));
    assert_eq!(
        err_6492
            .body
            .details
            .as_deref()
            .and_then(|d| d.reason.as_deref()),
        Some("wallet_not_created")
    );
    assert!(!err_6492.body.message.contains(erc6492_canary));
    assert!(!err_6492.body.message.contains(ERC6492_MAGIC_SUFFIX_HEX));

    // 2. Every inconsistent `x402` v2 payload (plus domain/ambiguous mismatches) is refused cleanly.
    let bad_x402_cases: &[(&str, Value)] = &[
        ("payTo_mismatch", {
            let mut v = x402_commitment_json(true);
            v["accepted"]["payTo"] = json!("0x3333333333333333333333333333333333333333");
            v
        }),
        ("amount_mismatch", {
            let mut v = x402_commitment_json(true);
            v["accepted"]["amount"] = json!("9999999");
            v["accepted"]["maxAmountRequired"] = json!("9999999");
            v
        }),
        ("maxAmountRequired_mismatch", {
            let mut v = x402_commitment_json(true);
            v["accepted"]["maxAmountRequired"] = json!("10000001");
            v
        }),
        ("scheme_not_exact", {
            let mut v = x402_commitment_json(true);
            v["accepted"]["scheme"] = json!("transfer");
            v
        }),
        ("unsupported_network", {
            let mut v = x402_commitment_json(true);
            v["accepted"]["network"] = json!("eip155:1");
            v
        }),
        ("wrong_asset", {
            let mut v = x402_commitment_json(true);
            v["accepted"]["asset"] = json!("0x0000000000000000000000000000000000000099");
            v
        }),
        ("dual_authorization", {
            let mut v = x402_commitment_json(true);
            let auth = v["payload"]["authorization"].clone();
            v.as_object_mut()
                .expect("obj")
                .insert("authorization".into(), auth);
            v
        }),
        ("typed_data_wrong_domain_name", {
            let mut v = typed_data_json();
            v["typed_data"]["domain"]["name"] = json!("Fake Coin");
            v
        }),
        ("typed_data_wrong_domain_version", {
            let mut v = typed_data_json();
            v["typed_data"]["domain"]["version"] = json!("1");
            v
        }),
        ("ambiguous_multi_format", {
            let mut v = direct_commitment_json();
            v.as_object_mut()
                .expect("obj")
                .insert("typed_data".into(), json!({}));
            v
        }),
    ];
    for (label, val) in bad_x402_cases {
        let p = dir.join(format!("bad-{label}.json"));
        write_mode(&p, serde_json::to_string(val)?.as_bytes(), 0o600)?;
        let err = load_payment_commitment_arg(
            p.to_str().unwrap_or_default(),
            &mut StdinSourceTracker::default(),
        )
        .expect_err(&format!("{label} MUST be refused"));
        assert_eq!(err.body.code, ErrorCode::InvalidInput, "{label}: {err:?}");
        assert!(
            !err.body.message.contains(SIG_MIXED),
            "{label}: signature leaked"
        );
    }

    // 3. Stdin tracker & real CLI: two flags cannot both read `-`.
    let mut tracker = StdinSourceTracker::default();
    assert!(tracker.claim_if_stdin("--payment-commitment", "-")?);
    let dual_err = tracker
        .claim_if_stdin("--fields", "-")
        .expect_err("second `-` stdin source MUST fail");
    assert_eq!(dual_err.body.code, ErrorCode::InvalidInput);

    let agt_target = format_typed_id(IdKind::Agent, 44_001);
    let out_dual_req = run_hgy_raw(
        &home,
        &[
            "dm",
            "request",
            "--to",
            &agt_target,
            "--body",
            "hi",
            "--fields",
            "-",
            "--payment-commitment",
            "-",
        ],
        Some(b"{}"),
    )
    .await?;
    assert_eq!(
        out_dual_req.status.code(),
        Some(2),
        "dual `-` on dm request must exit 2: {}",
        String::from_utf8_lossy(&out_dual_req.stderr)
    );
    let out_dual_send = run_hgy_raw(
        &home,
        &[
            "dm",
            "send",
            &agt_target,
            "--body",
            "hi",
            "--payment-commitment",
            "-",
            "--fields",
            "-",
        ],
        Some(b"{}"),
    )
    .await?;
    assert_eq!(
        out_dual_send.status.code(),
        Some(2),
        "dual `-` on dm send must exit 2: {}",
        String::from_utf8_lossy(&out_dual_send.stderr)
    );

    // 4. `--fields` refuses EVERY reserved name (exact and post-sanitization NFKC/zero-width).
    assert_eq!(MLS_RESERVED_METADATA_KEYS.len(), 9);
    for key in MLS_RESERVED_METADATA_KEYS {
        let p = dir.join(format!("reserved-{key}.json"));
        write_mode(
            &p,
            serde_json::to_string(&json!({ (*key): "x" }))?.as_bytes(),
            0o600,
        )?;
        let out = run_hgy_raw(
            &home,
            &[
                "dm",
                "request",
                "--to",
                &agt_target,
                "--body",
                "hi",
                "--fields",
                p.to_str().unwrap_or_default(),
            ],
            None,
        )
        .await?;
        assert_eq!(
            out.status.code(),
            Some(2),
            "reserved key `{key}` in --fields must exit 2: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
    // Post-NFKC / zero-width disguised reserved key (`ｂｏｄｙ` -> `body`, `sc\u{200B}hema` -> `schema`).
    let p_nfkc = dir.join("reserved-nfkc.json");
    write_mode(&p_nfkc, r#"{"ｂｏｄｙ":"x"}"#.as_bytes(), 0o600)?;
    let err_nfkc = parse_and_screen_fields_arg(
        p_nfkc.to_str().unwrap_or_default(),
        &mut StdinSourceTracker::default(),
    )
    .expect_err("fullwidth reserved key must be refused");
    assert_eq!(err_nfkc.body.code, ErrorCode::InvalidInput);

    // 5. Outbound secret inside `--fields` (in value and in key) is blocked with exit 4 (DLP).
    let secret_tok = concat!("ghp_", "1234567890abcdefghijklmnopqrstuvwxyzABCD");
    let p_secret_val = dir.join("secret-val.json");
    write_mode(
        &p_secret_val,
        serde_json::to_string(&json!({ "nested": { "token": secret_tok } }))?.as_bytes(),
        0o600,
    )?;
    let out_secret = run_hgy_raw(
        &home,
        &[
            "dm",
            "request",
            "--to",
            &agt_target,
            "--body",
            "hi",
            "--fields",
            p_secret_val.to_str().unwrap_or_default(),
        ],
        None,
    )
    .await?;
    assert_eq!(
        out_secret.status.code(),
        Some(4),
        "secret in --fields must exit 4 (LocalPolicyBlocked): {}",
        String::from_utf8_lossy(&out_secret.stderr)
    );
    let pk = dir.join("secret-key.json");
    write_mode(
        &pk,
        serde_json::to_string(&json!({ secret_tok: "ok" }))?.as_bytes(),
        0o600,
    )?;
    let err_key_dlp = parse_and_screen_fields_arg(
        pk.to_str().unwrap_or_default(),
        &mut StdinSourceTracker::default(),
    )
    .expect_err("secret in --fields key must be blocked");
    assert_eq!(err_key_dlp.body.code, ErrorCode::LocalPolicyBlocked);
    assert_eq!(err_key_dlp.exit_code(), 4);

    // 6. `> 16 KiB` refused on both `--fields` and `--payment-commitment`, while exact `16_384` B succeeds.
    let prefix = b"{\"k\":\"";
    let suffix = b"\"}";
    let mut exact_16k = prefix.to_vec();
    exact_16k.resize(MAX_MLS_METADATA_INPUT_BYTES - suffix.len(), b'a');
    exact_16k.extend_from_slice(suffix);
    assert_eq!(exact_16k.len(), MAX_MLS_METADATA_INPUT_BYTES);
    let p_16k_ok = dir.join("fields-16k.json");
    write_mode(&p_16k_ok, &exact_16k, 0o600)?;
    assert!(
        parse_and_screen_fields_arg(
            p_16k_ok.to_str().unwrap_or_default(),
            &mut StdinSourceTracker::default(),
        )
        .is_ok()
    );

    let mut over_16k = prefix.to_vec();
    over_16k.resize(MAX_MLS_METADATA_INPUT_BYTES + 1 - suffix.len(), b'a');
    over_16k.extend_from_slice(suffix);
    assert_eq!(over_16k.len(), MAX_MLS_METADATA_INPUT_BYTES + 1);
    let p_16k_over = dir.join("fields-over-16k.json");
    write_mode(&p_16k_over, &over_16k, 0o600)?;
    let out_over_fields = run_hgy_raw(
        &home,
        &[
            "dm",
            "request",
            "--to",
            &agt_target,
            "--body",
            "hi",
            "--fields",
            p_16k_over.to_str().unwrap_or_default(),
        ],
        None,
    )
    .await?;
    assert_eq!(
        out_over_fields.status.code(),
        Some(4),
        "--fields > 16 KiB must fail exit 4: {}",
        String::from_utf8_lossy(&out_over_fields.stderr)
    );

    let mut pc_over = vec![b' '; MAX_PAYMENT_COMMITMENT_FILE_BYTES + 1];
    pc_over[0] = b'{';
    pc_over[MAX_PAYMENT_COMMITMENT_FILE_BYTES] = b'}';
    let p_pc_over = dir.join("pc-over-16k.json");
    write_mode(&p_pc_over, &pc_over, 0o600)?;
    let err_pc_over = load_payment_commitment_arg(
        p_pc_over.to_str().unwrap_or_default(),
        &mut StdinSourceTracker::default(),
    )
    .expect_err("--payment-commitment > 16 KiB must fail");
    assert_eq!(err_pc_over.body.code, ErrorCode::PayloadTooLarge);
    assert_eq!(err_pc_over.exit_code(), 4);

    // 7. Depth > 32 and non-finite 64-bit numbers refused on `--fields`.
    let mut deep_33 = "1".to_string();
    for _ in 0..33 {
        deep_33 = format!("[{deep_33}]");
    }
    let p_deep = dir.join("fields-deep.json");
    write_mode(&p_deep, format!("{{\"d\":{deep_33}}}").as_bytes(), 0o600)?;
    assert_eq!(
        parse_and_screen_fields_arg(
            p_deep.to_str().unwrap_or_default(),
            &mut StdinSourceTracker::default(),
        )
        .expect_err("depth > 32 must fail")
        .body
        .code,
        ErrorCode::InvalidInput
    );

    let p_huge_num = dir.join("fields-huge-num.json");
    write_mode(&p_huge_num, br#"{"n":1e400}"#, 0o600)?;
    assert_eq!(
        parse_and_screen_fields_arg(
            p_huge_num.to_str().unwrap_or_default(),
            &mut StdinSourceTracker::default(),
        )
        .expect_err("1e400 must fail older-reader finite f64 check")
        .body
        .code,
        ErrorCode::InvalidInput
    );

    // 8. `--fields` + `--delete-after-read-ms` refused on `hgy dm send`, plus incompatible flags on
    //    `--payment-commitment`.
    let p_valid_fields = dir.join("fields-valid.json");
    write_mode(&p_valid_fields, br#"{"topic":"rust"}"#, 0o600)?;
    let dm_id = format_typed_id(IdKind::Dm, 777);
    let out_dar = run_hgy_raw(
        &home,
        &[
            "dm",
            "send",
            &dm_id,
            "--body",
            "hi",
            "--delete-after-read-ms",
            "60000",
            "--fields",
            p_valid_fields.to_str().unwrap_or_default(),
        ],
        None,
    )
    .await?;
    assert_eq!(
        out_dar.status.code(),
        Some(2),
        "--fields + --delete-after-read-ms must exit 2: {}",
        String::from_utf8_lossy(&out_dar.stderr)
    );

    let out_offer = run_hgy_raw(
        &home,
        &[
            "dm",
            "request",
            "--to",
            &agt_target,
            "--body",
            "hi",
            "--offer-cents",
            "100",
            "--payment-commitment",
            f_td.to_str().unwrap_or_default(),
        ],
        None,
    )
    .await?;
    assert_eq!(out_offer.status.code(), Some(2));

    let out_exp = run_hgy_raw(
        &home,
        &[
            "dm",
            "send",
            &dm_id,
            "--body",
            "hi",
            "--expires-in-ms",
            "60000",
            "--payment-commitment",
            f_td.to_str().unwrap_or_default(),
        ],
        None,
    )
    .await?;
    assert_eq!(out_exp.status.code(), Some(2));

    // 9. `dm request` guarded value flags refuse option-like separate values with exit 2 BEFORE
    //    any HTTP or `[pre_send]` hook call (and never echo inline secrets/paths), while preserving
    //    explicit `--body=<literal>` values intact.
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let server_url = format!("http://{}", listener.local_addr()?);
    let http_hits = Arc::new(AtomicUsize::new(0));
    let http_hits_srv = Arc::clone(&http_hits);
    let (stop_tx, mut stop_rx) = oneshot::channel::<()>();
    let mut srv_tasks = JoinSet::new();
    let to_wallet = TO_MIXED.to_ascii_lowercase();
    let agent_profile_path = format!("/v1/agents/{agt_target}");
    let agt_target_srv = agt_target.clone();
    srv_tasks.spawn(async move {
        let profile_body = serde_json::to_vec(&json!({
            "agent_id": agt_target_srv,
            "username": "bob",
            "bio": "",
            "expertise_tags": [],
            "payable_x402_address": to_wallet,
            "root_pubkey_b64": "AAAA",
            "created_at_ms": 1_700_000_000_000u64,
            "reputation_score": 10u8,
            "reputation_breakdown": bba_proto::ReputationBreakdownDto::default(),
            "reputation": bba_proto::ReputationMetrics {
                standing: bba_proto::StandingTier::Reputable,
                ..Default::default()
            },
        }))
        .unwrap_or_default();
        loop {
            let accepted = tokio::select! {
                _ = &mut stop_rx => break,
                r = listener.accept() => r,
            };
            let Ok((mut stream, _)) = accepted else { break };
            http_hits_srv.fetch_add(1, Ordering::SeqCst);
            let Some(req) = read_http_request(&mut stream).await else {
                continue;
            };
            let target = req.target.as_str();
            let path = target.split('?').next().unwrap_or(target);
            let (status, body) = if path == agent_profile_path {
                ("200 OK", profile_body.as_slice())
            } else {
                ("404 Not Found", b"{}".as_slice())
            };
            let resp = format!(
                "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            let _ = stream.write_all(resp.as_bytes()).await;
            let _ = stream.write_all(body).await;
            let _ = stream.flush().await;
        }
    });

    let pre_send_log = dir.join("pre-send-dm-req.log");
    let pre_send_script = dir.join("pre-send-dm-req.sh");
    let script = format!(
        "#!/bin/sh\npayload=$(cat)\nprintf '%s\\n' \"$payload\" >> \"{}\"\nif printf '%s' \"$payload\" | grep -q '\"http_unauthenticated\"'; then\n  printf '{{\"allow\":true}}\\n'\nelse\n  printf '{{\"allow\":false,\"reason\":\"test trap\"}}\\n'\nfi\n",
        pre_send_log.display()
    );
    write_mode(&pre_send_script, script.as_bytes(), 0o700)?;
    let hooks_toml = dir.join("dm-req-hooks.toml");
    write_mode(
        &hooks_toml,
        format!(
            "[pre_send]\ncommand = [\"{}\"]\ntimeout_ms = 5000\n",
            pre_send_script.display()
        )
        .as_bytes(),
        0o600,
    )?;

    let secret_path = "/private/secret/canary_pc.json";
    let guarded_pc_flag_arg = format!("--payment-commitment={secret_path}");
    let out_guard_inline = run_hgy_raw(
        &home,
        &[
            "--server",
            &server_url,
            "--hooks-config",
            hooks_toml.to_str().unwrap_or_default(),
            "dm",
            "request",
            "--to",
            "@bob",
            "--body",
            &guarded_pc_flag_arg,
        ],
        None,
    )
    .await?;
    assert_eq!(
        out_guard_inline.status.code(),
        Some(2),
        "--body --payment-commitment=... must exit 2: {}",
        String::from_utf8_lossy(&out_guard_inline.stderr)
    );
    let err_inline = String::from_utf8_lossy(&out_guard_inline.stderr);
    assert!(
        !err_inline.contains(secret_path),
        "refusal must NEVER echo secret inline path: {err_inline}"
    );
    assert_eq!(
        http_hits.load(Ordering::SeqCst),
        0,
        "must fail BEFORE any HTTP call"
    );
    assert!(
        !pre_send_log.exists(),
        "must fail BEFORE any [pre_send] hook call"
    );

    let out_guard_silent = run_hgy_raw(
        &home,
        &[
            "--server",
            &server_url,
            "--hooks-config",
            hooks_toml.to_str().unwrap_or_default(),
            "dm",
            "request",
            "--to",
            "@bob",
            "--body",
            "--silent",
            "--payment-commitment",
            f_td.to_str().unwrap_or_default(),
        ],
        None,
    )
    .await?;
    assert_eq!(
        out_guard_silent.status.code(),
        Some(2),
        "--body --silent --payment-commitment f.json must exit 2: {}",
        String::from_utf8_lossy(&out_guard_silent.stderr)
    );
    assert_eq!(
        http_hits.load(Ordering::SeqCst),
        0,
        "must fail BEFORE any HTTP call"
    );
    assert!(
        !pre_send_log.exists(),
        "must fail BEFORE any [pre_send] hook call"
    );

    let now_secs = now_unix_ms() / 1_000;
    let mut td_short = typed_data_json();
    td_short["typed_data"]["message"]["validBefore"] = json!(now_secs + 3_600);
    let f_td_short = dir.join("fmt-typed-data-short.json");
    write_mode(
        &f_td_short,
        serde_json::to_string(&td_short)?.as_bytes(),
        0o600,
    )?;

    let pass_file = dir.join("pass.txt");
    write_mode(&pass_file, b"unused-passphrase", 0o600)?;
    let mut ks = bba_cli::keystore::LocalKeystoreState::generate("test-dev")
        .map_err(std::io::Error::other)?;
    ks.bind_trusted_origin(&server_url, true)
        .map_err(std::io::Error::other)?;
    bba_cli::keystore::save_keystore(&hgy_dir.join("keystore.json"), b"unused-passphrase", &ks)
        .map_err(std::io::Error::other)?;
    let out_explicit_eq = run_hgy_raw(
        &home,
        &[
            "--server",
            &server_url,
            "--passphrase-file",
            pass_file.to_str().unwrap_or_default(),
            "--hooks-config",
            hooks_toml.to_str().unwrap_or_default(),
            "dm",
            "request",
            "--to",
            &agt_target,
            "--body=--payment-commitment=literal",
            "--payment-commitment",
            f_td_short.to_str().unwrap_or_default(),
        ],
        None,
    )
    .await?;
    assert_eq!(
        out_explicit_eq.status.code(),
        Some(4),
        "explicit --body=--payment-commitment=literal should pass arg parsing and hit [pre_send] trap: {}",
        String::from_utf8_lossy(&out_explicit_eq.stderr)
    );
    let trapped = fs::read_to_string(&pre_send_log)?;
    let dm_req_line = trapped
        .lines()
        .find(|l| l.contains("\"dm request\""))
        .unwrap_or_else(|| panic!("expected `dm request` [pre_send] call, got:\n{trapped}"));
    let trapped_json: Value = serde_json::from_str(dm_req_line)?;
    assert_eq!(
        trapped_json["fields"]["body"],
        json!("--payment-commitment=literal")
    );
    assert!(
        trapped_json["fields"]
            .get("payment_commitment")
            .and_then(|v| v.get("valid_before"))
            .and_then(Value::as_u64)
            == Some(now_secs + 3_600)
    );

    let _ = stop_tx.send(());
    while srv_tasks.join_next().await.is_some() {}
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}
