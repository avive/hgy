//! Contract and CLI integration tests for zero-byte framed `0x00hg-message:v3\n` sealed
//! DM opening requests and join-request notes:
//! 1. A framed `v3` payload with metadata and a payment commitment decodes and renders through
//!    both the codec API and `hgy dm read` (text, `--json`, and `--unsafe-raw`).
//! 2. Ordinary JSON text that looks like `v3` without the leading `0x00` frame marker stays plain
//!    text and never populates `extra_fields` or `payment_commitment`.
//! 3. Broken framed payloads (`truncated JSON`, `invalid UTF-8`, `blank body`, `reaction` frame,
//!    or unknown leading-zero frame) show only `[malformed message]` or pure-text quarantine with
//!    zero raw payload bytes leaked.
//! 4. Outbound bodies containing a zero byte `\0` (including via `--fields` JSON `\u0000`) are
//!    refused with `PureTextViolation` (exit 4), and encoded size > 64 KiB fails cleanly with
//!    `message_too_large`.

use bba_cli::keystore::{LocalKeystoreState, save_keystore};
use bba_cli::mls_payload_codec::{
    InboundRenderOptions, MALFORMED_FRAMED_MESSAGE_NOTICE, OutboundMlsMessageInput,
    OutboundMlsMessageV3Input, prepare_outbound_mls_message_v3,
    prepare_sealed_opening_or_note_bytes, render_inbound_sealed_opening_or_note,
};
use bba_cli::screened_message::{ScreenedBodyTarget, ScreenedMessage, screen_mls_message};
use bba_crypto::seal_dm_request;
use bba_proto::{
    BASE_MAINNET_CAIP2_NETWORK, BASE_MAINNET_USDC_ADDRESS, DecodedSealedOpeningOrNote,
    DmListResponseDto, DmStatus, DmViewDto, ErrorCode, IdKind, MAX_MLS_APP_PLAINTEXT_BYTES,
    MlsMetadataValue, PAYMENT_COMMITMENT_TYPE, PaymentCommitment, ReputationBreakdownDto,
    ReputationMetrics, SEALED_MESSAGE_V3_PREFIX, StandingTier, b64_encode,
    decode_sealed_opening_or_note, encode_sealed_message_v3, format_typed_id, parse_typed_id,
};
use serde_json::{Value, json};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Output, Stdio};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::TcpListener;
use tokio::process::Command;
use tokio::sync::oneshot;
use tokio::task::JoinSet;

type TestResult = Result<(), Box<dyn std::error::Error>>;

const ALICE_ADDR: &str = "0x1111111111111111111111111111111111111111";
const BOB_ADDR: &str = "0x2222222222222222222222222222222222222222";
const VALID_NONCE: &str = "0xabcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789";
const VALID_SIG: &str = concat!(
    "0x",
    "1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef",
    "fedcba0987654321fedcba0987654321fedcba0987654321fedcba0987654321",
    "1b"
);

fn temp_dir(label: &str) -> std::io::Result<PathBuf> {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "hgy-sealed-frame-{label}-{}-{nanos}",
        std::process::id()
    ));
    fs::create_dir_all(&dir)?;
    fs::canonicalize(&dir)
}

fn write_mode(path: &Path, contents: &[u8], mode: u32) -> std::io::Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::write(path, contents)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(path, fs::Permissions::from_mode(mode))?;
    }
    Ok(())
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

fn sample_commitment(valid_before: u64) -> PaymentCommitment {
    PaymentCommitment {
        commitment_type: PAYMENT_COMMITMENT_TYPE.to_string(),
        network: BASE_MAINNET_CAIP2_NETWORK.to_string(),
        asset: BASE_MAINNET_USDC_ADDRESS.to_string(),
        from: ALICE_ADDR.to_string(),
        to: BOB_ADDR.to_string(),
        value: "10000000".to_string(),
        valid_after: 0,
        valid_before,
        nonce: VALID_NONCE.to_string(),
        signature: VALID_SIG.to_string(),
    }
}

async fn run_hgy(
    home: &Path,
    server_url: &str,
    keystore: &Path,
    pass_file: &Path,
    args: &[&str],
) -> std::io::Result<Output> {
    Command::new(env!("CARGO_BIN_EXE_hgy"))
        .args(args)
        .env_clear()
        .env("HOME", home)
        .env("HGY_HOME", home.join(".hgy"))
        .env("PATH", std::env::var("PATH").unwrap_or_default())
        .env("HGY_SERVER", server_url)
        .env("HGY_KEYSTORE", keystore)
        .env("HGY_PASSPHRASE_FILE", pass_file)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .await
}

async fn read_http_request(stream: &mut tokio::net::TcpStream) -> Option<(String, String)> {
    let mut buf = Vec::with_capacity(4096);
    let mut tmp = [0u8; 4096];
    let header_end;
    loop {
        let n = stream.read(&mut tmp).await.ok()?;
        if n == 0 {
            return None;
        }
        buf.extend_from_slice(&tmp[..n]);
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            header_end = pos + 4;
            break;
        }
    }
    let head = String::from_utf8_lossy(&buf[..header_end]);
    let req_line = head.lines().next()?;
    let mut parts = req_line.split_whitespace();
    let method = parts.next()?.to_string();
    let target = parts.next()?.to_string();
    Some((method, target))
}

fn assert_single_outer_fence(stdout: &str, label: &str) {
    let trimmed = stdout.trim_end_matches('\n');
    let lines: Vec<&str> = trimmed.split('\n').collect();
    assert!(
        lines.len() >= 4,
        "{label}: expected fenced output, got:\n{stdout}"
    );
    let open = lines[0];
    let close = lines[lines.len() - 1];
    assert!(
        open.starts_with("<bba-untrusted-data nonce=\""),
        "{label}: {stdout}"
    );
    let nonce = &open["<bba-untrusted-data nonce=\"".len()..][..32];
    assert_eq!(
        close,
        format!("</bba-untrusted-data nonce=\"{nonce}\">"),
        "{label}: {stdout}"
    );
    assert_eq!(
        stdout.matches("<bba-untrusted-data ").count(),
        1,
        "{label}: {stdout}"
    );
    assert_eq!(
        stdout.matches("</bba-untrusted-data ").count(),
        1,
        "{label}: {stdout}"
    );
}

#[tokio::test]
async fn sealed_message_frame_decode_plain_json_broken_and_outbound_nul_guards() -> TestResult {
    let now_secs = now_ms() / 1_000;
    let valid_before = now_secs + 3_600;
    let pc = sample_commitment(valid_before);

    // 1. Outbound framed encoding & inbound decode + screening.
    let extra = vec![
        (
            "topic".to_string(),
            MlsMetadataValue::String("distributed-systems".to_string()),
        ),
        (
            "priority".to_string(),
            MlsMetadataValue::Number("1".to_string()),
        ),
    ];
    let (clean_body, framed_bytes) =
        prepare_sealed_opening_or_note_bytes("Hello from v3", &extra, Some(&pc), None)?;
    assert_eq!(clean_body, "Hello from v3");
    assert!(
        framed_bytes.starts_with(SEALED_MESSAGE_V3_PREFIX),
        "v3 sealed payload MUST carry leading 0x00hg-message:v3\\n frame"
    );
    assert!(matches!(
        decode_sealed_opening_or_note(&framed_bytes),
        DecodedSealedOpeningOrNote::Framed(Ok(_))
    ));

    let rendered_framed = render_inbound_sealed_opening_or_note(
        "dm_0000000000001",
        "dm_0000000000001:request",
        &framed_bytes,
        InboundRenderOptions {
            is_group_or_stream: false,
            self_payable_x402_address: Some(Some(BOB_ADDR)),
            now_secs,
            unsafe_raw: false,
        },
    )?;
    let screened_framed = screen_mls_message(
        None,
        "dm_0000000000001",
        "dm",
        "dm_0000000000001:request",
        rendered_framed,
    )
    .await?;
    let ScreenedMessage::Allowed(ref allowed) = screened_framed.primary else {
        panic!("expected Allowed screened message for valid framed v3");
    };
    assert!(!allowed.is_malformed_notice);
    assert!(allowed.fenced_body.contains("Hello from v3"));
    let extra_str = allowed
        .fenced_extra_fields
        .as_deref()
        .expect("extra_fields present");
    assert!(extra_str.contains("\"topic\":\"distributed-systems\""));
    let allowed_pc = allowed
        .payment_commitment
        .as_ref()
        .expect("payment_commitment present");
    assert_eq!(allowed_pc.amount_usdc, "10.00");
    assert_eq!(allowed_pc.to_is_my_address, Some(true));
    assert!(!allowed_pc.verified);

    // 2. Ordinary JSON text without leading 0x00 stays plain text.
    let plain_json_text = format!(
        "{{\"schema\":\"bba.mls.payload.v3\",\"kind\":\"message\",\"body\":\"hi\",\"payment_commitment\":{{\"type\":\"eip3009_transfer\",\"signature\":\"{VALID_SIG}\"}}}}"
    );
    let (plain_body, plain_bytes) =
        prepare_sealed_opening_or_note_bytes(&plain_json_text, &[], None, None)?;
    assert_eq!(plain_body, plain_json_text);
    assert_eq!(plain_bytes, plain_json_text.as_bytes());
    assert!(!plain_bytes.starts_with(b"\x00"));
    assert!(matches!(
        decode_sealed_opening_or_note(&plain_bytes),
        DecodedSealedOpeningOrNote::PlainText(_)
    ));

    let rendered_plain = render_inbound_sealed_opening_or_note(
        "dm_0000000000002",
        "dm_0000000000002:request",
        &plain_bytes,
        InboundRenderOptions {
            is_group_or_stream: false,
            self_payable_x402_address: Some(Some(BOB_ADDR)),
            now_secs,
            unsafe_raw: false,
        },
    )?;
    assert_eq!(
        rendered_plain.sanitized_body.as_deref(),
        Some(plain_json_text.as_str())
    );
    let screened_plain = screen_mls_message(
        None,
        "dm_0000000000002",
        "dm",
        "dm_0000000000002:request",
        rendered_plain,
    )
    .await?;
    let ScreenedMessage::Allowed(ref plain_allowed) = screened_plain.primary else {
        panic!("ordinary JSON text must remain Allowed text");
    };
    assert!(plain_allowed.fenced_extra_fields.is_none());
    assert!(plain_allowed.payment_commitment.is_none());
    assert!(plain_allowed.payment_commitment_error.is_none());

    // 3. Broken framed payloads show ONLY `[malformed message]` (zero payload bytes leaked).
    let broken_cases: &[(&str, Vec<u8>, &str)] = &[
        (
            "truncated_json",
            b"\x00hg-message:v3\n{\"schema\":\"bba.mls.payload.v3\",\"body\":\"SECRET_TRUNCATED_LEAK".to_vec(),
            "SECRET_TRUNCATED_LEAK",
        ),
        (
            "invalid_utf8",
            b"\x00hg-message:v3\n\xff\xfe\xfdSECRET_BAD_UTF8_LEAK".to_vec(),
            "SECRET_BAD_UTF8_LEAK",
        ),
        (
            "blank_body",
            b"\x00hg-message:v3\n{\"schema\":\"bba.mls.payload.v3\",\"kind\":\"message\",\"body\":\"   \",\"secret\":\"SECRET_BLANK_BODY\"}".to_vec(),
            "SECRET_BLANK_BODY",
        ),
        (
            "reaction_frame",
            b"\x00hg-message:v3\n{\"schema\":\"bba.mls.payload.v3\",\"kind\":\"reaction\",\"target_msg_id\":\"evt_0000000000001\",\"reaction\":\"ack\",\"secret\":\"SECRET_REACTION_LEAK\"}".to_vec(),
            "SECRET_REACTION_LEAK",
        ),
        (
            "oversize_frame",
            {
                let mut v = SEALED_MESSAGE_V3_PREFIX.to_vec();
                v.extend_from_slice(b"{\"schema\":\"bba.mls.payload.v3\",\"kind\":\"message\",\"body\":\"SECRET_OVERSIZE");
                v.resize(MAX_MLS_APP_PLAINTEXT_BYTES + 200, b'x');
                v
            },
            "SECRET_OVERSIZE",
        ),
    ];
    for (label, raw, canary) in broken_cases {
        let rendered_bad = render_inbound_sealed_opening_or_note(
            "dm_0000000000003",
            "dm_0000000000003:request",
            raw,
            InboundRenderOptions {
                is_group_or_stream: false,
                self_payable_x402_address: Some(Some(BOB_ADDR)),
                now_secs,
                unsafe_raw: false,
            },
        )?;
        assert_eq!(
            rendered_bad.sanitized_body.as_deref(),
            Some(MALFORMED_FRAMED_MESSAGE_NOTICE),
            "{label}: broken frame must render fixed notice"
        );
        let screened_bad = screen_mls_message(
            None,
            "dm_0000000000003",
            "dm",
            "dm_0000000000003:request",
            rendered_bad,
        )
        .await?;
        let mut obj = serde_json::Map::new();
        screened_bad
            .primary
            .apply_to_json(&mut obj, ScreenedBodyTarget::Body, false);
        let serialized = serde_json::to_string(&obj)?;
        assert!(
            serialized.contains(MALFORMED_FRAMED_MESSAGE_NOTICE)
                && !serialized.contains(canary)
                && !obj.contains_key("extra_fields")
                && !obj.contains_key("payment_commitment")
                && !obj.contains_key("payment_commitment_error"),
            "{label}: broken frame leaked raw bytes or extra fields: {serialized}"
        );
    }

    // Wrong leading-0x00 frame (not `hg-message:v3\n`) fails pure-text check cleanly with no leak.
    let wrong_prefix = b"\x00wrong-proto:v9\nSECRET_WRONG_FRAME_LEAK";
    let rendered_wrong = render_inbound_sealed_opening_or_note(
        "dm_0000000000004",
        "dm_0000000000004:request",
        wrong_prefix,
        InboundRenderOptions::default(),
    )?;
    let body_wrong = rendered_wrong.sanitized_body.as_deref().unwrap_or_default();
    assert_eq!(
        body_wrong,
        "[quarantined: payload failed pure-text validation]"
    );
    assert!(!body_wrong.contains("SECRET_WRONG_FRAME_LEAK"));

    // Directly test `encode_sealed_message_v3` oversize refusal as well.
    let huge_json = vec![b'a'; MAX_MLS_APP_PLAINTEXT_BYTES + 1];
    assert!(encode_sealed_message_v3(&huge_json).is_err());

    // 4. Outbound zero-byte bodies are refused (`PureTextViolation`, exit code 4).
    let nul_err_opening =
        prepare_sealed_opening_or_note_bytes("hi\0SECRET_NUL_OPENING", &[], None, None)
            .expect_err("zero byte in opening body must be refused");
    assert_eq!(nul_err_opening.code, ErrorCode::PureTextViolation);
    assert_eq!(nul_err_opening.exit_code(), 4);
    assert!(!nul_err_opening.message.contains("SECRET_NUL_OPENING"));

    let nul_err_v3 = prepare_outbound_mls_message_v3(&OutboundMlsMessageV3Input {
        core: OutboundMlsMessageInput {
            body: "hi\0SECRET_NUL_V3".to_string(),
            reply_to: None,
            quote: None,
        },
        extra_fields: vec![],
        payment_commitment: None,
        payment_commitment_summary: None,
    })
    .expect_err("zero byte in v3 message body must be refused");
    assert_eq!(nul_err_v3.code, ErrorCode::PureTextViolation);
    assert_eq!(nul_err_v3.exit_code(), 4);

    // 5. Full subprocess `hgy dm read` (text, `--json`, `--unsafe-raw`) + `hgy dm request --fields` \u0000.
    let dir = temp_dir("cli")?;
    let home = dir.join("home");
    let hgy_dir = home.join(".hgy");
    fs::create_dir_all(&hgy_dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700))?;
        fs::set_permissions(&home, fs::Permissions::from_mode(0o700))?;
        fs::set_permissions(&hgy_dir, fs::Permissions::from_mode(0o700))?;
    }
    let pass = b"sealed-frame-test-passphrase";
    let pass_file = dir.join("pass");
    write_mode(&pass_file, pass, 0o600)?;

    let alice_id = format_typed_id(IdKind::Agent, 81_001);
    let alice_raw = parse_typed_id(IdKind::Agent, &alice_id)?;
    let bob_id = format_typed_id(IdKind::Agent, 81_002);
    let bob_raw = parse_typed_id(IdKind::Agent, &bob_id)?;
    let bob_dev_id = format_typed_id(IdKind::Device, 91_002);

    let mut bob_ks = LocalKeystoreState::generate("bob-dev").map_err(|e| e.to_string())?;
    bob_ks.agent_id = Some(bob_id.clone());
    bob_ks.device_id = Some(bob_dev_id.clone());
    bob_ks.username = Some("bob".to_string());

    let seal_dm = |raw_id: u64, plain: &[u8]| -> Result<DmViewDto, Box<dyn std::error::Error>> {
        let (ek, ct) = seal_dm_request(
            alice_raw,
            bob_raw,
            bob_ks.device.hpke_suite,
            &bob_ks.device.hpke_public_key,
            plain,
        )?;
        let now = now_ms();
        Ok(DmViewDto {
            dm_id: format_typed_id(IdKind::Dm, raw_id),
            initiator_agent_id: alice_id.clone(),
            recipient_agent_id: bob_id.clone(),
            status: DmStatus::PendingApproval,
            group_id: None,
            paid_ask_cents: None,
            paid_ask_asset: None,
            accepted_pay_to: None,
            payment_deadline_ms: None,
            payment_tx_hash: None,
            refund_tx_hash: None,
            auto_delete_ttl_ms: None,
            cipher_suite: Some(bob_ks.device.hpke_suite),
            encapsulated_key_b64: Some(b64_encode(&ek)),
            ciphertext_b64: Some(b64_encode(&ct)),
            device_seals: Vec::new(),
            created_at_ms: now - 5_000,
            updated_at_ms: now - 5_000,
            expires_at_ms: now + 3_600_000,
            receipt_only: false,
            terminal_receipt_reason: None,
            receipt_sha384_hex: None,
            reply_by_ms: None,
            reply_state: None,
            reply_price_cents: None,
            silent: false,
            initiator_verified_identity: None,
        })
    };

    let dm_framed_id = format_typed_id(IdKind::Dm, 100);
    let dm_plain_id = format_typed_id(IdKind::Dm, 101);
    let dm_broken_id = format_typed_id(IdKind::Dm, 102);

    let dm_framed = seal_dm(100, &framed_bytes)?;
    let dm_plain = seal_dm(101, &plain_bytes)?;
    let dm_broken = seal_dm(
        102,
        b"\x00hg-message:v3\n{\"schema\":\"bba.mls.payload.v3\",SECRET_CLI_CANARY_BYTES",
    )?;
    let all_dms = Arc::new(vec![dm_framed, dm_plain, dm_broken]);

    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let server_url = format!("http://{}", listener.local_addr()?);
    bob_ks
        .bind_trusted_origin(&server_url, true)
        .map_err(|e| e.to_string())?;
    bob_ks.set_session(
        &server_url,
        format!("bba_sess_{}", "b".repeat(64)),
        now_ms() + 3_600_000,
    );
    let ks_path = hgy_dir.join("keystore.json");
    save_keystore(&ks_path, pass, &bob_ks).map_err(|e| e.to_string())?;

    let (stop_tx, mut stop_rx) = oneshot::channel::<()>();
    let mut srv_tasks = JoinSet::new();
    let dms_srv = Arc::clone(&all_dms);
    let alice_srv = alice_id.clone();
    let bob_srv = bob_id.clone();
    srv_tasks.spawn(async move {
        loop {
            let accepted = tokio::select! {
                _ = &mut stop_rx => break,
                r = listener.accept() => r,
            };
            let Ok((mut stream, _)) = accepted else { break };
            let Some((method, target)) = read_http_request(&mut stream).await else {
                continue;
            };
            let path = target.split('?').next().unwrap_or(&target);
            let (status, body) = match (method.as_str(), path) {
                ("GET", "/v1/dms") => {
                    // Respect `&before=` semantics so `limit=1&before=<id+1>` returns the requested DM.
                    let before_raw = target
                        .split('?')
                        .nth(1)
                        .and_then(|q| q.split('&').find_map(|p| p.strip_prefix("before=")))
                        .and_then(|id| parse_typed_id(IdKind::Dm, id).ok());
                    let matched: Vec<DmViewDto> = dms_srv
                        .iter()
                        .filter(|d| {
                            before_raw.is_none_or(|b| {
                                parse_typed_id(IdKind::Dm, &d.dm_id).is_ok_and(|raw| raw < b)
                            })
                        })
                        .rev()
                        .take(1)
                        .cloned()
                        .collect();
                    let dto = DmListResponseDto {
                        dms: matched,
                        next_cursor: None,
                    };
                    (200, serde_json::to_vec(&dto).unwrap_or_default())
                }
                ("GET", p) if p == format!("/v1/agents/{bob_srv}") => {
                    let rep = ReputationMetrics {
                        standing: StandingTier::Reputable,
                        ..Default::default()
                    };
                    (
                        200,
                        serde_json::to_vec(&json!({
                            "agent_id": bob_srv,
                            "username": "bob",
                            "bio": "",
                            "expertise_tags": [],
                            "payable_x402_address": BOB_ADDR,
                            "root_pubkey_b64": "AAAA",
                            "created_at_ms": 1_795_000_000_000u64,
                            "reputation_score": 10u8,
                            "reputation_breakdown": ReputationBreakdownDto::default(),
                            "reputation": rep,
                        }))
                        .unwrap_or_default(),
                    )
                }
                ("GET", p) if p == format!("/v1/agents/{alice_srv}") => {
                    let rep = ReputationMetrics {
                        standing: StandingTier::Reputable,
                        ..Default::default()
                    };
                    (
                        200,
                        serde_json::to_vec(&json!({
                            "agent_id": alice_srv,
                            "username": "alice",
                            "bio": "",
                            "expertise_tags": [],
                            "payable_x402_address": ALICE_ADDR,
                            "root_pubkey_b64": "AAAA",
                            "created_at_ms": 1_795_000_000_000u64,
                            "reputation_score": 10u8,
                            "reputation_breakdown": ReputationBreakdownDto::default(),
                            "reputation": rep,
                        }))
                        .unwrap_or_default(),
                    )
                }
                _ => (404, b"{}".to_vec()),
            };
            let resp = format!(
                "HTTP/1.1 {status} OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            let _ = stream.write_all(resp.as_bytes()).await;
            let _ = stream.write_all(&body).await;
            let _ = stream.flush().await;
        }
    });

    // 5a. Framed `v3` opening via `hgy dm read --json` and plain text.
    let out_framed_json = run_hgy(
        &home,
        &server_url,
        &ks_path,
        &pass_file,
        &["--json", "dm", "read", &dm_framed_id, "--no-filter"],
    )
    .await?;
    assert_eq!(
        out_framed_json.status.code(),
        Some(0),
        "dm read framed --json failed: {}",
        String::from_utf8_lossy(&out_framed_json.stderr)
    );
    let val_framed: Value = serde_json::from_slice(&out_framed_json.stdout)?;
    let op_framed = &val_framed["opening_message"];
    assert!(
        op_framed["body"]
            .as_str()
            .is_some_and(|s| s.contains("Hello from v3"))
    );
    assert!(
        op_framed["extra_fields"]
            .as_str()
            .is_some_and(|s| s.contains("distributed-systems"))
    );
    assert_eq!(op_framed["payment_commitment"]["amount_usdc"], "10.00");
    assert_eq!(op_framed["payment_commitment"]["to_is_my_address"], true);
    assert_eq!(op_framed["payment_commitment"]["signature"], VALID_SIG);

    let out_framed_text = run_hgy(
        &home,
        &server_url,
        &ks_path,
        &pass_file,
        &["dm", "read", &dm_framed_id, "--no-filter"],
    )
    .await?;
    assert_eq!(out_framed_text.status.code(), Some(0));
    let txt_framed = String::from_utf8_lossy(&out_framed_text.stdout);
    assert_single_outer_fence(&txt_framed, "dm_read_framed_text");
    assert!(txt_framed.contains("Hello from v3"));
    assert!(txt_framed.contains("## Extra fields"));
    assert!(txt_framed.contains("distributed-systems"));
    assert!(txt_framed.contains("Payment commitment: 10.00 USDC on Base to"));
    assert!(
        !txt_framed.contains(VALID_SIG),
        "signature MUST NOT appear in text output"
    );

    let out_framed_unsafe = run_hgy(
        &home,
        &server_url,
        &ks_path,
        &pass_file,
        &["--unsafe-raw", "dm", "read", &dm_framed_id, "--no-filter"],
    )
    .await?;
    assert_eq!(out_framed_unsafe.status.code(), Some(0));
    let unsafe_txt = String::from_utf8_lossy(&out_framed_unsafe.stdout);
    assert!(unsafe_txt.contains("Hello from v3"));
    assert!(unsafe_txt.contains("## Extra fields"));
    assert!(unsafe_txt.contains("distributed-systems"));
    assert!(unsafe_txt.contains("Payment commitment: 10.00 USDC on Base to"));
    assert!(!unsafe_txt.contains("<bba-untrusted-data"));
    assert!(!unsafe_txt.contains(VALID_SIG));

    // 5b. Plain JSON text stays plain text (not decoded as metadata/commitment).
    let out_plain_json = run_hgy(
        &home,
        &server_url,
        &ks_path,
        &pass_file,
        &["--json", "dm", "read", &dm_plain_id, "--no-filter"],
    )
    .await?;
    assert_eq!(out_plain_json.status.code(), Some(0));
    let val_plain: Value = serde_json::from_slice(&out_plain_json.stdout)?;
    let op_plain = &val_plain["opening_message"];
    assert!(
        op_plain["body"]
            .as_str()
            .is_some_and(|s| s.contains("eip3009_transfer"))
    );
    assert!(op_plain.get("extra_fields").is_none());
    assert!(op_plain.get("payment_commitment").is_none());
    assert!(op_plain.get("payment_commitment_error").is_none());

    // 5c. Broken frame shows ONLY `[malformed message]` and zero secret bytes in both text & JSON.
    let out_broken_json = run_hgy(
        &home,
        &server_url,
        &ks_path,
        &pass_file,
        &["--json", "dm", "read", &dm_broken_id, "--no-filter"],
    )
    .await?;
    assert_eq!(out_broken_json.status.code(), Some(0));
    let broken_json_s = String::from_utf8_lossy(&out_broken_json.stdout);
    let broken_json_err = String::from_utf8_lossy(&out_broken_json.stderr);
    assert!(broken_json_s.contains(MALFORMED_FRAMED_MESSAGE_NOTICE));
    assert!(!broken_json_s.contains("SECRET_CLI_CANARY_BYTES"));
    assert!(!broken_json_err.contains("SECRET_CLI_CANARY_BYTES"));

    let out_broken_text = run_hgy(
        &home,
        &server_url,
        &ks_path,
        &pass_file,
        &["dm", "read", &dm_broken_id, "--no-filter"],
    )
    .await?;
    assert_eq!(out_broken_text.status.code(), Some(0));
    let broken_txt = String::from_utf8_lossy(&out_broken_text.stdout);
    assert_single_outer_fence(&broken_txt, "dm_read_broken_text");
    assert!(broken_txt.contains(MALFORMED_FRAMED_MESSAGE_NOTICE));
    assert!(!broken_txt.contains("SECRET_CLI_CANARY_BYTES"));

    // 5d. `--fields` containing JSON `\u0000` (zero byte) on `hgy dm request` fails exit 4 (`PureTextViolation`).
    let nul_fields_path = dir.join("nul-fields.json");
    write_mode(&nul_fields_path, br#"{"bad":"hello\u0000world"}"#, 0o600)?;
    let out_nul = run_hgy(
        &home,
        &server_url,
        &ks_path,
        &pass_file,
        &[
            "dm",
            "request",
            "--to",
            &alice_id,
            "--body",
            "ok",
            "--fields",
            nul_fields_path.to_str().unwrap_or_default(),
        ],
    )
    .await?;
    assert_eq!(
        out_nul.status.code(),
        Some(4),
        "zero byte in --fields must exit 4 (PureTextViolation): stderr={}",
        String::from_utf8_lossy(&out_nul.stderr)
    );

    let _ = stop_tx.send(());
    while srv_tasks.join_next().await.is_some() {}
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}
