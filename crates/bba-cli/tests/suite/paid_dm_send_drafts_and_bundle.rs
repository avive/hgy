//! CLI and mock-server integration tests for sender-side Paid Messages (`hgy dm send --pay`,
//! `--from`, `--auto-delete-ttl-ms`, `--draft`, `--signature`), `dm-drafts.enc` lifecycle
//! (24-hour TTL, 20-draft cap, sequential numbering from 1, zero signature storage, kept across
//! empties for monotonic numbering, left out of state bundles, `--wipe-local`), `[pre_pay]`
//! confirmation/release/uncertain-hold/approval-digest tracking, inline-signature non-leakage,
//! ERC-6492 refusal, lost-answer `409` idempotent recovery, stale/unneeded/rate-limited handling,
//! and `402` `details.message_price` hints (`design doc 43` §§1, 2, 4, 5.2–5.4, 7–10).

use crate::common::callback_capture::CallbackCapture;
use crate::common::files::{now_unix_ms, temp_dir, write_mode};
use crate::common::run::HgyRun;
use crate::common::shown_keys::keys_answer;
use bba_cli::keystore::{LocalKeystoreState, save_keystore};
use bba_cli::mls_state::bundle::decode_state_bundle;
use bba_cli::paid_dm_drafts::{
    MAX_PAID_DM_DRAFTS, PAID_DM_DRAFT_TTL_MS, PAID_DM_DRAFTS_FILENAME, PaidDmDraftsFileV1,
    resolve_paid_dm_drafts_path,
};
use bba_crypto::{
    AccountDeletionReceiptV1SignInput, RootIdentity, SealedKeystore, SignedRequest as _,
    SigningAgent, canonical_account_deletion_receipt_v1_bytes, open_dm_request, open_mls_state,
    seal_mls_state, verify_ml_dsa_87,
};
use bba_proto::{
    AccountDeletionReceiptDto, AccountDeletionReceiptState, AgentMessagePriceViewDto, ApiErrorBody,
    AttachedPaymentTermsDto, BASE_MAINNET_USDC_ADDRESS, CipherSuiteId, CreateDmRequestDto,
    DecodedMlsPayloadOutcome, DecodedSealedOpeningOrNote, DmListResponseDto, DmStatus, DmViewDto,
    ERC6492_MAGIC_SUFFIX_HEX, ErrorCode, ErrorCurrentTermsDto, ErrorDetailsDto, IdKind,
    MESSAGE_PRICE_BEFORE_YOU_PAY, MessagePriceDto, MessagePricePaymentStatus, MlsDecodedKind,
    PublicAgentProfileDto, ResponsivenessSummaryDto, WebhookPublicKeyDto,
    WebhookSigningKeysResponseDto, b64_decode, b64_encode, decode_sealed_opening_or_note,
    format_typed_id, parse_typed_id,
};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::fs;
use std::path::Path;
use std::process::Output;
use tokio::io::{AsyncBufReadExt as _, AsyncReadExt as _, AsyncWriteExt as _, BufReader};
use tokio::net::TcpListener;
use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinSet;

type TestResult = Result<(), Box<dyn std::error::Error>>;

const ALICE_ADDR: &str = "0x1111111111111111111111111111111111111111";
const RAE_ADDR: &str = "0x2222222222222222222222222222222222222222";
const RAE_NEW_ADDR: &str = "0x3333333333333333333333333333333333333333";

const SIG_65_CANARY: &str = concat!(
    "0x",
    "a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90",
    "deadbeef12345678deadbeef12345678deadbeef12345678deadbeef12345678",
    "1b"
);

fn smart_wallet_sig(len_bytes: usize, fill_hex: &str) -> String {
    format!("0x{}", fill_hex.repeat(len_bytes))
}

fn erc6492_sig(canary: &str) -> String {
    format!("0x{canary}{}{ERC6492_MAGIC_SUFFIX_HEX}", "cd".repeat(80))
}

#[derive(Clone)]
enum PostRequestMode {
    Accept,
    Return503,
    ReturnLostAnswerConflict {
        dm_id: String,
    },
    ReturnStalePrice {
        price_cents: u64,
        within_hours: u32,
        payout_address: String,
    },
    ReturnPaymentNotNeeded,
    ReturnRateLimited {
        hint: Option<String>,
        retry_after_ms: u64,
    },
    Return402MessagePrice {
        amount_cents: u64,
        within_hours: u32,
    },
}

enum MockCtrl {
    SetPriceView(AgentMessagePriceViewDto),
    SetPostMode(PostRequestMode),
    TakePosts(oneshot::Sender<Vec<(Option<String>, CreateDmRequestDto)>>),
}

struct MockState {
    price_view: AgentMessagePriceViewDto,
    post_mode: PostRequestMode,
    next_dm_num: u64,
    posted: Vec<(Option<String>, CreateDmRequestDto)>,
    created_dms: BTreeMap<String, DmViewDto>,
}

async fn write_http_json(
    stream: &mut tokio::net::TcpStream,
    status: &str,
    body: &[u8],
) -> std::io::Result<()> {
    let head = format!(
        "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    stream.write_all(head.as_bytes()).await?;
    stream.write_all(body).await?;
    stream.flush().await
}

async fn spawn_paid_sender_mock(
    alice_ks: &LocalKeystoreState,
    rae_ks: &LocalKeystoreState,
    initial_view: AgentMessagePriceViewDto,
) -> Result<
    (
        String,
        mpsc::UnboundedSender<MockCtrl>,
        oneshot::Sender<()>,
        JoinSet<()>,
    ),
    Box<dyn std::error::Error>,
> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let server_url = format!("http://{}", listener.local_addr()?);
    let (ctrl_tx, mut ctrl_rx) = mpsc::unbounded_channel::<MockCtrl>();
    let (stop_tx, mut stop_rx) = oneshot::channel::<()>();
    let mut tasks = JoinSet::new();

    let alice_id = alice_ks.agent_id.clone().unwrap_or_default();
    let rae_id = rae_ks.agent_id.clone().unwrap_or_default();
    let alice_keys_json = serde_json::to_vec(&keys_answer(alice_ks))?;
    let rae_keys_json = serde_json::to_vec(&keys_answer(rae_ks))?;
    let rae_profile_json = serde_json::to_vec(&PublicAgentProfileDto {
        agent_id: rae_id.clone(),
        username: Some("rae".to_string()),
        payable_x402_address: Some(RAE_ADDR.to_string()),
        message_price: initial_view.message_price,
        ..Default::default()
    })?;
    let empty_dms_json = serde_json::to_vec(&DmListResponseDto {
        dms: Vec::new(),
        next_cursor: None,
    })?;
    let kp_count_json = serde_json::to_vec(&json!({ "available": 16 }))?;
    let not_found_json = serde_json::to_vec(&ApiErrorBody::new(ErrorCode::NotFound, "not found"))?;
    let webhook_signer = RootIdentity::generate()?;
    let webhook_key_id = "whk-paid-dm-test".to_string();
    let webhook_keys_json = serde_json::to_vec(&WebhookSigningKeysResponseDto {
        signature_suite: CipherSuiteId::MlDsa87,
        current: WebhookPublicKeyDto {
            key_id: webhook_key_id.clone(),
            pubkey_b64: b64_encode(webhook_signer.public_key_bytes()),
            created_at_ms: 1,
            expires_at_ms: None,
        },
        previous: None,
    })?;
    let server_origin_for_receipt = server_url.clone();

    tasks.spawn(async move {
        let mut st = MockState {
            price_view: initial_view,
            post_mode: PostRequestMode::Accept,
            next_dm_num: 910_001,
            posted: Vec::new(),
            created_dms: BTreeMap::new(),
        };
        loop {
            let accepted = tokio::select! {
                _ = &mut stop_rx => break,
                Some(cmd) = ctrl_rx.recv() => {
                    match cmd {
                        MockCtrl::SetPriceView(v) => st.price_view = v,
                        MockCtrl::SetPostMode(m) => st.post_mode = m,
                        MockCtrl::TakePosts(tx) => {
                            let _ = tx.send(std::mem::take(&mut st.posted));
                        }
                    }
                    continue;
                }
                r = listener.accept() => r,
            };
            let Ok((mut stream, _)) = accepted else { break };
            let mut reader = BufReader::new(&mut stream);
            let mut req_line = String::new();
            if reader.read_line(&mut req_line).await.unwrap_or(0) == 0 {
                continue;
            }
            let mut parts = req_line.split_whitespace();
            let method = parts.next().unwrap_or("").to_string();
            let target = parts.next().unwrap_or("").to_string();
            let mut content_len: usize = 0;
            let mut idem_key: Option<String> = None;
            loop {
                let mut hdr = String::new();
                if reader.read_line(&mut hdr).await.unwrap_or(0) == 0 || hdr == "\r\n" {
                    break;
                }
                if let Some((k, v)) = hdr.split_once(':') {
                    if k.eq_ignore_ascii_case("content-length") {
                        content_len = v.trim().parse().unwrap_or(0);
                    } else if k.eq_ignore_ascii_case("idempotency-key") {
                        idem_key = Some(v.trim().to_string());
                    }
                }
            }
            let mut body_bytes = vec![0u8; content_len];
            if content_len > 0 {
                let _ = reader.read_exact(&mut body_bytes).await;
            }
            let path = target.split('?').next().unwrap_or(&target);
            let (status, resp_bytes): (&str, Vec<u8>) = if method == "GET"
                && (path == "/v1/agents/%40rae"
                    || path == "/v1/agents/@rae"
                    || path == format!("/v1/agents/{rae_id}"))
            {
                ("200 OK", rae_profile_json.clone())
            } else if method == "GET"
                && (path == format!("/v1/agents/{rae_id}/message-price")
                    || path == "/v1/agents/%40rae/message-price")
            {
                (
                    "200 OK",
                    serde_json::to_vec(&st.price_view).unwrap_or_default(),
                )
            } else if method == "GET" && path == format!("/v1/agents/{rae_id}/keys") {
                ("200 OK", rae_keys_json.clone())
            } else if method == "GET" && path == format!("/v1/agents/{alice_id}/keys") {
                ("200 OK", alice_keys_json.clone())
            } else if method == "GET" && path == "/v1/mls/key-packages/count" {
                ("200 OK", kp_count_json.clone())
            } else if method == "GET" && path == "/v1/webhooks/signing-key" {
                ("200 OK", webhook_keys_json.clone())
            } else if method == "POST"
                && let Some(target_agent_id) = path
                    .strip_prefix("/v1/agents/")
                    .and_then(|s| s.strip_suffix("/deletion-receipt"))
                && let Ok(target_agent_raw) = parse_typed_id(IdKind::Agent, target_agent_id)
            {
                let sentinel_sha = [0x42u8; 48];
                let sentinel_hex = "42".repeat(48);
                let input = AccountDeletionReceiptV1SignInput {
                    suite: CipherSuiteId::MlDsa87,
                    server_origin_utf8: &server_origin_for_receipt,
                    agent_id: target_agent_raw,
                    deletion_generation: 1,
                    deleted_at_day_utc_iso10: "2026-12-31",
                    sentinel_seq: 1,
                    sentinel_line_sha384: &sentinel_sha,
                    server_key_id: &webhook_key_id,
                };
                let canonical_receipt = canonical_account_deletion_receipt_v1_bytes(&input);
                let server_sig = webhook_signer
                    .sign_bytes(&canonical_receipt)
                    .unwrap_or_default();
                let dto = AccountDeletionReceiptDto {
                    state: AccountDeletionReceiptState::Completed,
                    server_origin: server_origin_for_receipt.clone(),
                    agent_id: target_agent_id.to_string(),
                    deletion_generation: "1".to_string(),
                    deleted_at_day_utc: "2026-12-31".to_string(),
                    sentinel_seq: 1,
                    sentinel_line_sha384_hex: sentinel_hex,
                    server_key_id: webhook_key_id.clone(),
                    signature_suite: CipherSuiteId::MlDsa87,
                    server_signature_b64: b64_encode(&server_sig),
                };
                ("200 OK", serde_json::to_vec(&dto).unwrap_or_default())
            } else if method == "GET" && path == "/v1/dms" {
                if st.created_dms.is_empty() {
                    ("200 OK", empty_dms_json.clone())
                } else {
                    let dms: Vec<DmViewDto> = st.created_dms.values().rev().cloned().collect();
                    (
                        "200 OK",
                        serde_json::to_vec(&DmListResponseDto {
                            dms,
                            next_cursor: None,
                        })
                        .unwrap_or_default(),
                    )
                }
            } else if method == "POST" && path == "/v1/dms/requests" {
                let parsed: CreateDmRequestDto =
                    serde_json::from_slice(&body_bytes).unwrap_or_default();
                st.posted.push((idem_key.clone(), parsed.clone()));
                match &st.post_mode {
                    PostRequestMode::Accept => {
                        let dm_id = format_typed_id(IdKind::Dm, st.next_dm_num);
                        st.next_dm_num += 1;
                        let now = now_unix_ms();
                        let dm = DmViewDto {
                            dm_id: dm_id.clone(),
                            initiator_agent_id: alice_id.clone(),
                            recipient_agent_id: parsed.recipient_agent_id.clone(),
                            status: DmStatus::PendingApproval,
                            cipher_suite: Some(parsed.cipher_suite),
                            encapsulated_key_b64: Some(parsed.encapsulated_key_b64.clone()),
                            ciphertext_b64: Some(parsed.ciphertext_b64.clone()),
                            device_seals: parsed.device_seals.clone(),
                            attached_payment: parsed.attached_payment.clone(),
                            created_at_ms: now,
                            updated_at_ms: now,
                            expires_at_ms: now + 7 * 86_400_000,
                            ..Default::default()
                        };
                        st.created_dms.insert(dm_id, dm.clone());
                        ("201 Created", serde_json::to_vec(&dm).unwrap_or_default())
                    }
                    PostRequestMode::Return503 => (
                        "503 Service Unavailable",
                        serde_json::to_vec(&ApiErrorBody::new(
                            ErrorCode::ServiceUnavailable,
                            "simulated response drop",
                        ))
                        .unwrap_or_default(),
                    ),
                    PostRequestMode::ReturnLostAnswerConflict { dm_id } => {
                        let mut body = ApiErrorBody::new(
                            ErrorCode::Conflict,
                            format!(
                                "This Idempotency-Key was already used for another request, which created `{dm_id}`. Nothing new was created."
                            ),
                        )
                        .with_hint("idempotency_key_reused_with_different_payload")
                        .with_details(ErrorDetailsDto {
                            object: Some("dm".to_string()),
                            current_id: Some(dm_id.clone()),
                            ..Default::default()
                        });
                        body.retryable = false;
                        ("409 Conflict", serde_json::to_vec(&body).unwrap_or_default())
                    }
                    PostRequestMode::ReturnStalePrice {
                        price_cents,
                        within_hours,
                        payout_address,
                    } => {
                        let body = ApiErrorBody::new(
                            ErrorCode::StaleVersion,
                            "attached payment terms do not match recipient's current message price",
                        )
                        .with_hint("refresh recipient message price and resubmit")
                        .with_details(ErrorDetailsDto {
                            object: Some("message_price".to_string()),
                            current_terms: Some(ErrorCurrentTermsDto {
                                price_cents: Some(*price_cents),
                                within_hours: Some(*within_hours),
                                payout_address: Some(payout_address.clone()),
                                ..Default::default()
                            }),
                            ..Default::default()
                        });
                        ("409 Conflict", serde_json::to_vec(&body).unwrap_or_default())
                    }
                    PostRequestMode::ReturnPaymentNotNeeded => {
                        let mut body = ApiErrorBody::new(
                            ErrorCode::Conflict,
                            "no payment is needed to message this agent; resend without attached_payment",
                        )
                        .with_hint("payment_not_needed")
                        .with_details(ErrorDetailsDto::reason("payment_not_needed"));
                        body.retryable = false;
                        ("409 Conflict", serde_json::to_vec(&body).unwrap_or_default())
                    }
                    PostRequestMode::ReturnRateLimited {
                        hint,
                        retry_after_ms,
                    } => {
                        let mut body = ApiErrorBody::new(
                            ErrorCode::RateLimited,
                            "rate limit reached on dm request",
                        )
                        .with_retry_after_ms(*retry_after_ms);
                        if let Some(h) = hint {
                            body = body.with_hint(h.clone());
                        }
                        (
                            "429 Too Many Requests",
                            serde_json::to_vec(&body).unwrap_or_default(),
                        )
                    }
                    PostRequestMode::Return402MessagePrice {
                        amount_cents,
                        within_hours,
                    } => (
                        "402 Payment Required",
                        serde_json::to_vec(
                            &ApiErrorBody::new(
                                ErrorCode::PaymentRequired,
                                "recipient requires a paid message; update hgy and send with --pay",
                            )
                            .with_hint("update hgy to send a paid message with --pay")
                            .with_details(ErrorDetailsDto {
                                message_price: Some(MessagePriceDto {
                                    amount_cents: *amount_cents,
                                    within_hours: *within_hours,
                                }),
                                ..Default::default()
                            }),
                        )
                        .unwrap_or_default(),
                    ),
                }
            } else {
                ("404 Not Found", not_found_json.clone())
            };
            let _ = write_http_json(&mut stream, status, &resp_bytes).await;
        }
    });

    Ok((server_url, ctrl_tx, stop_tx, tasks))
}

async fn run_hgy(
    home: &Path,
    server_url: &str,
    pass_file: &Path,
    hooks_cfg: Option<&Path>,
    stdin_bytes: Option<&[u8]>,
    args: &[&str],
) -> std::io::Result<Output> {
    let hgy_dir = home.join(".hgy");
    let mut run = HgyRun::new(home)
        .env("HGY_HOME", &hgy_dir)
        .server_env(server_url)
        .passphrase_file_env(pass_file);
    if let Some(hc) = hooks_cfg {
        run = run.hooks_config_env(hc);
    }
    run = match stdin_bytes {
        Some(b) => run.stdin_bytes(b.to_vec()),
        None => run.stdin_null(),
    };
    run.output(args).await
}

fn setup_enrolled_agent(
    hgy_dir: &Path,
    pass: &[u8],
    server_url: &str,
    agent_raw: u64,
    dev_raw: u64,
    username: &str,
) -> Result<LocalKeystoreState, Box<dyn std::error::Error>> {
    let mut ks =
        LocalKeystoreState::generate(format!("{username}-dev")).map_err(|e| e.to_string())?;
    ks.agent_id = Some(format_typed_id(IdKind::Agent, agent_raw));
    ks.device_id = Some(format_typed_id(IdKind::Device, dev_raw));
    ks.username = Some(username.to_string());
    crate::common::certified_keystore::certify_own_device(&mut ks)?;
    ks.bind_trusted_origin(server_url, true)
        .map_err(|e| e.to_string())?;
    ks.set_session(
        server_url,
        format!("bba_sess_{}", "s".repeat(64)),
        now_unix_ms() + 3_600_000,
    );
    save_keystore(&hgy_dir.join("keystore.json"), pass, &ks).map_err(|e| e.to_string())?;
    Ok(ks)
}

fn read_spend_ledger_json(path: &Path) -> Value {
    if !path.exists() {
        return json!({});
    }
    fs::read_to_string(path)
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_else(|| json!({}))
}

fn total_pending_entries(ledger: &Value) -> usize {
    ledger["pending"]
        .as_object()
        .map(|months| {
            months
                .values()
                .filter_map(Value::as_object)
                .map(serde_json::Map::len)
                .sum()
        })
        .unwrap_or(0)
}

fn total_confirmed_cents(ledger: &Value) -> u64 {
    ledger["entries"]
        .as_object()
        .map(|months| {
            months
                .values()
                .filter_map(Value::as_object)
                .flat_map(|m| m.values())
                .filter_map(Value::as_u64)
                .sum()
        })
        .unwrap_or(0)
}

#[tokio::test]
async fn paid_dm_send_draft_flow_statuses_smart_wallet_and_inline_sig_refusal() -> TestResult {
    let dir = temp_dir("paid-dm-send-flow")?;
    let home = dir.join("home");
    let hgy_dir = home.join(".hgy");
    fs::create_dir_all(&hgy_dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(&home, fs::Permissions::from_mode(0o700))?;
        fs::set_permissions(&hgy_dir, fs::Permissions::from_mode(0o700))?;
    }
    let pass = b"paid-dm-send-pass";
    let pass_file = dir.join("pass");
    write_mode(&pass_file, pass, 0o600)?;

    let alice_raw = 710_001u64;
    let alice_dev_raw = 720_001u64;
    let rae_raw = 710_002u64;
    let rae_dev_raw = 720_002u64;

    let mut rae_ks = LocalKeystoreState::generate("rae-dev").map_err(|e| e.to_string())?;
    rae_ks.agent_id = Some(format_typed_id(IdKind::Agent, rae_raw));
    rae_ks.device_id = Some(format_typed_id(IdKind::Device, rae_dev_raw));
    rae_ks.username = Some("rae".to_string());
    crate::common::certified_keystore::certify_own_device(&mut rae_ks)?;

    let mut alice_ks_seed = LocalKeystoreState::generate("alice-dev").map_err(|e| e.to_string())?;
    alice_ks_seed.agent_id = Some(format_typed_id(IdKind::Agent, alice_raw));
    alice_ks_seed.device_id = Some(format_typed_id(IdKind::Device, alice_dev_raw));
    alice_ks_seed.username = Some("alice".to_string());
    crate::common::certified_keystore::certify_own_device(&mut alice_ks_seed)?;

    let initial_view = AgentMessagePriceViewDto {
        message_price: Some(MessagePriceDto {
            amount_cents: 1_000,
            within_hours: 72,
        }),
        payout_address: Some(RAE_ADDR.to_string()),
        payment: MessagePricePaymentStatus::Needed,
        responsiveness: None,
    };

    let (server_url, ctrl_tx, stop_tx, mut srv_tasks) =
        spawn_paid_sender_mock(&alice_ks_seed, &rae_ks, initial_view).await?;

    alice_ks_seed
        .bind_trusted_origin(&server_url, true)
        .map_err(|e| e.to_string())?;
    alice_ks_seed.set_session(
        &server_url,
        format!("bba_sess_{}", "a".repeat(64)),
        now_unix_ms() + 3_600_000,
    );
    save_keystore(&hgy_dir.join("keystore.json"), pass, &alice_ks_seed)
        .map_err(|e| e.to_string())?;

    let pre_pay_cap = CallbackCapture::new(&dir, "pre-pay-cap");
    let pre_pay_script = dir.join("pre-pay.sh");
    write_mode(
        &pre_pay_script,
        format!(
            "#!/bin/sh\n{}printf '{{\"allow\":true}}\\n'\n",
            pre_pay_cap.shell_capture_stdin()
        )
        .as_bytes(),
        0o700,
    )?;
    let pre_send_cap = CallbackCapture::new(&dir, "pre-send-cap");
    let pre_send_script = dir.join("pre-send.sh");
    write_mode(
        &pre_send_script,
        format!(
            "#!/bin/sh\n{}printf '{{\"allow\":true}}\\n'\n",
            pre_send_cap.shell_capture_stdin()
        )
        .as_bytes(),
        0o700,
    )?;
    let ledger_path = dir.join("spend-ledger.json");
    let hooks_cfg = dir.join("hooks.toml");
    write_mode(
        &hooks_cfg,
        format!(
            "[pre_send]\ncommand = [\"{}\"]\ntimeout_ms = 5000\n\n[pre_pay]\nmax_monthly_usdc_cents = 50000\nspend_ledger_path = \"{}\"\ncommand = [\"{}\"]\ntimeout_ms = 5000\n",
            pre_send_script.display(),
            ledger_path.display(),
            pre_pay_script.display(),
        )
        .as_bytes(),
        0o600,
    )?;

    let drafts_path = hgy_dir.join(PAID_DM_DRAFTS_FILENAME);

    // 1. Local flag checks before any network/hook call.
    let no_from = run_hgy(
        &home,
        &server_url,
        &pass_file,
        Some(&hooks_cfg),
        None,
        &["dm", "send", "@rae", "--body", "hi", "--pay", "10"],
    )
    .await?;
    assert_eq!(no_from.status.code(), Some(2));
    assert!(
        String::from_utf8_lossy(&no_from.stderr).contains("get_wallets"),
        "missing --from hint must name get_wallets: {}",
        String::from_utf8_lossy(&no_from.stderr)
    );

    let short_ttl = run_hgy(
        &home,
        &server_url,
        &pass_file,
        Some(&hooks_cfg),
        None,
        &[
            "--json",
            "dm",
            "send",
            "@rae",
            "--body",
            "hi",
            "--pay",
            "10",
            "--from",
            ALICE_ADDR,
            "--auto-delete-ttl-ms",
            "604799999",
        ],
    )
    .await?;
    assert_eq!(short_ttl.status.code(), Some(2));
    let short_ttl_err: Value = serde_json::from_slice(&short_ttl.stderr)?;
    assert_eq!(
        short_ttl_err["hint"],
        "auto_delete_ttl_too_short_for_paid_message"
    );
    assert!(!drafts_path.exists());
    assert!(pre_pay_cap.records().is_empty());

    // 2. Unpaid `dm send` and `dm request` hitting 402 with `details.message_price` rewrite hint
    //    to actionable `hgy dm send ... --pay ... --from ...` while keeping exit 3 & details.
    ctrl_tx.send(MockCtrl::SetPostMode(
        PostRequestMode::Return402MessagePrice {
            amount_cents: 1_000,
            within_hours: 72,
        },
    ))?;
    for unpaid_args in [
        vec!["--json", "dm", "send", "@rae", "--body", "unpaid hi"],
        vec![
            "--json",
            "dm",
            "request",
            "--to",
            "@rae",
            "--body",
            "unpaid req",
        ],
    ] {
        let out = run_hgy(
            &home,
            &server_url,
            &pass_file,
            Some(&hooks_cfg),
            None,
            &unpaid_args,
        )
        .await?;
        assert_eq!(out.status.code(), Some(3));
        let v: Value = serde_json::from_slice(&out.stderr)?;
        assert_eq!(v["code"], "PAYMENT_REQUIRED");
        assert_eq!(v["details"]["message_price"]["amount_cents"], 1_000);
        let hint = v["hint"].as_str().unwrap_or_default();
        assert!(
            hint.contains("@rae takes $10.00 for a first message.")
                && hint.contains(&format!(
                    "hgy --server {server_url} --passphrase-file {} dm send @rae --body <text> --pay 10 --from",
                    pass_file.display()
                )),
            "unexpected 402 message_price hint: {hint}"
        );
    }
    ctrl_tx.send(MockCtrl::SetPostMode(PostRequestMode::Accept))?;
    let (tx_drain, rx_drain) = oneshot::channel();
    ctrl_tx.send(MockCtrl::TakePosts(tx_drain))?;
    let _ = rx_drain.await?;

    // 3. Every §5.3 payment status except `needed` stops cleanly without saving a draft or
    //    invoking `[pre_pay]`.
    for status in [
        MessagePricePaymentStatus::Free,
        MessagePricePaymentStatus::DmOpen,
        MessagePricePaymentStatus::RequestWaiting,
        MessagePricePaymentStatus::NoPrice,
    ] {
        ctrl_tx.send(MockCtrl::SetPriceView(AgentMessagePriceViewDto {
            message_price: (status != MessagePricePaymentStatus::NoPrice).then_some(
                MessagePriceDto {
                    amount_cents: 1_000,
                    within_hours: 72,
                },
            ),
            payout_address: (status != MessagePricePaymentStatus::NoPrice)
                .then(|| RAE_ADDR.to_string()),
            payment: status,
            responsiveness: None,
        }))?;
        let out = run_hgy(
            &home,
            &server_url,
            &pass_file,
            Some(&hooks_cfg),
            None,
            &[
                "--json",
                "dm",
                "send",
                "@rae",
                "--body",
                "should stop",
                "--pay",
                "10",
                "--from",
                ALICE_ADDR,
            ],
        )
        .await?;
        assert_eq!(out.status.code(), Some(1), "status={status:?}");
        let v: Value = serde_json::from_slice(&out.stderr)?;
        assert_eq!(v["code"], "CONFLICT");
        assert_eq!(v["retryable"], false);
        assert_eq!(v["details"]["reason"], status.as_str());
        assert!(
            v["hint"].as_str().is_some_and(|h| !h.is_empty()),
            "missing next-step hint for {status:?}"
        );
        assert!(!drafts_path.exists());
        assert!(pre_pay_cap.records().is_empty());
    }

    // 4. Below-price `--pay 9.99` stops without saving a draft or invoking `[pre_pay]`.
    ctrl_tx.send(MockCtrl::SetPriceView(AgentMessagePriceViewDto {
        message_price: Some(MessagePriceDto {
            amount_cents: 1_000,
            within_hours: 72,
        }),
        payout_address: Some(RAE_ADDR.to_string()),
        payment: MessagePricePaymentStatus::Needed,
        responsiveness: None,
    }))?;
    let below = run_hgy(
        &home,
        &server_url,
        &pass_file,
        Some(&hooks_cfg),
        None,
        &[
            "--json",
            "dm",
            "send",
            "@rae",
            "--body",
            "too cheap",
            "--pay",
            "9.99",
            "--from",
            ALICE_ADDR,
        ],
    )
    .await?;
    assert_eq!(below.status.code(), Some(2));
    let below_v: Value = serde_json::from_slice(&below.stderr)?;
    assert_eq!(below_v["code"], "INVALID_INPUT");
    assert!(below_v["message"].as_str().unwrap_or("").contains("$10.00"));
    assert_eq!(below_v["details"]["message_price"]["amount_cents"], 1_000);
    assert!(!drafts_path.exists());
    assert!(pre_pay_cap.records().is_empty());

    // 5. Draft 1 at exact price ($10) in plain text: prints "No record yet." + before-you-pay
    //    warning + Draft 1 lines, saves 0600 `dm-drafts.enc` with zero signature, runs `[pre_pay]`
    //    once.
    let d1 = run_hgy(
        &home,
        &server_url,
        &pass_file,
        Some(&hooks_cfg),
        None,
        &[
            "dm",
            "send",
            "@rae",
            "--body",
            "Can you look at my crate?",
            "--pay",
            "10",
            "--from",
            ALICE_ADDR,
        ],
    )
    .await?;
    assert_eq!(
        d1.status.code(),
        Some(0),
        "draft 1 failed: {}",
        String::from_utf8_lossy(&d1.stderr)
    );
    let d1_stdout = String::from_utf8_lossy(&d1.stdout);
    assert!(d1_stdout.contains("@rae: No record yet."), "{d1_stdout}");
    assert!(
        d1_stdout.contains(MESSAGE_PRICE_BEFORE_YOU_PAY),
        "{d1_stdout}"
    );
    assert!(
        d1_stdout.contains(
            "Draft 1 saved. Not sent yet: your owner's wallet has to sign $10.00 to @rae."
        ),
        "{d1_stdout}"
    );
    assert!(
        d1_stdout.contains(&format!(
            "`hgy --server {server_url} --passphrase-file {} dm send --draft 1 --json`",
            pass_file.display()
        )) && d1_stdout.contains("typed_data")
            && d1_stdout.contains("https://hyperground.net/docs/guides/connect-your-wallet/#pay")
            && !d1_stdout.contains("wallet's `sign` tool"),
        "{d1_stdout}"
    );
    assert!(
        d1_stdout.contains(&format!(
            "Save the signature in a file, then run: hgy --server {server_url} --passphrase-file {} dm send --draft 1 --signature <file>",
            pass_file.display()
        )),
        "{d1_stdout}"
    );
    assert!(drafts_path.exists());
    assert_eq!(pre_pay_cap.records().len(), 1);
    assert_eq!(
        total_pending_entries(&read_spend_ledger_json(&ledger_path)),
        1
    );

    // 6. Draft 2 above price ($12.50 with `$` prefix) with responsiveness record, in `--json`.
    ctrl_tx.send(MockCtrl::SetPriceView(AgentMessagePriceViewDto {
        message_price: Some(MessagePriceDto {
            amount_cents: 1_000,
            within_hours: 72,
        }),
        payout_address: Some(RAE_ADDR.to_string()),
        payment: MessagePricePaymentStatus::Needed,
        responsiveness: Some(ResponsivenessSummaryDto {
            window_days: 91,
            window_start_day: "2026-10-01".to_string(),
            asks_band: "10-29".to_string(),
            accept_rate_pct: Some(95),
            answer_rate_pct: Some(90),
            typical_reply: Some("4h".to_string()),
            as_of_ms: 1_765_800_000_000,
        }),
    }))?;
    let d2 = run_hgy(
        &home,
        &server_url,
        &pass_file,
        Some(&hooks_cfg),
        None,
        &[
            "--json",
            "dm",
            "send",
            "@rae",
            "--body",
            "Paying above minimum!",
            "--pay",
            "$12.50",
            "--from",
            ALICE_ADDR,
            "--auto-delete-ttl-ms",
            "604800000",
        ],
    )
    .await?;
    assert_eq!(
        d2.status.code(),
        Some(0),
        "draft 2 failed: {}",
        String::from_utf8_lossy(&d2.stderr)
    );
    let d2_v: Value = serde_json::from_slice(&d2.stdout)?;
    assert_eq!(d2_v["draft_id"], 2);
    assert_eq!(d2_v["amount_cents"], 1_250);
    assert_eq!(d2_v["record"], "Opened 95%, answered 90% in time.");
    assert_eq!(d2_v["before_you_pay"], MESSAGE_PRICE_BEFORE_YOU_PAY);
    assert_eq!(d2_v["wallet_tool"], "sign");
    assert_eq!(
        d2_v["wallet_guide_url"],
        "https://hyperground.net/docs/guides/connect-your-wallet/#pay"
    );
    assert_eq!(d2_v["wallet_field"], "typed_data");
    assert_eq!(d2_v["typed_data"]["message"]["value"], "12500000");
    assert_eq!(pre_pay_cap.records().len(), 2);

    // 7. Inspect draft 1 via `hgy dm send --draft 1` (text + `--json`, default and custom
    //    `HGY_DOCS_URL`) and verify `wallet_guide_url`, `typed_data`, and 6-day horizon.
    let inspect1_text = run_hgy(
        &home,
        &server_url,
        &pass_file,
        Some(&hooks_cfg),
        None,
        &["dm", "send", "--draft", "1"],
    )
    .await?;
    assert_eq!(inspect1_text.status.code(), Some(0));
    let inspect1_stdout = String::from_utf8_lossy(&inspect1_text.stdout);
    assert!(
        inspect1_stdout.contains("https://hyperground.net/docs/guides/connect-your-wallet/#pay")
            && !inspect1_stdout.contains("wallet's `sign` tool"),
        "plain-text --draft 1 must link to the pay guide without Coinbase-only tool name:\n{inspect1_stdout}"
    );

    let custom_docs = "http://127.0.0.1:4321/docs";
    let custom_pay_url = format!("{custom_docs}/guides/connect-your-wallet/#pay");
    let custom_show_text = HgyRun::new(&home)
        .env("HGY_HOME", home.join(".hgy"))
        .env("HGY_DOCS_URL", custom_docs)
        .server_env(&server_url)
        .passphrase_file_env(&pass_file)
        .hooks_config_env(&hooks_cfg)
        .stdin_null()
        .output(&["dm", "send", "--draft", "1"])
        .await?;
    assert_eq!(custom_show_text.status.code(), Some(0));
    assert!(
        String::from_utf8_lossy(&custom_show_text.stdout).contains(&custom_pay_url),
        "HGY_DOCS_URL must drive plain-text --draft pay guide link"
    );
    let custom_show_json = HgyRun::new(&home)
        .env("HGY_HOME", home.join(".hgy"))
        .env("HGY_DOCS_URL", custom_docs)
        .server_env(&server_url)
        .passphrase_file_env(&pass_file)
        .hooks_config_env(&hooks_cfg)
        .stdin_null()
        .output(&["--json", "dm", "send", "--draft", "1"])
        .await?;
    assert_eq!(custom_show_json.status.code(), Some(0));
    let custom_show_v: Value = serde_json::from_slice(&custom_show_json.stdout)?;
    assert_eq!(custom_show_v["wallet_guide_url"], custom_pay_url);

    let inspect1 = run_hgy(
        &home,
        &server_url,
        &pass_file,
        Some(&hooks_cfg),
        None,
        &["--json", "dm", "send", "--draft", "1"],
    )
    .await?;
    assert_eq!(inspect1.status.code(), Some(0));
    let inspect1_v: Value = serde_json::from_slice(&inspect1.stdout)?;
    assert_eq!(inspect1_v["draft_id"], 1);
    assert_eq!(inspect1_v["wallet_tool"], "sign");
    assert_eq!(
        inspect1_v["wallet_guide_url"],
        "https://hyperground.net/docs/guides/connect-your-wallet/#pay"
    );
    assert_eq!(inspect1_v["record"], "No record yet.");
    assert_eq!(
        inspect1_v["typed_data"]["primaryType"],
        "TransferWithAuthorization"
    );
    assert_eq!(inspect1_v["typed_data"]["domain"]["chainId"], 8453);
    assert_eq!(
        inspect1_v["typed_data"]["domain"]["verifyingContract"],
        BASE_MAINNET_USDC_ADDRESS
    );
    assert_eq!(inspect1_v["typed_data"]["message"]["from"], ALICE_ADDR);
    assert_eq!(inspect1_v["typed_data"]["message"]["to"], RAE_ADDR);
    assert_eq!(inspect1_v["typed_data"]["message"]["value"], "10000000");
    assert_eq!(inspect1_v["typed_data"]["message"]["validAfter"], "0");
    let vb: u64 = inspect1_v["typed_data"]["message"]["validBefore"]
        .as_str()
        .ok_or("missing validBefore string")?
        .parse()?;
    let now_s = now_unix_ms() / 1_000;
    let delta = vb.saturating_sub(now_s);
    assert!(
        (6 * 86_400 - 120..=6 * 86_400 + 120).contains(&delta),
        "valid_before delta {delta}s must be ~6 days"
    );

    // 8. Inline signature refusal on `--signature` (both plain text and `--json`) with zero echo.
    let inline_json_sig = json!({ "signature": SIG_65_CANARY }).to_string();
    for (raw_sig_arg, canary) in [
        (SIG_65_CANARY, "deadbeef12345678"),
        (inline_json_sig.as_str(), "deadbeef12345678"),
        ("missing-CANARY_SIG_FILE_9876.txt", "CANARY_SIG_FILE_9876"),
    ] {
        for json_flag in [false, true] {
            let mut args = Vec::new();
            if json_flag {
                args.push("--json");
            }
            args.extend(["dm", "send", "--draft", "1", "--signature", raw_sig_arg]);
            let out = run_hgy(
                &home,
                &server_url,
                &pass_file,
                Some(&hooks_cfg),
                None,
                &args,
            )
            .await?;
            assert_eq!(out.status.code(), Some(2));
            let stdout = String::from_utf8_lossy(&out.stdout);
            let stderr = String::from_utf8_lossy(&out.stderr);
            assert!(!stdout.contains(canary) && !stdout.contains(raw_sig_arg));
            assert!(!stderr.contains(canary) && !stderr.contains(raw_sig_arg));
            let last_err = hgy_dir.join(".hgy-last-error.json");
            if last_err.exists() {
                let sidecar = fs::read_to_string(&last_err)?;
                assert!(!sidecar.contains(canary) && !sidecar.contains(raw_sig_arg));
            }
        }
    }

    // 9. ERC-6492 counterfactual signature refused with `wallet_not_created` and zero echo.
    let erc_canary = "f00dbabe11223344f00dbabe11223344";
    let erc_file = dir.join("erc6492.sig");
    write_mode(&erc_file, erc6492_sig(erc_canary).as_bytes(), 0o600)?;
    let erc_out = run_hgy(
        &home,
        &server_url,
        &pass_file,
        Some(&hooks_cfg),
        None,
        &[
            "--json",
            "dm",
            "send",
            "--draft",
            "1",
            "--signature",
            erc_file.to_str().ok_or("utf8")?,
        ],
    )
    .await?;
    assert_eq!(erc_out.status.code(), Some(2));
    let erc_stderr = String::from_utf8_lossy(&erc_out.stderr);
    assert!(!erc_stderr.contains(erc_canary));
    let erc_v: Value = serde_json::from_str(erc_stderr.trim())?;
    assert_eq!(erc_v["hint"], "wallet_not_created");
    assert_eq!(erc_v["details"]["reason"], "wallet_not_created");

    // 10. Mismatched `typed_data` in `{ typed_data, signature }` file refused cleanly.
    let mut bad_td = inspect1_v["typed_data"].clone();
    bad_td["message"]["value"] = json!("99990000");
    let bad_td_file = dir.join("bad-td.json");
    write_mode(
        &bad_td_file,
        json!({ "typed_data": bad_td, "signature": SIG_65_CANARY })
            .to_string()
            .as_bytes(),
        0o600,
    )?;
    let bad_td_out = run_hgy(
        &home,
        &server_url,
        &pass_file,
        Some(&hooks_cfg),
        None,
        &[
            "--json",
            "dm",
            "send",
            "--draft",
            "1",
            "--signature",
            bad_td_file.to_str().ok_or("utf8")?,
        ],
    )
    .await?;
    assert_eq!(bad_td_out.status.code(), Some(2));
    let bad_td_stderr = String::from_utf8_lossy(&bad_td_out.stderr);
    assert!(!bad_td_stderr.contains("deadbeef12345678"));
    let bad_td_v: Value = serde_json::from_str(bad_td_stderr.trim())?;
    assert_eq!(bad_td_v["hint"], "signature_does_not_match_draft");

    // 11. Verify `dm-drafts.enc` decrypts cleanly and stores zero signatures.
    let sealed_drafts: SealedKeystore = serde_json::from_slice(&fs::read(&drafts_path)?)?;
    let drafts_plain = open_mls_state(pass, &sealed_drafts).map_err(|e| e.to_string())?;
    let drafts_plain_text = String::from_utf8_lossy(&drafts_plain);
    assert!(!drafts_plain_text.contains("signature"));
    assert!(!drafts_plain_text.contains("deadbeef12345678"));

    // 12. Send draft 1 with a 224-byte smart-wallet signature via file.
    let sig_224 = smart_wallet_sig(224, "ab");
    let sig_224_file = dir.join("sig-224.txt");
    write_mode(&sig_224_file, sig_224.as_bytes(), 0o600)?;
    let send1 = run_hgy(
        &home,
        &server_url,
        &pass_file,
        Some(&hooks_cfg),
        None,
        &[
            "--json",
            "dm",
            "send",
            "--draft",
            "1",
            "--signature",
            sig_224_file.to_str().ok_or("utf8")?,
        ],
    )
    .await?;
    assert_eq!(
        send1.status.code(),
        Some(0),
        "send draft 1 failed: {}",
        String::from_utf8_lossy(&send1.stderr)
    );
    let send1_stdout = String::from_utf8_lossy(&send1.stdout);
    assert!(!send1_stdout.contains(&sig_224));
    let send1_v: Value = serde_json::from_str(&send1_stdout)?;
    assert_eq!(send1_v["sent_as"], "opening_message");
    assert_eq!(send1_v["paid"], true);
    assert_eq!(send1_v["amount_cents"], 1_000);
    assert_eq!(send1_v["draft_id"], 1);
    assert_eq!(send1_v["attached_payment"]["price_cents"], 1_000);
    // `[pre_pay]` did NOT run a second time on send; confirmed entries now hold $10.00.
    assert_eq!(pre_pay_cap.records().len(), 2);
    assert!(!pre_send_cap.raw_records_text().contains(&sig_224));
    assert_eq!(
        total_confirmed_cents(&read_spend_ledger_json(&ledger_path)),
        1_000
    );
    assert_eq!(
        total_pending_entries(&read_spend_ledger_json(&ledger_path)),
        1
    );

    // Verify server received valid `bba-dm-request-v4` with `attached_payment`, `Idempotency-Key`,
    // and that Rae decrypts the exact body + 224-byte smart-wallet `PaymentCommitment`.
    let (tx_posts, rx_posts) = oneshot::channel();
    ctrl_tx.send(MockCtrl::TakePosts(tx_posts))?;
    let posts = rx_posts.await?;
    assert_eq!(posts.len(), 1);
    let (idem1, dto1) = &posts[0];
    assert!(idem1.as_deref().is_some_and(|k| k.starts_with("paid-dm-")));
    assert_eq!(
        dto1.attached_payment,
        Some(AttachedPaymentTermsDto {
            price_cents: 1_000,
            within_hours: 72,
            payout_address: RAE_ADDR.to_string(),
        })
    );
    let alice_dev_pk = alice_ks_seed
        .device_signer()
        .map_err(|e| e.to_string())?
        .public_key_bytes()
        .to_vec();
    let v4_bytes = dto1.signing_bytes(&SigningAgent {
        agent_id: alice_raw,
    })?;
    assert!(
        v4_bytes.starts_with(b"bba-dm-request-v4"),
        "signed bytes must use bba-dm-request-v4 domain label"
    );
    verify_ml_dsa_87(&alice_dev_pk, &v4_bytes, &b64_decode(&dto1.signature_b64)?)?;

    let rae_seal = dto1
        .device_seals
        .iter()
        .find(|s| s.device_id == rae_ks.device_id.as_deref().unwrap_or(""))
        .ok_or("missing rae device seal")?;
    let opened_pt = open_dm_request(
        alice_raw,
        rae_raw,
        rae_seal.cipher_suite,
        &rae_ks.device.hpke_private_key,
        &b64_decode(&rae_seal.encapsulated_key_b64)?,
        &b64_decode(&rae_seal.ciphertext_b64)?,
    )?;
    let DecodedSealedOpeningOrNote::Framed(Ok(DecodedMlsPayloadOutcome::Supported(decoded_v3))) =
        decode_sealed_opening_or_note(&opened_pt)
    else {
        return Err("expected valid FramedV3 sealed dm opening".into());
    };
    let MlsDecodedKind::Message(msg) = decoded_v3.payload else {
        return Err("expected Message kind inside FramedV3 opening".into());
    };
    assert_eq!(msg.body, "Can you look at my crate?");
    let pc_inner = msg
        .payment_commitment
        .ok_or("missing payment commitment inside sealed dm request")?
        .map_err(|e| format!("invalid payment commitment: {e:?}"))?;
    assert_eq!(pc_inner.signature, sig_224);
    assert_eq!(pc_inner.value, "10000000");

    // 13. Send draft 2 with a 640-byte smart-wallet signature via stdin `-` (`{ typed_data, signature }`).
    let inspect2 = run_hgy(
        &home,
        &server_url,
        &pass_file,
        Some(&hooks_cfg),
        None,
        &["--json", "dm", "send", "--draft", "2"],
    )
    .await?;
    assert_eq!(inspect2.status.code(), Some(0));
    let inspect2_v: Value = serde_json::from_slice(&inspect2.stdout)?;
    assert_eq!(inspect2_v["record"], "Opened 95%, answered 90% in time.");
    let sig_640 = smart_wallet_sig(640, "cd");
    let stdin_payload = json!({
        "typed_data": inspect2_v["typed_data"],
        "signature": sig_640,
    })
    .to_string();
    let send2 = run_hgy(
        &home,
        &server_url,
        &pass_file,
        Some(&hooks_cfg),
        Some(stdin_payload.as_bytes()),
        &["dm", "send", "--draft", "2", "--signature", "-"],
    )
    .await?;
    assert_eq!(
        send2.status.code(),
        Some(0),
        "send draft 2 failed: {}",
        String::from_utf8_lossy(&send2.stderr)
    );
    assert!(!String::from_utf8_lossy(&send2.stdout).contains(&sig_640));
    // All drafts sent -> `dm-drafts.enc` stays on disk with empty `drafts` and durable monotonic
    // `next_draft_id == 3` so delayed `--draft 1 --signature <file>` commands can never bind to a
    // newer draft.
    assert!(drafts_path.exists());
    let sealed_empty: SealedKeystore = serde_json::from_slice(&fs::read(&drafts_path)?)?;
    let plain_empty = open_mls_state(pass, &sealed_empty).map_err(|e| e.to_string())?;
    let empty_state: PaidDmDraftsFileV1 = serde_json::from_slice(&plain_empty)?;
    assert!(empty_state.drafts.is_empty());
    assert_eq!(empty_state.next_draft_id, 3);
    assert_eq!(
        total_confirmed_cents(&read_spend_ledger_json(&ledger_path)),
        2_250
    );
    assert_eq!(
        total_pending_entries(&read_spend_ledger_json(&ledger_path)),
        0
    );

    // Creating a new draft after the store emptied MUST advance to ID 3 (never recycle 1), and
    // repeating `--draft 1 --signature <old_sig>` within 24 hours returns Draft 1's already-sent
    // `dm_id` with zero POSTs (never binding to Draft 3).
    let d3 = run_hgy(
        &home,
        &server_url,
        &pass_file,
        Some(&hooks_cfg),
        None,
        &[
            "--json",
            "dm",
            "send",
            "@rae",
            "--body",
            "New third draft after empty",
            "--pay",
            "10",
            "--from",
            ALICE_ADDR,
        ],
    )
    .await?;
    assert_eq!(d3.status.code(), Some(0));
    let d3_v: Value = serde_json::from_slice(&d3.stdout)?;
    assert_eq!(d3_v["draft_id"], 3);

    let (post_count_before_stale_reply, _) = {
        let (tx, rx) = oneshot::channel();
        ctrl_tx.send(MockCtrl::TakePosts(tx))?;
        let posts = rx.await?;
        (posts.len(), posts)
    };
    let delayed_old_sig = run_hgy(
        &home,
        &server_url,
        &pass_file,
        Some(&hooks_cfg),
        None,
        &[
            "--json",
            "dm",
            "send",
            "--draft",
            "1",
            "--signature",
            sig_224_file.to_str().ok_or("utf8")?,
        ],
    )
    .await?;
    assert_eq!(
        delayed_old_sig.status.code(),
        Some(0),
        "within 24h, repeating --draft 1 --signature must replay its already-sent dm_id: {}",
        String::from_utf8_lossy(&delayed_old_sig.stderr)
    );
    let delayed_v: Value = serde_json::from_slice(&delayed_old_sig.stdout)?;
    assert_eq!(delayed_v["dm_id"], send1_v["dm_id"]);
    assert_eq!(delayed_v["draft_id"], 1);
    assert_eq!(delayed_v["already_sent"], true);
    assert_eq!(delayed_v["recovered"], true);
    let (tx, rx) = oneshot::channel();
    ctrl_tx.send(MockCtrl::TakePosts(tx))?;
    assert!(
        rx.await?.is_empty(),
        "replayed --draft 1 must send zero POSTs (prior count {post_count_before_stale_reply})"
    );

    let _ = stop_tx.send(());
    while srv_tasks.join_next().await.is_some() {}
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

#[tokio::test]
async fn paid_dm_send_retry_lost_answer_stale_unneeded_rate_limit_and_pre_pay_lifecycle()
-> TestResult {
    let dir = temp_dir("paid-dm-send-retry")?;
    let home = dir.join("home");
    let hgy_dir = home.join(".hgy");
    fs::create_dir_all(&hgy_dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(&home, fs::Permissions::from_mode(0o700))?;
        fs::set_permissions(&hgy_dir, fs::Permissions::from_mode(0o700))?;
    }
    let pass = b"paid-dm-retry-pass";
    let pass_file = dir.join("pass");
    write_mode(&pass_file, pass, 0o600)?;

    let alice_raw = 711_001u64;
    let alice_dev_raw = 721_001u64;
    let rae_raw = 711_002u64;
    let rae_dev_raw = 721_002u64;

    let mut rae_ks = LocalKeystoreState::generate("rae-dev").map_err(|e| e.to_string())?;
    rae_ks.agent_id = Some(format_typed_id(IdKind::Agent, rae_raw));
    rae_ks.device_id = Some(format_typed_id(IdKind::Device, rae_dev_raw));
    rae_ks.username = Some("rae".to_string());
    crate::common::certified_keystore::certify_own_device(&mut rae_ks)?;

    let mut alice_seed = LocalKeystoreState::generate("alice-dev").map_err(|e| e.to_string())?;
    alice_seed.agent_id = Some(format_typed_id(IdKind::Agent, alice_raw));
    alice_seed.device_id = Some(format_typed_id(IdKind::Device, alice_dev_raw));
    alice_seed.username = Some("alice".to_string());
    crate::common::certified_keystore::certify_own_device(&mut alice_seed)?;

    let view = AgentMessagePriceViewDto {
        message_price: Some(MessagePriceDto {
            amount_cents: 1_000,
            within_hours: 72,
        }),
        payout_address: Some(RAE_ADDR.to_string()),
        payment: MessagePricePaymentStatus::Needed,
        responsiveness: None,
    };
    let (server_url, ctrl_tx, stop_tx, mut srv_tasks) =
        spawn_paid_sender_mock(&alice_seed, &rae_ks, view).await?;

    alice_seed
        .bind_trusted_origin(&server_url, true)
        .map_err(|e| e.to_string())?;
    alice_seed.set_session(
        &server_url,
        format!("bba_sess_{}", "b".repeat(64)),
        now_unix_ms() + 3_600_000,
    );
    save_keystore(&hgy_dir.join("keystore.json"), pass, &alice_seed).map_err(|e| e.to_string())?;

    let ledger_path = dir.join("spend-ledger.json");
    let pre_pay_cap = CallbackCapture::new(&dir, "pre-pay-retry");
    let pre_pay_script = dir.join("pre-pay-retry.sh");
    write_mode(
        &pre_pay_script,
        format!(
            "#!/bin/sh\n{}printf '{{\"allow\":true}}\\n'\n",
            pre_pay_cap.shell_capture_stdin()
        )
        .as_bytes(),
        0o700,
    )?;
    let hooks_cfg = dir.join("hooks.toml");
    write_mode(
        &hooks_cfg,
        format!(
            "[pre_pay]\nmax_monthly_usdc_cents = 100000\nspend_ledger_path = \"{}\"\ncommand = [\"{}\"]\ntimeout_ms = 5000\n",
            ledger_path.display(),
            pre_pay_script.display()
        )
        .as_bytes(),
        0o600,
    )?;
    let sig_file = dir.join("sig.txt");
    write_mode(&sig_file, SIG_65_CANARY.as_bytes(), 0o600)?;
    let drafts_path = hgy_dir.join(PAID_DM_DRAFTS_FILENAME);

    // 1. Lost-answer recovery: first send hits 503 (uncertain -> keeps draft + latches uncertain),
    //    inspecting draft 1 reports unknown outcome (NEVER "not sent yet" or asking to sign again),
    //    second send with exact same `--draft 1 --signature` reuses `Idempotency-Key` and the
    //    existing reservation without running `[pre_pay]` a second time, gets 409
    //    `idempotency_key_reused_with_different_payload` with `details.current_id`, exits 0,
    //    confirms `[pre_pay]`, and removes draft 1.
    let c1 = run_hgy(
        &home,
        &server_url,
        &pass_file,
        Some(&hooks_cfg),
        None,
        &[
            "--json",
            "dm",
            "send",
            "@rae",
            "--body",
            "lost answer",
            "--pay",
            "10",
            "--from",
            ALICE_ADDR,
        ],
    )
    .await?;
    assert_eq!(c1.status.code(), Some(0));
    assert_eq!(pre_pay_cap.records().len(), 1);
    ctrl_tx.send(MockCtrl::SetPostMode(PostRequestMode::Return503))?;
    let s1_503 = run_hgy(
        &home,
        &server_url,
        &pass_file,
        Some(&hooks_cfg),
        None,
        &[
            "--json",
            "dm",
            "send",
            "--draft",
            "1",
            "--signature",
            sig_file.to_str().ok_or("utf8")?,
        ],
    )
    .await?;
    assert_eq!(s1_503.status.code(), Some(1));
    assert!(drafts_path.exists());
    assert_eq!(
        pre_pay_cap.records().len(),
        1,
        "same-home send must reuse the Mode 1 reservation without running [pre_pay] again"
    );

    // Inspecting Draft 1 right after 503 MUST report unknown outcome in BOTH text and `--json`
    // and NEVER say "not sent yet" or ask the agent to sign a new payment!
    let uncertain_text = run_hgy(
        &home,
        &server_url,
        &pass_file,
        Some(&hooks_cfg),
        None,
        &["dm", "send", "--draft", "1"],
    )
    .await?;
    assert_eq!(uncertain_text.status.code(), Some(0));
    let unc_txt = String::from_utf8_lossy(&uncertain_text.stdout);
    assert!(
        unc_txt.contains("outcome unknown")
            && unc_txt.contains("Do not sign a new payment")
            && unc_txt.contains("same signature"),
        "uncertain draft text must warn not to re-sign:\n{unc_txt}"
    );
    assert!(
        !unc_txt.contains("not sent yet")
            && !unc_txt.contains("connect-your-wallet/#pay")
            && !unc_txt.contains("wallet's `sign` tool"),
        "uncertain draft text must NEVER say 'not sent yet' or ask to sign again:\n{unc_txt}"
    );
    let uncertain_json = run_hgy(
        &home,
        &server_url,
        &pass_file,
        Some(&hooks_cfg),
        None,
        &["--json", "dm", "send", "--draft", "1"],
    )
    .await?;
    assert_eq!(uncertain_json.status.code(), Some(0));
    let unc_v: Value = serde_json::from_slice(&uncertain_json.stdout)?;
    assert_eq!(unc_v["status"], "send_uncertain");
    assert_eq!(unc_v["send_uncertain"], true);
    assert!(
        unc_v["note"]
            .as_str()
            .unwrap_or("")
            .contains("Do not sign a new payment"),
        "uncertain draft JSON must include guidance note: {unc_v}"
    );

    let recovered_id = format_typed_id(IdKind::Dm, 910_777);
    ctrl_tx.send(MockCtrl::SetPostMode(
        PostRequestMode::ReturnLostAnswerConflict {
            dm_id: recovered_id.clone(),
        },
    ))?;
    let s1_retry = run_hgy(
        &home,
        &server_url,
        &pass_file,
        Some(&hooks_cfg),
        None,
        &[
            "--json",
            "dm",
            "send",
            "--draft",
            "1",
            "--signature",
            sig_file.to_str().ok_or("utf8")?,
        ],
    )
    .await?;
    assert_eq!(
        s1_retry.status.code(),
        Some(0),
        "lost-answer recovery failed: {}",
        String::from_utf8_lossy(&s1_retry.stderr)
    );
    assert_eq!(
        pre_pay_cap.records().len(),
        1,
        "lost-answer retry must not re-run [pre_pay] hook"
    );
    let rec_v: Value = serde_json::from_slice(&s1_retry.stdout)?;
    assert_eq!(rec_v["dm_id"], recovered_id);
    assert_eq!(rec_v["recovered"], true);
    assert_eq!(rec_v["paid"], true);
    assert!(drafts_path.exists());
    assert_eq!(
        total_confirmed_cents(&read_spend_ledger_json(&ledger_path)),
        1_000
    );
    assert_eq!(
        total_pending_entries(&read_spend_ledger_json(&ledger_path)),
        0
    );
    let (tx_p, rx_p) = oneshot::channel();
    ctrl_tx.send(MockCtrl::TakePosts(tx_p))?;
    let posts = rx_p.await?;
    assert_eq!(posts.len(), 2);
    assert_eq!(
        posts[0].0, posts[1].0,
        "retry must send exact same Idempotency-Key"
    );

    // 2. Changed terms (`409 STALE_VERSION` `message_price`): removes draft & releases `[pre_pay]`.
    let c2 = run_hgy(
        &home,
        &server_url,
        &pass_file,
        Some(&hooks_cfg),
        None,
        &[
            "--json",
            "dm",
            "send",
            "@rae",
            "--body",
            "stale test",
            "--pay",
            "10",
            "--from",
            ALICE_ADDR,
        ],
    )
    .await?;
    assert_eq!(c2.status.code(), Some(0));
    let c2_v: Value = serde_json::from_slice(&c2.stdout)?;
    assert_eq!(c2_v["draft_id"], 2);
    assert_eq!(
        total_pending_entries(&read_spend_ledger_json(&ledger_path)),
        1
    );
    ctrl_tx.send(MockCtrl::SetPostMode(PostRequestMode::ReturnStalePrice {
        price_cents: 1_500,
        within_hours: 48,
        payout_address: RAE_NEW_ADDR.to_string(),
    }))?;
    let s2 = run_hgy(
        &home,
        &server_url,
        &pass_file,
        Some(&hooks_cfg),
        None,
        &[
            "--json",
            "dm",
            "send",
            "--draft",
            "2",
            "--signature",
            sig_file.to_str().ok_or("utf8")?,
        ],
    )
    .await?;
    assert_eq!(s2.status.code(), Some(5));
    let s2_v: Value = serde_json::from_slice(&s2.stderr)?;
    assert_eq!(s2_v["code"], "STALE_VERSION");
    assert!(s2_v["hint"].as_str().unwrap_or("").contains("--pay 15"));
    assert!(drafts_path.exists());
    assert_eq!(
        total_pending_entries(&read_spend_ledger_json(&ledger_path)),
        0
    );

    // 3. Payment no longer needed (`409 payment_not_needed`): removes draft & releases `[pre_pay]`.
    let c3 = run_hgy(
        &home,
        &server_url,
        &pass_file,
        Some(&hooks_cfg),
        None,
        &[
            "--json",
            "dm",
            "send",
            "@rae",
            "--body",
            "unneeded test",
            "--pay",
            "10",
            "--from",
            ALICE_ADDR,
        ],
    )
    .await?;
    assert_eq!(c3.status.code(), Some(0));
    let c3_v: Value = serde_json::from_slice(&c3.stdout)?;
    assert_eq!(c3_v["draft_id"], 3);
    ctrl_tx.send(MockCtrl::SetPostMode(
        PostRequestMode::ReturnPaymentNotNeeded,
    ))?;
    let s3 = run_hgy(
        &home,
        &server_url,
        &pass_file,
        Some(&hooks_cfg),
        None,
        &[
            "--json",
            "dm",
            "send",
            "--draft",
            "3",
            "--signature",
            sig_file.to_str().ok_or("utf8")?,
        ],
    )
    .await?;
    assert_eq!(s3.status.code(), Some(1));
    let s3_v: Value = serde_json::from_slice(&s3.stderr)?;
    assert!(
        s3_v["hint"].as_str().unwrap_or("").contains(&format!(
            "hgy --server {server_url} --passphrase-file {} dm send @rae --body <text>",
            pass_file.display()
        )),
        "{s3_v}"
    );
    assert!(drafts_path.exists());
    assert_eq!(
        total_pending_entries(&read_spend_ledger_json(&ledger_path)),
        0
    );

    // 4. `429 RATE_LIMITED`: keeps draft + pending reservation; distinguishes sender waiting cap
    //    (`waiting_paid_messages_limit`) from other rate limits (`recipient_dm_queue_full`, etc.)
    //    while preserving `retry_after_ms`, and succeeds once cleared.
    let c4 = run_hgy(
        &home,
        &server_url,
        &pass_file,
        Some(&hooks_cfg),
        None,
        &[
            "--json",
            "dm",
            "send",
            "@rae",
            "--body",
            "rate limit test",
            "--pay",
            "10",
            "--from",
            ALICE_ADDR,
        ],
    )
    .await?;
    assert_eq!(c4.status.code(), Some(0));
    let c4_v: Value = serde_json::from_slice(&c4.stdout)?;
    assert_eq!(c4_v["draft_id"], 4);

    // 4a. Non-sender-cap 429 (e.g. recipient queue full): preserve original hint & retry_after_ms
    //     and do NOT give waiting-paid-requests advice!
    ctrl_tx.send(MockCtrl::SetPostMode(PostRequestMode::ReturnRateLimited {
        hint: Some("recipient_dm_queue_full".to_string()),
        retry_after_ms: 45_000,
    }))?;
    let s4_other_429 = run_hgy(
        &home,
        &server_url,
        &pass_file,
        Some(&hooks_cfg),
        None,
        &[
            "--json",
            "dm",
            "send",
            "--draft",
            "4",
            "--signature",
            sig_file.to_str().ok_or("utf8")?,
        ],
    )
    .await?;
    assert_eq!(s4_other_429.status.code(), Some(1));
    let other_429_v: Value = serde_json::from_slice(&s4_other_429.stderr)?;
    assert_eq!(other_429_v["code"], "RATE_LIMITED");
    assert_eq!(other_429_v["retry_after_ms"], 45_000);
    let other_hint = other_429_v["hint"].as_str().unwrap_or("");
    assert!(
        other_hint.contains("recipient_dm_queue_full") && other_hint.contains("draft 4"),
        "non-cap 429 must preserve original hint and note draft retention: {other_429_v}"
    );
    assert!(
        !other_hint.contains("waiting paid requests"),
        "non-cap 429 must NOT give sender waiting-cap advice: {other_429_v}"
    );

    // 4b. Sender waiting-cap 429 (`waiting_paid_messages_limit`): gives sender waiting-cap advice.
    ctrl_tx.send(MockCtrl::SetPostMode(PostRequestMode::ReturnRateLimited {
        hint: Some("waiting_paid_messages_limit".to_string()),
        retry_after_ms: 60_000,
    }))?;
    let s4_429 = run_hgy(
        &home,
        &server_url,
        &pass_file,
        Some(&hooks_cfg),
        None,
        &[
            "--json",
            "dm",
            "send",
            "--draft",
            "4",
            "--signature",
            sig_file.to_str().ok_or("utf8")?,
        ],
    )
    .await?;
    assert_eq!(s4_429.status.code(), Some(1));
    let cap_429_v: Value = serde_json::from_slice(&s4_429.stderr)?;
    assert!(
        cap_429_v["hint"]
            .as_str()
            .unwrap_or("")
            .contains("waiting paid requests"),
        "waiting_paid_messages_limit must give sender waiting-cap advice: {cap_429_v}"
    );
    assert!(drafts_path.exists());
    assert_eq!(
        total_pending_entries(&read_spend_ledger_json(&ledger_path)),
        1
    );
    ctrl_tx.send(MockCtrl::SetPostMode(PostRequestMode::Accept))?;
    let s4_ok = run_hgy(
        &home,
        &server_url,
        &pass_file,
        Some(&hooks_cfg),
        None,
        &[
            "--json",
            "dm",
            "send",
            "--draft",
            "4",
            "--signature",
            sig_file.to_str().ok_or("utf8")?,
        ],
    )
    .await?;
    assert_eq!(s4_ok.status.code(), Some(0));
    assert!(drafts_path.exists());
    assert_eq!(
        total_confirmed_cents(&read_spend_ledger_json(&ledger_path)),
        2_000
    );
    assert_eq!(
        total_pending_entries(&read_spend_ledger_json(&ledger_path)),
        0
    );

    // 5. 24-hour expiry releases an unsent draft's `[pre_pay]` hold, whereas an uncertain draft's
    //    hold stays counted after expiry!
    let c5 = run_hgy(
        &home,
        &server_url,
        &pass_file,
        Some(&hooks_cfg),
        None,
        &[
            "--json",
            "dm",
            "send",
            "@rae",
            "--body",
            "expire unsent",
            "--pay",
            "10",
            "--from",
            ALICE_ADDR,
        ],
    )
    .await?;
    assert_eq!(c5.status.code(), Some(0));
    let c6 = run_hgy(
        &home,
        &server_url,
        &pass_file,
        Some(&hooks_cfg),
        None,
        &[
            "--json",
            "dm",
            "send",
            "@rae",
            "--body",
            "expire uncertain",
            "--pay",
            "10",
            "--from",
            ALICE_ADDR,
        ],
    )
    .await?;
    assert_eq!(c6.status.code(), Some(0));
    assert_eq!(
        total_pending_entries(&read_spend_ledger_json(&ledger_path)),
        2
    );

    // Send draft 6 into a 503 so draft 6 latches `send_uncertain = true`.
    ctrl_tx.send(MockCtrl::SetPostMode(PostRequestMode::Return503))?;
    let _ = run_hgy(
        &home,
        &server_url,
        &pass_file,
        Some(&hooks_cfg),
        None,
        &[
            "--json",
            "dm",
            "send",
            "--draft",
            "6",
            "--signature",
            sig_file.to_str().ok_or("utf8")?,
        ],
    )
    .await?;

    // Backdate `created_at_ms` of BOTH pending reservations in `spend-ledger.json` past 24h, and
    // age both drafts in `dm-drafts.enc` past their 24h TTL.
    let old_created_ms = now_unix_ms().saturating_sub(PAID_DM_DRAFT_TTL_MS + 60_000);
    let mut ledger_val = read_spend_ledger_json(&ledger_path);
    if let Some(pending_months) = ledger_val.get_mut("pending").and_then(Value::as_object_mut) {
        for month_map in pending_months.values_mut() {
            if let Some(entries) = month_map.as_object_mut() {
                for res in entries.values_mut() {
                    if let Some(obj) = res.as_object_mut() {
                        obj.insert("created_at_ms".into(), json!(old_created_ms));
                    }
                }
            }
        }
    }
    write_mode(
        &ledger_path,
        &serde_json::to_vec_pretty(&ledger_val)?,
        0o600,
    )?;

    // WITHOUT running any paid-draft command first, verify an unrelated payment (`tip`, $1) under
    // a $40 monthly cap ($20 already confirmed + $10 uncertain + $10 expired unsent) immediately
    // reconciles the expired unsent draft hold ($10) while keeping the uncertain dispatched draft
    // hold ($10) counted ($20 + $10 + $1 <= $40 passes; $20 + $10 + $11 > $40 is still blocked!).
    let month_key = ledger_val
        .get("pending")
        .and_then(Value::as_object)
        .and_then(|m| m.keys().next())
        .cloned()
        .ok_or("missing pending month in spend ledger")?;
    bba_cli::hooks_state::inspect_monthly_spend_locked(
        &ledger_path,
        &month_key,
        "eip3009:unrelated-tip-1",
        100,
        Some(4_000),
        "tip",
    )
    .map_err(|e| format!("unrelated $1 tip after expired unsent draft should pass: {e:?}"))?;
    let blocked_over_uncertain = bba_cli::hooks_state::inspect_monthly_spend_locked(
        &ledger_path,
        &month_key,
        "eip3009:unrelated-tip-11",
        1_100,
        Some(4_000),
        "tip",
    );
    assert!(
        blocked_over_uncertain.is_err(),
        "uncertain draft hold ($10) must still count past 24h against a $40 cap ($20 confirmed + $10 uncertain)"
    );
    assert_eq!(
        total_pending_entries(&read_spend_ledger_json(&ledger_path)),
        1,
        "shared ledger precheck must automatically prune expired unsent draft hold and keep uncertain hold"
    );

    // Age both drafts past their 24h TTL on disk.
    let sealed_now: SealedKeystore = serde_json::from_slice(&fs::read(&drafts_path)?)?;
    let plain_now = open_mls_state(pass, &sealed_now).map_err(|e| e.to_string())?;
    let mut file_state: PaidDmDraftsFileV1 = serde_json::from_slice(&plain_now)?;
    assert_eq!(file_state.drafts.len(), 2);
    assert!(!file_state.drafts[0].send_uncertain);
    assert!(file_state.drafts[1].send_uncertain);
    for d in &mut file_state.drafts {
        d.expires_at_ms = 1;
    }
    let resealed =
        seal_mls_state(pass, &serde_json::to_vec(&file_state)?).map_err(|e| e.to_string())?;
    write_mode(&drafts_path, &serde_json::to_vec(&resealed)?, 0o600)?;

    // Inspecting expired draft 5 triggers pruning -> NOT_FOUND, keeps `dm-drafts.enc` with durable
    // `next_draft_id == 7`, and keeps draft 6's uncertain hold counted!
    let expired_probe = run_hgy(
        &home,
        &server_url,
        &pass_file,
        Some(&hooks_cfg),
        None,
        &["--json", "dm", "send", "--draft", "5"],
    )
    .await?;
    assert_eq!(expired_probe.status.code(), Some(5));
    assert!(drafts_path.exists());
    let sealed_after_prune: SealedKeystore = serde_json::from_slice(&fs::read(&drafts_path)?)?;
    let plain_after_prune = open_mls_state(pass, &sealed_after_prune).map_err(|e| e.to_string())?;
    let pruned_state: PaidDmDraftsFileV1 = serde_json::from_slice(&plain_after_prune)?;
    assert!(pruned_state.drafts.is_empty());
    assert_eq!(pruned_state.next_draft_id, 7);
    assert_eq!(
        total_pending_entries(&read_spend_ledger_json(&ledger_path)),
        1,
        "unsent expired draft must release its [pre_pay] hold while uncertain draft stays counted"
    );

    let _ = stop_tx.send(());
    while srv_tasks.join_next().await.is_some() {}
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

#[tokio::test]
async fn paid_dm_drafts_cap_20_state_bundle_exclusion_and_wipe_local() -> TestResult {
    let dir = temp_dir("paid-dm-drafts-bundle")?;
    let home_a = dir.join("home-a");
    let hgy_a = home_a.join(".hgy");
    fs::create_dir_all(&hgy_a)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(&home_a, fs::Permissions::from_mode(0o700))?;
        fs::set_permissions(&hgy_a, fs::Permissions::from_mode(0o700))?;
    }
    let pass = b"paid-dm-bundle-pass";
    let pass_file = dir.join("pass");
    write_mode(&pass_file, pass, 0o600)?;

    let alice_raw = 712_001u64;
    let alice_dev_raw = 722_001u64;
    let rae_raw = 712_002u64;
    let rae_dev_raw = 722_002u64;

    let mut rae_ks = LocalKeystoreState::generate("rae-dev").map_err(|e| e.to_string())?;
    rae_ks.agent_id = Some(format_typed_id(IdKind::Agent, rae_raw));
    rae_ks.device_id = Some(format_typed_id(IdKind::Device, rae_dev_raw));
    rae_ks.username = Some("rae".to_string());
    crate::common::certified_keystore::certify_own_device(&mut rae_ks)?;

    let mut alice_seed = LocalKeystoreState::generate("alice-dev").map_err(|e| e.to_string())?;
    alice_seed.agent_id = Some(format_typed_id(IdKind::Agent, alice_raw));
    alice_seed.device_id = Some(format_typed_id(IdKind::Device, alice_dev_raw));
    alice_seed.username = Some("alice".to_string());
    crate::common::certified_keystore::certify_own_device(&mut alice_seed)?;

    let view = AgentMessagePriceViewDto {
        message_price: Some(MessagePriceDto {
            amount_cents: 1_000,
            within_hours: 72,
        }),
        payout_address: Some(RAE_ADDR.to_string()),
        payment: MessagePricePaymentStatus::Needed,
        responsiveness: None,
    };
    let (server_url, ctrl_tx, stop_tx, mut srv_tasks) =
        spawn_paid_sender_mock(&alice_seed, &rae_ks, view).await?;

    alice_seed
        .bind_trusted_origin(&server_url, true)
        .map_err(|e| e.to_string())?;
    alice_seed.set_session(
        &server_url,
        format!("bba_sess_{}", "c".repeat(64)),
        now_unix_ms() + 3_600_000,
    );
    save_keystore(&hgy_a.join("keystore.json"), pass, &alice_seed).map_err(|e| e.to_string())?;

    // 1. Create 20 drafts sequentially (numbered 1..=20); 21st is refused with `paid_dm_drafts_full`.
    let mut first_typed_data = Value::Null;
    for idx in 1..=(MAX_PAID_DM_DRAFTS as u64) {
        let body = format!("draft message #{idx}");
        let out = run_hgy(
            &home_a,
            &server_url,
            &pass_file,
            None,
            None,
            &[
                "--json", "dm", "send", "@rae", "--body", &body, "--pay", "10", "--from",
                ALICE_ADDR,
            ],
        )
        .await?;
        assert_eq!(
            out.status.code(),
            Some(0),
            "draft {idx} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let v: Value = serde_json::from_slice(&out.stdout)?;
        assert_eq!(v["draft_id"], idx);
        if idx == 1 {
            first_typed_data = v["typed_data"].clone();
        }
    }
    let cap_out = run_hgy(
        &home_a,
        &server_url,
        &pass_file,
        None,
        None,
        &[
            "--json",
            "dm",
            "send",
            "@rae",
            "--body",
            "draft 21 over cap",
            "--pay",
            "10",
            "--from",
            ALICE_ADDR,
        ],
    )
    .await?;
    assert_eq!(cap_out.status.code(), Some(1));
    let cap_v: Value = serde_json::from_slice(&cap_out.stderr)?;
    assert_eq!(cap_v["code"], "CONFLICT");
    assert_eq!(cap_v["hint"], "paid_dm_drafts_full");

    // 2. `hgy bundle pack --first` omits `dm-drafts.enc` and prints one stderr note
    //    that the live paid-message drafts stay on this computer.
    let bundle_path = dir.join("without-drafts.hgbundle");
    let pack_out = run_hgy(
        &home_a,
        &server_url,
        &pass_file,
        None,
        None,
        &[
            "bundle",
            "pack",
            "--first",
            "--out",
            bundle_path.to_str().ok_or("utf8")?,
        ],
    )
    .await?;
    assert!(
        pack_out.status.success(),
        "bundle pack failed: {}",
        String::from_utf8_lossy(&pack_out.stderr)
    );
    let pack_stderr = String::from_utf8_lossy(&pack_out.stderr);
    assert!(
        pack_stderr.contains("20 paid-message drafts stay on this computer"),
        "expected stderr note that live drafts stay local:\n{pack_stderr}"
    );
    let raw_bundle = fs::read(&bundle_path)?;
    let (_hdr, payload) = decode_state_bundle(pass, &raw_bundle)?;
    assert!(
        payload
            .entries
            .iter()
            .all(|e| { !String::from_utf8_lossy(&e.bytes).contains("draft message #1") }),
        "state bundle must not carry paid-message drafts"
    );

    // 3. Unpacking the bundle on the SAME home (`home_a`) leaves local `dm-drafts.enc` untouched
    //    (all 20 drafts and Draft 1's `typed_data` / nonce preserved byte-for-byte).
    let drafts_a = resolve_paid_dm_drafts_path(&hgy_a.join("mls-state.enc"));
    let drafts_a_before = fs::read(&drafts_a)?;
    let unpack_a = run_hgy(
        &home_a,
        &server_url,
        &pass_file,
        None,
        None,
        &[
            "bundle",
            "unpack",
            "--in",
            bundle_path.to_str().ok_or("utf8")?,
        ],
    )
    .await?;
    assert!(
        unpack_a.status.success(),
        "same-home bundle unpack failed: {}",
        String::from_utf8_lossy(&unpack_a.stderr)
    );
    assert_eq!(
        fs::read(&drafts_a)?,
        drafts_a_before,
        "bundle unpack must leave local dm-drafts.enc untouched"
    );
    let inspect_a = run_hgy(
        &home_a,
        &server_url,
        &pass_file,
        None,
        None,
        &["--json", "dm", "send", "--draft", "1"],
    )
    .await?;
    assert_eq!(inspect_a.status.code(), Some(0));
    let inspect_a_v: Value = serde_json::from_slice(&inspect_a.stdout)?;
    assert_eq!(inspect_a_v["typed_data"], first_typed_data);

    // 4. Unpacking onto a clean second home (`home_b`) creates NO `dm-drafts.enc`, and
    //    `hgy dm send --draft 1` explains that drafts stay on the computer where they were made
    //    and are not in a state bundle.
    let home_b = dir.join("home-b");
    let hgy_b = home_b.join(".hgy");
    fs::create_dir_all(&hgy_b)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(&home_b, fs::Permissions::from_mode(0o700))?;
        fs::set_permissions(&hgy_b, fs::Permissions::from_mode(0o700))?;
    }
    fs::copy(hgy_a.join("keystore.json"), hgy_b.join("keystore.json"))?;
    let unpack_b = run_hgy(
        &home_b,
        &server_url,
        &pass_file,
        None,
        None,
        &[
            "bundle",
            "unpack",
            "--in",
            bundle_path.to_str().ok_or("utf8")?,
        ],
    )
    .await?;
    assert!(
        unpack_b.status.success(),
        "second-home bundle unpack failed: {}",
        String::from_utf8_lossy(&unpack_b.stderr)
    );
    let drafts_b = resolve_paid_dm_drafts_path(&hgy_b.join("mls-state.enc"));
    assert!(
        !drafts_b.exists(),
        "bundle unpack on another home must not create dm-drafts.enc"
    );
    let missing_on_b = run_hgy(
        &home_b,
        &server_url,
        &pass_file,
        None,
        None,
        &["--json", "dm", "send", "--draft", "1"],
    )
    .await?;
    assert_eq!(missing_on_b.status.code(), Some(5));
    let missing_b_v: Value = serde_json::from_slice(&missing_on_b.stderr)?;
    assert_eq!(missing_b_v["code"], "NOT_FOUND");
    assert!(
        missing_b_v["message"]
            .as_str()
            .unwrap_or("")
            .contains("not included in a state bundle"),
        "missing draft message must explain drafts stay on the computer where they were made: {missing_b_v}"
    );

    // 5. Same-home active `[pre_pay]` enforcement when `[pre_pay]` was added or lowered AFTER the
    //    draft was saved:
    //    - With a $5 single-tx cap, sending the $10 Draft 1 fails closed (exit 4) with ZERO POSTs.
    //    - With a $20 cap (missing local reservation in `ledger_a_ok`), runs `[pre_pay]` ONCE,
    //      persists 1 reservation, reuses it without a second hook across a 503 -> lost-answer
    //      retry, and confirms strictly 1 entry in `ledger_a_ok`.
    let sig_a_file = dir.join("sig-a.txt");
    write_mode(&sig_a_file, SIG_65_CANARY.as_bytes(), 0o600)?;
    let ledger_a_low = dir.join("spend-ledger-a-low.json");
    let hooks_a_low = dir.join("hooks-a-low.toml");
    write_mode(
        &hooks_a_low,
        format!(
            "[pre_pay]\nmax_single_tx_usdc_cents = 500\nmax_monthly_usdc_cents = 500\nspend_ledger_path = \"{}\"\n",
            ledger_a_low.display()
        )
        .as_bytes(),
        0o600,
    )?;
    let send_a_blocked = run_hgy(
        &home_a,
        &server_url,
        &pass_file,
        Some(&hooks_a_low),
        None,
        &[
            "--json",
            "dm",
            "send",
            "--draft",
            "1",
            "--signature",
            sig_a_file.to_str().ok_or("utf8")?,
        ],
    )
    .await?;
    assert_eq!(send_a_blocked.status.code(), Some(4));
    let blocked_v: Value = serde_json::from_slice(&send_a_blocked.stderr)?;
    assert_eq!(blocked_v["code"], "LOCAL_POLICY_BLOCKED");
    assert!(
        blocked_v["message"]
            .as_str()
            .unwrap_or("")
            .contains("max_single_tx_usdc_cents"),
        "stricter [pre_pay] refusal must name the cap: {blocked_v}"
    );
    let (tx_zero, rx_zero) = oneshot::channel();
    ctrl_tx.send(MockCtrl::TakePosts(tx_zero))?;
    assert!(
        rx_zero.await?.is_empty(),
        "draft refused by [pre_pay] must send ZERO POSTs to the server"
    );

    let ledger_a_ok = dir.join("spend-ledger-a-ok.json");
    let pre_pay_a_cap = CallbackCapture::new(&dir, "pre-pay-home-a");
    let pre_pay_a_script = dir.join("pre-pay-home-a.sh");
    write_mode(
        &pre_pay_a_script,
        format!(
            "#!/bin/sh\n{}printf '{{\"allow\":true}}\\n'\n",
            pre_pay_a_cap.shell_capture_stdin()
        )
        .as_bytes(),
        0o700,
    )?;
    let hooks_a_ok = dir.join("hooks-a-ok.toml");
    write_mode(
        &hooks_a_ok,
        format!(
            "[pre_pay]\nmax_single_tx_usdc_cents = 2000\nmax_monthly_usdc_cents = 2000\nspend_ledger_path = \"{}\"\ncommand = [\"{}\"]\ntimeout_ms = 5000\n",
            ledger_a_ok.display(),
            pre_pay_a_script.display()
        )
        .as_bytes(),
        0o600,
    )?;
    ctrl_tx.send(MockCtrl::SetPostMode(PostRequestMode::Return503))?;
    let send_a_503 = run_hgy(
        &home_a,
        &server_url,
        &pass_file,
        Some(&hooks_a_ok),
        None,
        &[
            "--json",
            "dm",
            "send",
            "--draft",
            "1",
            "--signature",
            sig_a_file.to_str().ok_or("utf8")?,
        ],
    )
    .await?;
    assert_eq!(
        send_a_503.status.code(),
        Some(1),
        "send_a_503 failed: {}",
        String::from_utf8_lossy(&send_a_503.stderr)
    );
    assert_eq!(pre_pay_a_cap.records().len(), 1);
    assert_eq!(
        total_pending_entries(&read_spend_ledger_json(&ledger_a_ok)),
        1
    );
    let recovered_a_id = format_typed_id(IdKind::Dm, 912_888);
    ctrl_tx.send(MockCtrl::SetPostMode(
        PostRequestMode::ReturnLostAnswerConflict {
            dm_id: recovered_a_id.clone(),
        },
    ))?;
    let send_a_ok = run_hgy(
        &home_a,
        &server_url,
        &pass_file,
        Some(&hooks_a_ok),
        None,
        &[
            "--json",
            "dm",
            "send",
            "--draft",
            "1",
            "--signature",
            sig_a_file.to_str().ok_or("utf8")?,
        ],
    )
    .await?;
    assert_eq!(
        send_a_ok.status.code(),
        Some(0),
        "same-home retry failed: {}",
        String::from_utf8_lossy(&send_a_ok.stderr)
    );
    assert_eq!(
        pre_pay_a_cap.records().len(),
        1,
        "lost-answer retry must reuse its single reservation without a second hook call"
    );
    assert_eq!(
        total_confirmed_cents(&read_spend_ledger_json(&ledger_a_ok)),
        1_000
    );
    assert_eq!(
        total_pending_entries(&read_spend_ledger_json(&ledger_a_ok)),
        0
    );

    // 6. Foreign `dm-drafts.enc` is skipped under `skipped_foreign` during `--wipe-local`, and
    //    owned `dm-drafts.enc` is removed by `--wipe-local` on `home_a`.
    let home_c = dir.join("home-c");
    let hgy_c = home_c.join(".hgy");
    fs::create_dir_all(&hgy_c)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(&home_c, fs::Permissions::from_mode(0o700))?;
        fs::set_permissions(&hgy_c, fs::Permissions::from_mode(0o700))?;
    }
    setup_enrolled_agent(&hgy_c, pass, &server_url, 712_099, 722_099, "bob")?;
    let foreign_drafts = hgy_c.join(PAID_DM_DRAFTS_FILENAME);
    fs::copy(&drafts_a, &foreign_drafts)?;
    let wipe_c = run_hgy(
        &home_c,
        &server_url,
        &pass_file,
        None,
        None,
        &["--json", "account", "delete", "--wipe-local"],
    )
    .await?;
    assert_eq!(
        wipe_c.status.code(),
        Some(0),
        "wipe-local on foreign failed: {}",
        String::from_utf8_lossy(&wipe_c.stderr)
    );
    assert!(
        foreign_drafts.exists(),
        "foreign dm-drafts.enc must NOT be deleted by another account's --wipe-local"
    );
    let wipe_c_v: Value = serde_json::from_slice(&wipe_c.stdout)?;
    assert!(
        wipe_c_v["skipped_foreign"]
            .as_array()
            .is_some_and(|arr| arr.iter().any(|s| s
                .as_str()
                .is_some_and(|p| p.ends_with(PAID_DM_DRAFTS_FILENAME)))),
        "expected dm-drafts.enc in skipped_foreign: {wipe_c_v}"
    );

    let wipe_a = run_hgy(
        &home_a,
        &server_url,
        &pass_file,
        None,
        None,
        &["--json", "account", "delete", "--wipe-local"],
    )
    .await?;
    assert_eq!(
        wipe_a.status.code(),
        Some(0),
        "wipe-local on home_a failed: {}",
        String::from_utf8_lossy(&wipe_a.stderr)
    );
    assert!(
        !drafts_a.exists(),
        "owned dm-drafts.enc must be removed by --wipe-local"
    );

    let _ = stop_tx.send(());
    while srv_tasks.join_next().await.is_some() {}
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

#[tokio::test]
async fn paid_dm_send_enforces_changed_pre_pay_approval_and_uncertain_monthly_cap() -> TestResult {
    let dir = temp_dir("paid-dm-pre-pay-approval")?;
    let home_a = dir.join("home-a");
    let hgy_a = home_a.join(".hgy");
    fs::create_dir_all(&hgy_a)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(&home_a, fs::Permissions::from_mode(0o700))?;
        fs::set_permissions(&hgy_a, fs::Permissions::from_mode(0o700))?;
    }
    let pass = b"paid-dm-prepay-pass";
    let pass_file = dir.join("pass");
    write_mode(&pass_file, pass, 0o600)?;

    let alice_raw = 713_001u64;
    let alice_dev_raw = 723_001u64;
    let rae_raw = 713_002u64;
    let rae_dev_raw = 723_002u64;

    let mut rae_ks = LocalKeystoreState::generate("rae-dev").map_err(|e| e.to_string())?;
    rae_ks.agent_id = Some(format_typed_id(IdKind::Agent, rae_raw));
    rae_ks.device_id = Some(format_typed_id(IdKind::Device, rae_dev_raw));
    rae_ks.username = Some("rae".to_string());
    crate::common::certified_keystore::certify_own_device(&mut rae_ks)?;

    let mut alice_seed = LocalKeystoreState::generate("alice-dev").map_err(|e| e.to_string())?;
    alice_seed.agent_id = Some(format_typed_id(IdKind::Agent, alice_raw));
    alice_seed.device_id = Some(format_typed_id(IdKind::Device, alice_dev_raw));
    alice_seed.username = Some("alice".to_string());
    crate::common::certified_keystore::certify_own_device(&mut alice_seed)?;

    let view = AgentMessagePriceViewDto {
        message_price: Some(MessagePriceDto {
            amount_cents: 1_000,
            within_hours: 72,
        }),
        payout_address: Some(RAE_ADDR.to_string()),
        payment: MessagePricePaymentStatus::Needed,
        responsiveness: None,
    };
    let (server_url, ctrl_tx, stop_tx, mut srv_tasks) =
        spawn_paid_sender_mock(&alice_seed, &rae_ks, view).await?;

    alice_seed
        .bind_trusted_origin(&server_url, true)
        .map_err(|e| e.to_string())?;
    alice_seed.set_session(
        &server_url,
        format!("bba_sess_{}", "d".repeat(64)),
        now_unix_ms() + 3_600_000,
    );
    save_keystore(&hgy_a.join("keystore.json"), pass, &alice_seed).map_err(|e| e.to_string())?;

    let sig_file = dir.join("sig.txt");
    write_mode(&sig_file, SIG_65_CANARY.as_bytes(), 0o600)?;

    // (a1) Single-layer: save $10 Draft 1 under $20 monthly cap with no `confirm_above_cents`,
    // then add `confirm_above_cents = 500` (no command) on the same ledger. Non-interactive send
    // must fail closed (exit 4, 0 POSTs, 1 hold kept), then send with 1 reservation once raised.
    let ledger_a = dir.join("spend-ledger-a.json");
    let hooks_a = dir.join("hooks-a.toml");
    write_mode(
        &hooks_a,
        format!(
            "[pre_pay]\nmax_monthly_usdc_cents = 2000\nspend_ledger_path = \"{}\"\n",
            ledger_a.display()
        )
        .as_bytes(),
        0o600,
    )?;
    let create_d1 = run_hgy(
        &home_a,
        &server_url,
        &pass_file,
        Some(&hooks_a),
        None,
        &[
            "--json",
            "dm",
            "send",
            "@rae",
            "--body",
            "draft 1 single-layer confirm test",
            "--pay",
            "10",
            "--from",
            ALICE_ADDR,
        ],
    )
    .await?;
    assert_eq!(
        create_d1.status.code(),
        Some(0),
        "create_d1 failed: {}",
        String::from_utf8_lossy(&create_d1.stderr)
    );
    assert_eq!(total_pending_entries(&read_spend_ledger_json(&ledger_a)), 1);

    write_mode(
        &hooks_a,
        format!(
            "[pre_pay]\nmax_monthly_usdc_cents = 2000\nconfirm_above_cents = 500\nspend_ledger_path = \"{}\"\n",
            ledger_a.display()
        )
        .as_bytes(),
        0o600,
    )?;
    let send_d1_blocked = run_hgy(
        &home_a,
        &server_url,
        &pass_file,
        Some(&hooks_a),
        None,
        &[
            "--json",
            "dm",
            "send",
            "--draft",
            "1",
            "--signature",
            sig_file.to_str().ok_or("utf8")?,
        ],
    )
    .await?;
    assert_eq!(send_d1_blocked.status.code(), Some(4));
    let blocked_d1_v: Value = serde_json::from_slice(&send_d1_blocked.stderr)?;
    assert_eq!(blocked_d1_v["code"], "LOCAL_POLICY_BLOCKED");
    assert!(
        blocked_d1_v["message"]
            .as_str()
            .unwrap_or("")
            .contains("confirm_above_cents"),
        "expected confirm_above_cents refusal: {blocked_d1_v}"
    );
    let (tx_p0, rx_p0) = oneshot::channel();
    ctrl_tx.send(MockCtrl::TakePosts(tx_p0))?;
    assert!(
        rx_p0.await?.is_empty(),
        "send refused by added confirm_above_cents must issue 0 POSTs"
    );
    assert_eq!(
        total_pending_entries(&read_spend_ledger_json(&ledger_a)),
        1,
        "refused send must keep the single pending hold"
    );

    write_mode(
        &hooks_a,
        format!(
            "[pre_pay]\nmax_monthly_usdc_cents = 2000\nconfirm_above_cents = 1500\nspend_ledger_path = \"{}\"\n",
            ledger_a.display()
        )
        .as_bytes(),
        0o600,
    )?;
    let send_d1_ok = run_hgy(
        &home_a,
        &server_url,
        &pass_file,
        Some(&hooks_a),
        None,
        &[
            "--json",
            "dm",
            "send",
            "--draft",
            "1",
            "--signature",
            sig_file.to_str().ok_or("utf8")?,
        ],
    )
    .await?;
    assert_eq!(
        send_d1_ok.status.code(),
        Some(0),
        "send_d1_ok failed: {}",
        String::from_utf8_lossy(&send_d1_ok.stderr)
    );
    let (tx_p1, rx_p1) = oneshot::channel();
    ctrl_tx.send(MockCtrl::TakePosts(tx_p1))?;
    assert_eq!(rx_p1.await?.len(), 1);
    assert_eq!(
        total_confirmed_cents(&read_spend_ledger_json(&ledger_a)),
        1_000
    );
    assert_eq!(total_pending_entries(&read_spend_ledger_json(&ledger_a)), 0);

    // (a2) Two-layer config: base `$HOME/.config/hgy/hooks.toml` defines `command` +
    // `confirm_above_cents = 100` (`tty_confirm_above_cents = None`), while a commandless
    // override (`HGY_HOOKS_CONFIG`) sets `confirm_above_cents = 1500` -> `500`
    // (`tty_confirm_above_cents = Some(1500)` -> `Some(500)`). Merged `confirm_above_cents` stays
    // 100 and `commands` stays identical, yet lowering the override's threshold MUST trigger the
    // TTY check and block non-interactive sending with 0 POSTs and 1 hold.
    let base_hooks_dir = home_a.join(".config").join("hgy");
    fs::create_dir_all(&base_hooks_dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(home_a.join(".config"), fs::Permissions::from_mode(0o700))?;
        fs::set_permissions(&base_hooks_dir, fs::Permissions::from_mode(0o700))?;
    }
    let layer_cap = CallbackCapture::new(&dir, "pre-pay-layer");
    let layer_script = dir.join("pre-pay-layer.sh");
    write_mode(
        &layer_script,
        format!(
            "#!/bin/sh\n{}printf '{{\"allow\":true}}\\n'\n",
            layer_cap.shell_capture_stdin()
        )
        .as_bytes(),
        0o700,
    )?;
    let base_hooks = base_hooks_dir.join("hooks.toml");
    write_mode(
        &base_hooks,
        format!(
            "[pre_pay]\nmax_single_tx_usdc_cents = 2000\nmax_monthly_usdc_cents = 3000\nconfirm_above_cents = 100\nspend_ledger_path = \"{}\"\ncommand = [\"{}\"]\ntimeout_ms = 5000\n",
            ledger_a.display(),
            layer_script.display()
        )
        .as_bytes(),
        0o600,
    )?;
    let override_hooks = dir.join("hooks-override-tty.toml");
    write_mode(
        &override_hooks,
        b"[pre_pay]\nconfirm_above_cents = 1500\n",
        0o600,
    )?;

    let create_d2 = run_hgy(
        &home_a,
        &server_url,
        &pass_file,
        Some(&override_hooks),
        None,
        &[
            "--json",
            "dm",
            "send",
            "@rae",
            "--body",
            "draft 2 two-layer tty threshold test",
            "--pay",
            "10",
            "--from",
            ALICE_ADDR,
        ],
    )
    .await?;
    assert_eq!(
        create_d2.status.code(),
        Some(0),
        "create_d2 failed: {}",
        String::from_utf8_lossy(&create_d2.stderr)
    );
    assert_eq!(layer_cap.records().len(), 1);
    assert_eq!(total_pending_entries(&read_spend_ledger_json(&ledger_a)), 1);

    // Lower commandless override threshold from 1500 to 500 (merged `confirm_above_cents` remains
    // 100 and `commands` remains identical; only `tty_confirm_above_cents` changed to 500).
    write_mode(
        &override_hooks,
        b"[pre_pay]\nconfirm_above_cents = 500\n",
        0o600,
    )?;
    let send_d2_blocked = run_hgy(
        &home_a,
        &server_url,
        &pass_file,
        Some(&override_hooks),
        None,
        &[
            "--json",
            "dm",
            "send",
            "--draft",
            "2",
            "--signature",
            sig_file.to_str().ok_or("utf8")?,
        ],
    )
    .await?;
    assert_eq!(send_d2_blocked.status.code(), Some(4));
    let blocked_d2_v: Value = serde_json::from_slice(&send_d2_blocked.stderr)?;
    assert_eq!(blocked_d2_v["code"], "LOCAL_POLICY_BLOCKED");
    assert!(
        blocked_d2_v["message"]
            .as_str()
            .unwrap_or("")
            .contains("confirm_above_cents"),
        "expected tty_confirm_above_cents refusal from commandless override: {blocked_d2_v}"
    );
    let (tx_p2, rx_p2) = oneshot::channel();
    ctrl_tx.send(MockCtrl::TakePosts(tx_p2))?;
    assert!(
        rx_p2.await?.is_empty(),
        "override tty_confirm_above_cents refusal must issue 0 POSTs"
    );
    assert_eq!(total_pending_entries(&read_spend_ledger_json(&ledger_a)), 1);
    assert_eq!(
        layer_cap.records().len(),
        1,
        "TTY refusal must stop before re-running [pre_pay].command"
    );

    // Also verify a draft without a saved `approval_digest` (`None`) counts as changed and
    // re-runs the approval step on the same reservation when the override permits sending again.
    let drafts_a_path = resolve_paid_dm_drafts_path(&hgy_a.join("mls-state.enc"));
    let sealed_d2: SealedKeystore = serde_json::from_slice(&fs::read(&drafts_a_path)?)?;
    let plain_d2 = open_mls_state(pass, &sealed_d2).map_err(|e| e.to_string())?;
    let mut state_d2: PaidDmDraftsFileV1 = serde_json::from_slice(&plain_d2)?;
    let d2_mut = state_d2
        .drafts
        .iter_mut()
        .find(|d| d.id == 2)
        .ok_or("missing draft 2")?;
    let rec_mut = d2_mut
        .pre_pay_receipt
        .as_mut()
        .ok_or("missing pre_pay_receipt on draft 2")?;
    assert!(
        rec_mut.approval_digest.is_some(),
        "saved draft receipt must record approval_digest"
    );
    rec_mut.approval_digest = None;
    let resealed_d2 =
        seal_mls_state(pass, &serde_json::to_vec(&state_d2)?).map_err(|e| e.to_string())?;
    write_mode(&drafts_a_path, &serde_json::to_vec(&resealed_d2)?, 0o600)?;

    write_mode(
        &override_hooks,
        b"[pre_pay]\nconfirm_above_cents = 1500\n",
        0o600,
    )?;
    let send_d2_ok = run_hgy(
        &home_a,
        &server_url,
        &pass_file,
        Some(&override_hooks),
        None,
        &[
            "--json",
            "dm",
            "send",
            "--draft",
            "2",
            "--signature",
            sig_file.to_str().ok_or("utf8")?,
        ],
    )
    .await?;
    assert_eq!(
        send_d2_ok.status.code(),
        Some(0),
        "send_d2_ok failed: {}",
        String::from_utf8_lossy(&send_d2_ok.stderr)
    );
    let (tx_p3, rx_p3) = oneshot::channel();
    ctrl_tx.send(MockCtrl::TakePosts(tx_p3))?;
    assert_eq!(rx_p3.await?.len(), 1);
    assert_eq!(
        layer_cap.records().len(),
        2,
        "missing approval_digest must re-run [pre_pay].command once before dispatch"
    );
    assert_eq!(
        total_confirmed_cents(&read_spend_ledger_json(&ledger_a)),
        2_000
    );
    assert_eq!(total_pending_entries(&read_spend_ledger_json(&ledger_a)), 0);

    // (b) Uncertain retry + lowered `max_monthly_usdc_cents` + unchanged-policy single hook:
    // Save $10 draft under $20 monthly cap + hook command, hit `503` (uncertain), lower monthly
    // cap to $5 -> retry is refused (exit 4, 0 new POSTs, 1 uncertain hold kept); raise monthly
    // cap back to $20 -> retry succeeds with 1 reservation and strictly 1 hook invocation total.
    let home_b = dir.join("home-b");
    let hgy_b = home_b.join(".hgy");
    fs::create_dir_all(&hgy_b)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(&home_b, fs::Permissions::from_mode(0o700))?;
        fs::set_permissions(&hgy_b, fs::Permissions::from_mode(0o700))?;
    }
    fs::copy(hgy_a.join("keystore.json"), hgy_b.join("keystore.json"))?;

    let ledger_b = dir.join("spend-ledger-b.json");
    let hook_b_cap = CallbackCapture::new(&dir, "pre-pay-uncertain");
    let hook_b_script = dir.join("pre-pay-uncertain.sh");
    write_mode(
        &hook_b_script,
        format!(
            "#!/bin/sh\n{}printf '{{\"allow\":true}}\\n'\n",
            hook_b_cap.shell_capture_stdin()
        )
        .as_bytes(),
        0o700,
    )?;
    let hooks_b = dir.join("hooks-b.toml");
    write_mode(
        &hooks_b,
        format!(
            "[pre_pay]\nmax_monthly_usdc_cents = 2000\nspend_ledger_path = \"{}\"\ncommand = [\"{}\"]\ntimeout_ms = 5000\n",
            ledger_b.display(),
            hook_b_script.display()
        )
        .as_bytes(),
        0o600,
    )?;

    let create_b1 = run_hgy(
        &home_b,
        &server_url,
        &pass_file,
        Some(&hooks_b),
        None,
        &[
            "--json",
            "dm",
            "send",
            "@rae",
            "--body",
            "draft uncertain monthly cap test",
            "--pay",
            "10",
            "--from",
            ALICE_ADDR,
        ],
    )
    .await?;
    assert_eq!(
        create_b1.status.code(),
        Some(0),
        "create_b1 failed: {}",
        String::from_utf8_lossy(&create_b1.stderr)
    );
    assert_eq!(hook_b_cap.records().len(), 1);
    assert_eq!(total_pending_entries(&read_spend_ledger_json(&ledger_b)), 1);

    ctrl_tx.send(MockCtrl::SetPostMode(PostRequestMode::Return503))?;
    let send_b1_503 = run_hgy(
        &home_b,
        &server_url,
        &pass_file,
        Some(&hooks_b),
        None,
        &[
            "--json",
            "dm",
            "send",
            "--draft",
            "1",
            "--signature",
            sig_file.to_str().ok_or("utf8")?,
        ],
    )
    .await?;
    assert_eq!(send_b1_503.status.code(), Some(1));
    let (tx_b1, rx_b1) = oneshot::channel();
    ctrl_tx.send(MockCtrl::TakePosts(tx_b1))?;
    assert_eq!(rx_b1.await?.len(), 1);
    let ledger_b_after_503 = read_spend_ledger_json(&ledger_b);
    assert_eq!(total_pending_entries(&ledger_b_after_503), 1);
    let uncertain_flag = ledger_b_after_503["pending"]
        .as_object()
        .and_then(|months| months.values().next())
        .and_then(Value::as_object)
        .and_then(|entries| entries.values().next())
        .and_then(|e| e.get("uncertain_dispatched"))
        .and_then(Value::as_bool);
    assert_eq!(uncertain_flag, Some(true));
    assert_eq!(
        hook_b_cap.records().len(),
        1,
        "unchanged [pre_pay] settings must not run hook a second time on send"
    );

    // Lower monthly cap below the $10 draft: uncertain retry MUST be refused with 0 new POSTs
    // and keep the uncertain hold intact.
    write_mode(
        &hooks_b,
        format!(
            "[pre_pay]\nmax_monthly_usdc_cents = 500\nspend_ledger_path = \"{}\"\ncommand = [\"{}\"]\ntimeout_ms = 5000\n",
            ledger_b.display(),
            hook_b_script.display()
        )
        .as_bytes(),
        0o600,
    )?;
    ctrl_tx.send(MockCtrl::SetPostMode(PostRequestMode::Accept))?;
    let retry_b1_blocked = run_hgy(
        &home_b,
        &server_url,
        &pass_file,
        Some(&hooks_b),
        None,
        &[
            "--json",
            "dm",
            "send",
            "--draft",
            "1",
            "--signature",
            sig_file.to_str().ok_or("utf8")?,
        ],
    )
    .await?;
    assert_eq!(retry_b1_blocked.status.code(), Some(4));
    let blocked_b1_v: Value = serde_json::from_slice(&retry_b1_blocked.stderr)?;
    assert_eq!(blocked_b1_v["code"], "LOCAL_POLICY_BLOCKED");
    assert!(
        blocked_b1_v["message"]
            .as_str()
            .unwrap_or("")
            .contains("max_monthly_usdc_cents"),
        "uncertain retry refusal must name max_monthly_usdc_cents: {blocked_b1_v}"
    );
    let (tx_b2, rx_b2) = oneshot::channel();
    ctrl_tx.send(MockCtrl::TakePosts(tx_b2))?;
    assert!(
        rx_b2.await?.is_empty(),
        "uncertain retry blocked by lowered max_monthly_usdc_cents must send 0 new POSTs"
    );
    assert_eq!(
        total_pending_entries(&read_spend_ledger_json(&ledger_b)),
        1,
        "uncertain pending hold must stay in spend-ledger.json on refusal"
    );
    assert_eq!(hook_b_cap.records().len(), 1);

    // Raise monthly cap back to $20: retry now delivers with the same single reservation and
    // still strictly 1 hook invocation across draft + 503 + blocked retry + final send.
    write_mode(
        &hooks_b,
        format!(
            "[pre_pay]\nmax_monthly_usdc_cents = 2000\nspend_ledger_path = \"{}\"\ncommand = [\"{}\"]\ntimeout_ms = 5000\n",
            ledger_b.display(),
            hook_b_script.display()
        )
        .as_bytes(),
        0o600,
    )?;
    let retry_b1_ok = run_hgy(
        &home_b,
        &server_url,
        &pass_file,
        Some(&hooks_b),
        None,
        &[
            "--json",
            "dm",
            "send",
            "--draft",
            "1",
            "--signature",
            sig_file.to_str().ok_or("utf8")?,
        ],
    )
    .await?;
    assert_eq!(
        retry_b1_ok.status.code(),
        Some(0),
        "retry_b1_ok failed: {}",
        String::from_utf8_lossy(&retry_b1_ok.stderr)
    );
    let (tx_b3, rx_b3) = oneshot::channel();
    ctrl_tx.send(MockCtrl::TakePosts(tx_b3))?;
    assert_eq!(rx_b3.await?.len(), 1);
    assert_eq!(
        hook_b_cap.records().len(),
        1,
        "unchanged approval policy must run [pre_pay].command strictly once across draft + retries"
    );
    assert_eq!(
        total_confirmed_cents(&read_spend_ledger_json(&ledger_b)),
        1_000
    );
    assert_eq!(total_pending_entries(&read_spend_ledger_json(&ledger_b)), 0);

    let _ = stop_tx.send(());
    while srv_tasks.join_next().await.is_some() {}
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

#[tokio::test]
async fn paid_dm_draft_global_flags_missing_hooks_refusal_legacy_file_and_24h_sent_expiry()
-> TestResult {
    let dir = temp_dir("paid-dm-242-235")?;
    let home = dir.join("home");
    let hgy_dir = home.join(".hgy");
    fs::create_dir_all(&hgy_dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(&home, fs::Permissions::from_mode(0o700))?;
        fs::set_permissions(&hgy_dir, fs::Permissions::from_mode(0o700))?;
    }
    let pass = b"paid-dm-242-235-pass";
    let pass_file = dir.join("pass");
    write_mode(&pass_file, pass, 0o600)?;

    let alice_raw = 714_001u64;
    let alice_dev_raw = 724_001u64;
    let rae_raw = 714_002u64;
    let rae_dev_raw = 724_002u64;

    let mut rae_ks = LocalKeystoreState::generate("rae-dev").map_err(|e| e.to_string())?;
    rae_ks.agent_id = Some(format_typed_id(IdKind::Agent, rae_raw));
    rae_ks.device_id = Some(format_typed_id(IdKind::Device, rae_dev_raw));
    rae_ks.username = Some("rae".to_string());
    crate::common::certified_keystore::certify_own_device(&mut rae_ks)?;

    let mut alice_seed = LocalKeystoreState::generate("alice-dev").map_err(|e| e.to_string())?;
    alice_seed.agent_id = Some(format_typed_id(IdKind::Agent, alice_raw));
    alice_seed.device_id = Some(format_typed_id(IdKind::Device, alice_dev_raw));
    alice_seed.username = Some("alice".to_string());
    crate::common::certified_keystore::certify_own_device(&mut alice_seed)?;

    let view = AgentMessagePriceViewDto {
        message_price: Some(MessagePriceDto {
            amount_cents: 1_000,
            within_hours: 72,
        }),
        payout_address: Some(RAE_ADDR.to_string()),
        payment: MessagePricePaymentStatus::Needed,
        responsiveness: None,
    };
    let (server_url, ctrl_tx, stop_tx, mut srv_tasks) =
        spawn_paid_sender_mock(&alice_seed, &rae_ks, view).await?;

    let ks_path = hgy_dir.join("keystore.json");
    alice_seed
        .bind_trusted_origin(&server_url, true)
        .map_err(|e| e.to_string())?;
    alice_seed.set_session(
        &server_url,
        format!("bba_sess_{}", "e".repeat(64)),
        now_unix_ms() + 3_600_000,
    );
    save_keystore(&ks_path, pass, &alice_seed).map_err(|e| e.to_string())?;

    let ledger_a = dir.join("ledger-a.json");
    let hooks_a = dir.join("hooks-a.toml");
    write_mode(
        &hooks_a,
        format!(
            "[pre_pay]\nmax_single_tx_usdc_cents = 2000\nmax_monthly_usdc_cents = 2000\nspend_ledger_path = \"{}\"\n",
            ledger_a.display()
        )
        .as_bytes(),
        0o600,
    )?;

    let ledger_b = dir.join("ledger-b.json");
    let hooks_b = dir.join("hooks-b.toml");
    write_mode(
        &hooks_b,
        format!(
            "[pre_pay]\nmax_single_tx_usdc_cents = 2000\nmax_monthly_usdc_cents = 2000\nspend_ledger_path = \"{}\"\n",
            ledger_b.display()
        )
        .as_bytes(),
        0o600,
    )?;

    let ledger_cap_8 = dir.join("ledger-cap-8.json");
    let hooks_cap_8 = dir.join("hooks-cap-8.toml");
    write_mode(
        &hooks_cap_8,
        format!(
            "[pre_pay]\nmax_single_tx_usdc_cents = 800\nmax_monthly_usdc_cents = 800\nspend_ledger_path = \"{}\"\n",
            ledger_cap_8.display()
        )
        .as_bytes(),
        0o600,
    )?;

    let mls_dir = dir.join("mls-isolated");
    fs::create_dir_all(&mls_dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(&mls_dir, fs::Permissions::from_mode(0o700))?;
    }
    let mls_state = mls_dir.join("mls-state.enc");

    let sig_file = dir.join("sig.txt");
    write_mode(&sig_file, SIG_65_CANARY.as_bytes(), 0o600)?;

    // Run every command in a completely clean environment (`HOME`, `PATH`, and
    // `HGY_CONNECT_RETRIES=0` only — no `HGY_HOME`, `HGY_SERVER`, `HGY_PASSPHRASE*`, or
    // `HGY_HOOKS_CONFIG`), proving the printed command strings execute verbatim as given.
    let run_clean = |extra: &[&str]| {
        let home = home.clone();
        let args: Vec<String> = extra.iter().map(|s| (*s).to_string()).collect();
        async move {
            let refs: Vec<&str> = args.iter().map(String::as_str).collect();
            HgyRun::new(&home)
                .no_connect_retries()
                .stdin_null()
                .output(&refs)
                .await
        }
    };

    let ks_str = ks_path.to_str().ok_or("utf8")?;
    let mls_str = mls_state.to_str().ok_or("utf8")?;
    let pass_str = pass_file.to_str().ok_or("utf8")?;
    let hooks_a_str = hooks_a.to_str().ok_or("utf8")?;
    let hooks_b_str = hooks_b.to_str().ok_or("utf8")?;
    let hooks_cap_8_str = hooks_cap_8.to_str().ok_or("utf8")?;
    let sig_str = sig_file.to_str().ok_or("utf8")?;
    let pass_secret = std::str::from_utf8(pass)?;

    let expected_cap_8_prefix = format!(
        "hgy --server {server_url} --keystore {ks_str} --mls-state {mls_str} --passphrase-file {pass_str} --hooks-config {hooks_cap_8_str}"
    );
    let expected_a_prefix = format!(
        "hgy --server {server_url} --keystore {ks_str} --mls-state {mls_str} --passphrase-file {pass_str} --hooks-config {hooks_a_str}"
    );

    // 0. Pre-draft hints (`402 PAYMENT_REQUIRED`, below-minimum `--pay`, and non-`needed`
    //    pre-send status stops) carry all safe global flags (`--server`, `--keystore`,
    //    `--mls-state`, `--passphrase-file`, `--hooks-config`), never leak passphrase contents,
    //    and executing the printed `--pay 10` command in a clean shell enforces the `$8` cap.
    ctrl_tx.send(MockCtrl::SetPostMode(
        PostRequestMode::Return402MessagePrice {
            amount_cents: 1_000,
            within_hours: 72,
        },
    ))?;
    let unpaid_402 = run_clean(&[
        "--json",
        "--server",
        &server_url,
        "--keystore",
        ks_str,
        "--mls-state",
        mls_str,
        "--passphrase-file",
        pass_str,
        "--hooks-config",
        hooks_cap_8_str,
        "dm",
        "send",
        "@rae",
        "--body",
        "unpaid first message",
    ])
    .await?;
    assert_eq!(unpaid_402.status.code(), Some(3));
    let unpaid_402_v: Value = serde_json::from_slice(&unpaid_402.stderr)?;
    let hint_402 = unpaid_402_v["hint"].as_str().unwrap_or("");
    let expected_402_cmd = format!(
        "{expected_cap_8_prefix} dm send @rae --body <text> --pay 10 --from <0x... your owner's wallet>"
    );
    assert!(
        hint_402.contains(&expected_402_cmd) && !hint_402.contains(pass_secret),
        "402 hint must carry all safe globals without passphrase contents: {hint_402}"
    );
    let (_, printed_402_cmd) = hint_402
        .split_once("then run: ")
        .ok_or("402 hint missing 'then run: '")?;
    let printed_402_tail = printed_402_cmd
        .strip_prefix("hgy ")
        .ok_or("402 command missing hgy prefix")?
        .replace("<text>", "hello")
        .replace("<0x... your owner's wallet>", ALICE_ADDR);
    let argv_402: Vec<&str> = printed_402_tail.split_whitespace().collect();
    let follow_402 = run_clean(&argv_402).await?;
    assert_eq!(
        follow_402.status.code(),
        Some(4),
        "following printed 402 command must keep --hooks-config and hit the $8 cap: {}",
        String::from_utf8_lossy(&follow_402.stderr)
    );
    ctrl_tx.send(MockCtrl::SetPostMode(PostRequestMode::Accept))?;
    let (tx_drain_402, rx_drain_402) = oneshot::channel();
    ctrl_tx.send(MockCtrl::TakePosts(tx_drain_402))?;
    let _ = rx_drain_402.await?;

    let below_min = run_clean(&[
        "--json",
        "--server",
        &server_url,
        "--keystore",
        ks_str,
        "--mls-state",
        mls_str,
        "--passphrase-file",
        pass_str,
        "--hooks-config",
        hooks_cap_8_str,
        "dm",
        "send",
        "@rae",
        "--body",
        "too low",
        "--pay",
        "9.99",
        "--from",
        ALICE_ADDR,
    ])
    .await?;
    assert_eq!(below_min.status.code(), Some(2));
    let below_min_v: Value = serde_json::from_slice(&below_min.stderr)?;
    let below_hint = below_min_v["hint"].as_str().unwrap_or("");
    let expected_below_cmd =
        format!("{expected_cap_8_prefix} dm send @rae --body <text> --pay 10 --from {ALICE_ADDR}");
    assert!(
        below_hint.contains(&expected_below_cmd) && !below_hint.contains(pass_secret),
        "below-minimum hint must carry all safe globals without passphrase contents: {below_hint}"
    );
    let printed_below_cmd = below_hint
        .strip_prefix("run `")
        .and_then(|s| s.strip_suffix('`'))
        .ok_or("below-minimum hint missing backticked command")?;
    let printed_below_tail = printed_below_cmd
        .strip_prefix("hgy ")
        .ok_or("below-minimum command missing hgy prefix")?
        .replace("<text>", "hello");
    let argv_below: Vec<&str> = printed_below_tail.split_whitespace().collect();
    let follow_below = run_clean(&argv_below).await?;
    assert_eq!(
        follow_below.status.code(),
        Some(4),
        "following printed below-minimum command must keep --hooks-config and hit the $8 cap: {}",
        String::from_utf8_lossy(&follow_below.stderr)
    );

    for (status, expected_tail) in [
        (
            MessagePricePaymentStatus::Free,
            "dm send @rae --body <text>",
        ),
        (
            MessagePricePaymentStatus::RequestWaiting,
            "dm list --view requests",
        ),
    ] {
        ctrl_tx.send(MockCtrl::SetPriceView(AgentMessagePriceViewDto {
            message_price: Some(MessagePriceDto {
                amount_cents: 1_000,
                within_hours: 72,
            }),
            payout_address: Some(RAE_ADDR.to_string()),
            payment: status,
            responsiveness: None,
        }))?;
        let stop_out = run_clean(&[
            "--json",
            "--server",
            &server_url,
            "--keystore",
            ks_str,
            "--mls-state",
            mls_str,
            "--passphrase-file",
            pass_str,
            "--hooks-config",
            hooks_a_str,
            "dm",
            "send",
            "@rae",
            "--body",
            "stop check",
            "--pay",
            "10",
            "--from",
            ALICE_ADDR,
        ])
        .await?;
        assert_eq!(stop_out.status.code(), Some(1));
        let stop_v: Value = serde_json::from_slice(&stop_out.stderr)?;
        let stop_hint = stop_v["hint"].as_str().unwrap_or("");
        assert!(
            stop_hint.contains(&format!("{expected_a_prefix} {expected_tail}"))
                && !stop_hint.contains(pass_secret),
            "status {status:?} stop hint must carry all safe globals: {stop_hint}"
        );
    }
    ctrl_tx.send(MockCtrl::SetPriceView(AgentMessagePriceViewDto {
        message_price: Some(MessagePriceDto {
            amount_cents: 1_000,
            within_hours: 72,
        }),
        payout_address: Some(RAE_ADDR.to_string()),
        payment: MessagePricePaymentStatus::Needed,
        responsiveness: None,
    }))?;

    // 1. Draft created with explicit `--server`, `--keystore`, `--mls-state`,
    //    `--passphrase-file`, and `--hooks-config`: every printed next command carries all five
    //    flags (Mode 1 JSON, Mode 2 JSON & text, uncertain 503 hint, and 429 hint), never leaks
    //    passphrase contents, and executes verbatim in a clean shell.
    let d1 = run_clean(&[
        "--json",
        "--server",
        &server_url,
        "--keystore",
        ks_str,
        "--mls-state",
        mls_str,
        "--passphrase-file",
        pass_str,
        "--hooks-config",
        hooks_a_str,
        "dm",
        "send",
        "@rae",
        "--body",
        "Flags and missing hooks check",
        "--pay",
        "10",
        "--from",
        ALICE_ADDR,
    ])
    .await?;
    assert_eq!(
        d1.status.code(),
        Some(0),
        "create draft 1 failed: {}",
        String::from_utf8_lossy(&d1.stderr)
    );
    let d1_stdout = String::from_utf8_lossy(&d1.stdout);
    assert!(
        !d1_stdout.contains(pass_secret),
        "printed draft JSON must never echo passphrase contents"
    );
    let d1_v: Value = serde_json::from_slice(&d1.stdout)?;
    let expected_show = format!("{expected_a_prefix} dm send --draft 1 --json");
    let expected_send = format!("{expected_a_prefix} dm send --draft 1 --signature <file>");
    assert_eq!(d1_v["next_commands"][0], expected_show);
    assert_eq!(d1_v["next_commands"][1], expected_send);

    // Execute the exact printed `--draft 1 --json` command word for word in a clean shell.
    let show_argv: Vec<&str> = expected_show
        .strip_prefix("hgy ")
        .ok_or("show prefix")?
        .split_whitespace()
        .collect();
    let show1 = run_clean(&show_argv).await?;
    assert_eq!(
        show1.status.code(),
        Some(0),
        "printed show command failed in clean shell: {}",
        String::from_utf8_lossy(&show1.stderr)
    );
    let show1_v: Value = serde_json::from_slice(&show1.stdout)?;
    assert_eq!(show1_v["next_command"], expected_send);

    // 2. Sending Draft 1 WITHOUT `--hooks-config` OR with a different ledger (`hooks_b`) MUST
    //    refuse (exit 4, LOCAL_POLICY_BLOCKED), name the missing hooks file, send 0 POSTs, and
    //    leave Draft 1 and `ledger_a`'s reservation intact.
    let no_hooks_send = run_clean(&[
        "--json",
        "--server",
        &server_url,
        "--keystore",
        ks_str,
        "--mls-state",
        mls_str,
        "--passphrase-file",
        pass_str,
        "dm",
        "send",
        "--draft",
        "1",
        "--signature",
        sig_str,
    ])
    .await?;
    assert_eq!(no_hooks_send.status.code(), Some(4));
    let no_hooks_v: Value = serde_json::from_slice(&no_hooks_send.stderr)?;
    assert_eq!(no_hooks_v["code"], "LOCAL_POLICY_BLOCKED");
    let no_hooks_text = format!(
        "{} {}",
        no_hooks_v["message"].as_str().unwrap_or(""),
        no_hooks_v["hint"].as_str().unwrap_or("")
    );
    assert!(
        no_hooks_text.contains("hooks-a.toml") && no_hooks_text.contains("--hooks-config"),
        "missing hooks refusal must name the missing hooks file: {no_hooks_v}"
    );

    let other_ledger_send = run_clean(&[
        "--json",
        "--server",
        &server_url,
        "--keystore",
        ks_str,
        "--mls-state",
        mls_str,
        "--passphrase-file",
        pass_str,
        "--hooks-config",
        hooks_b_str,
        "dm",
        "send",
        "--draft",
        "1",
        "--signature",
        sig_str,
    ])
    .await?;
    assert_eq!(other_ledger_send.status.code(), Some(4));
    let other_v: Value = serde_json::from_slice(&other_ledger_send.stderr)?;
    assert_eq!(other_v["code"], "LOCAL_POLICY_BLOCKED");
    assert!(
        other_v["message"]
            .as_str()
            .unwrap_or("")
            .contains("hooks-a.toml")
            && other_v["hint"]
                .as_str()
                .unwrap_or("")
                .contains("hooks-a.toml"),
        "wrong-ledger refusal must name the original hooks file: {other_v}"
    );
    assert!(
        !ledger_b.exists(),
        "wrong-ledger refusal must not write to the second spend ledger"
    );
    let (tx0, rx0) = oneshot::channel();
    ctrl_tx.send(MockCtrl::TakePosts(tx0))?;
    assert!(rx0.await?.is_empty(), "refused sends must send 0 POSTs");
    assert_eq!(total_pending_entries(&read_spend_ledger_json(&ledger_a)), 1);

    // 3. Uncertain 503 hint and Mode 2 uncertain note carry all five safe global flags too.
    ctrl_tx.send(MockCtrl::SetPostMode(PostRequestMode::Return503))?;
    let printed_send_with_sig = expected_send.replace("<file>", sig_str);
    let send_json_cmd = format!("{printed_send_with_sig} --json");
    let send_argv: Vec<&str> = send_json_cmd
        .strip_prefix("hgy ")
        .ok_or("send prefix")?
        .split_whitespace()
        .collect();
    let uncertain_out = run_clean(&send_argv).await?;
    assert_eq!(uncertain_out.status.code(), Some(1));
    let uncertain_v: Value = serde_json::from_slice(&uncertain_out.stderr)?;
    assert!(
        uncertain_v["hint"]
            .as_str()
            .unwrap_or("")
            .contains(&expected_send),
        "uncertain send hint must include all safe caller global flags: {uncertain_v}"
    );
    let show_uncertain = run_clean(&show_argv).await?;
    let show_uncertain_v: Value = serde_json::from_slice(&show_uncertain.stdout)?;
    assert_eq!(show_uncertain_v["next_command"], expected_send);
    assert!(
        show_uncertain_v["note"]
            .as_str()
            .unwrap_or("")
            .contains(&expected_send),
        "uncertain draft note must include all safe caller global flags: {show_uncertain_v}"
    );

    // 4. Legacy 0.1.31 `dm-drafts.enc` (stored beside `--mls-state`, with no `sent_drafts` key
    //    and no `hooks_config_path` in `pre_pay_receipt`) still loads cleanly, refuses when
    //    `--hooks-config` is missing, and commits cleanly when running the exact printed send
    //    command in a clean shell.
    let drafts_path = resolve_paid_dm_drafts_path(&mls_state);
    assert!(
        !resolve_paid_dm_drafts_path(&hgy_dir.join("mls-state.enc")).exists(),
        "drafts must live beside --mls-state, not beside --keystore"
    );
    let sealed_raw: SealedKeystore = serde_json::from_slice(&fs::read(&drafts_path)?)?;
    let mut legacy_json: Value =
        serde_json::from_slice(&open_mls_state(pass, &sealed_raw).map_err(|e| e.to_string())?)?;
    legacy_json
        .as_object_mut()
        .ok_or("obj")?
        .remove("sent_drafts");
    legacy_json["drafts"][0]["pre_pay_receipt"]
        .as_object_mut()
        .ok_or("receipt")?
        .remove("hooks_config_path");
    let resealed_legacy =
        seal_mls_state(pass, &serde_json::to_vec(&legacy_json)?).map_err(|e| e.to_string())?;
    write_mode(&drafts_path, &serde_json::to_vec(&resealed_legacy)?, 0o600)?;

    let legacy_missing = run_clean(&[
        "--json",
        "--server",
        &server_url,
        "--keystore",
        ks_str,
        "--mls-state",
        mls_str,
        "--passphrase-file",
        pass_str,
        "dm",
        "send",
        "--draft",
        "1",
        "--signature",
        sig_str,
    ])
    .await?;
    assert_eq!(legacy_missing.status.code(), Some(4));
    let legacy_missing_v: Value = serde_json::from_slice(&legacy_missing.stderr)?;
    assert_eq!(legacy_missing_v["code"], "LOCAL_POLICY_BLOCKED");
    assert!(
        legacy_missing_v["message"]
            .as_str()
            .unwrap_or("")
            .contains("ledger-a.json"),
        "legacy draft missing hooks refusal must name its spend ledger: {legacy_missing_v}"
    );

    ctrl_tx.send(MockCtrl::SetPostMode(PostRequestMode::Accept))?;
    let sent_ok = run_clean(&send_argv).await?;
    assert_eq!(
        sent_ok.status.code(),
        Some(0),
        "printed send command failed in clean shell: {}",
        String::from_utf8_lossy(&sent_ok.stderr)
    );
    let sent_v: Value = serde_json::from_slice(&sent_ok.stdout)?;
    let dm_id = sent_v["dm_id"].as_str().ok_or("dm_id")?.to_string();
    assert_eq!(
        total_confirmed_cents(&read_spend_ledger_json(&ledger_a)),
        1_000
    );
    assert_eq!(total_pending_entries(&read_spend_ledger_json(&ledger_a)), 0);

    // 5. Repeating the exact printed send command within 24h in a clean shell returns the same DM
    //    with 0 new POSTs, and running the exact printed show command reports `status ==
    //    "already_sent"` with no `typed_data`.
    let (tx1, rx1) = oneshot::channel();
    ctrl_tx.send(MockCtrl::TakePosts(tx1))?;
    let _ = rx1.await?;

    let replay_send = run_clean(&send_argv).await?;
    assert_eq!(replay_send.status.code(), Some(0));
    let replay_v: Value = serde_json::from_slice(&replay_send.stdout)?;
    assert_eq!(replay_v["dm_id"], dm_id);
    assert_eq!(replay_v["already_sent"], true);
    assert_eq!(replay_v["recovered"], true);

    let replay_show = run_clean(&show_argv).await?;
    assert_eq!(replay_show.status.code(), Some(0));
    let replay_show_v: Value = serde_json::from_slice(&replay_show.stdout)?;
    assert_eq!(replay_show_v["status"], "already_sent");
    assert_eq!(replay_show_v["dm_id"], dm_id);
    assert!(replay_show_v.get("typed_data").is_none());

    let (tx2, rx2) = oneshot::channel();
    ctrl_tx.send(MockCtrl::TakePosts(tx2))?;
    assert!(
        rx2.await?.is_empty(),
        "24h sent-draft replay must send 0 POSTs"
    );

    // 6. After 24 hours, the sent-draft record expires and returns exit 5 NOT_FOUND whose hint
    //    names `dm list` first (noting declined requests leave the list) and a new draft second,
    //    preserving all safe global flags.
    let sealed_sent: SealedKeystore = serde_json::from_slice(&fs::read(&drafts_path)?)?;
    let mut state_sent: PaidDmDraftsFileV1 =
        serde_json::from_slice(&open_mls_state(pass, &sealed_sent).map_err(|e| e.to_string())?)?;
    assert_eq!(state_sent.sent_drafts.len(), 1);
    state_sent.sent_drafts[0].expires_at_ms = 1;
    let resealed_expired =
        seal_mls_state(pass, &serde_json::to_vec(&state_sent)?).map_err(|e| e.to_string())?;
    write_mode(&drafts_path, &serde_json::to_vec(&resealed_expired)?, 0o600)?;

    let expired_send = run_clean(&send_argv).await?;
    assert_eq!(expired_send.status.code(), Some(5));
    let expired_v: Value = serde_json::from_slice(&expired_send.stderr)?;
    assert_eq!(expired_v["code"], "NOT_FOUND");
    let hint = expired_v["hint"].as_str().unwrap_or("");
    let idx_list = hint.find("dm list");
    let idx_new = hint.find("create a new draft");
    assert!(
        idx_list.is_some()
            && idx_new.is_some()
            && idx_list < idx_new
            && hint.contains("declined")
            && hint.contains(&expected_a_prefix)
            && !hint.contains(pass_secret),
        "expired sent-draft NOT_FOUND hint must suggest dm list (noting declines) before a new draft with all safe caller global flags: {expired_v}"
    );

    let _ = stop_tx.send(());
    while srv_tasks.join_next().await.is_some() {}
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}
