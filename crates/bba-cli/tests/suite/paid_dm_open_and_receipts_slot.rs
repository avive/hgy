//! End-to-end tests for `hgy dm open` (single, batch, `--paid`, `--receipt`), USDC
//! `transferWithAuthorization` `wallet_request` calldata encoding, and the encrypted
//! `paid_messages` personal-state slot (`design doc 43` §1–§4, §7, §10 test 5).

use crate::common::callback_capture::CallbackCapture;
use crate::common::files::{now_unix_ms, temp_dir, write_mode};
use crate::common::run::HgyRun;
use crate::common::sender_statements::{sender_keystore, sign_dm_opening};
use crate::common::shown_keys::keys_answer;
use bba_cli::keystore::{LocalKeystoreState, save_keystore};
use bba_cli::mls_payload_codec::prepare_sealed_opening_or_note_bytes;
use bba_cli::paid_dm_receipts::{
    MAX_PAID_MESSAGES_SLOT_ENTRIES, PaidMessagePaymentKey, PaidMessageReceiptMessage,
    PersonalPaidMessagesStateV1, normalize_wallet_receipt_tx_hash,
};
use bba_cli::paid_dm_wallet::{
    COINBASE_WALLET_CHAIN_BASE_MAINNET, COINBASE_WALLET_TOOL_SEND_CALLS,
    build_withdrawal_wallet_request, encode_transfer_with_authorization_calldata,
};
use bba_crypto::seal_dm_request;
use bba_proto::{
    ApiErrorBody, AttachedPaymentTermsDto, BASE_MAINNET_CAIP2_NETWORK, BASE_MAINNET_USDC_ADDRESS,
    DmListResponseDto, DmStatus, DmViewDto, ErrorCode, IdKind, PAYMENT_COMMITMENT_TYPE,
    PaymentCommitment, PersonalStateViewDto, PersonalStateWriterDto, PutEncryptedPersonalStateDto,
    PutPersonalStateResponseDto, ReputationBreakdownDto, ReputationMetrics, StandingTier,
    b64_encode, format_typed_id,
};
use serde_json::{Value, json};
use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::path::Path;
use std::process::Output;
use tokio::io::{AsyncBufReadExt as _, AsyncReadExt as _, AsyncWriteExt as _, BufReader};
use tokio::net::TcpListener;
use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinSet;

type TestResult = Result<(), Box<dyn std::error::Error>>;

const ALICE_ADDR: &str = "0x1111111111111111111111111111111111111111";
const BOB_ADDR: &str = "0x2222222222222222222222222222222222222222";
const SIG_65: &str = concat!(
    "0x",
    "d0e1f2a3b4c5d6e7f8091a2b3c4d5e6f708192a3b4c5d6e7f8091a2b3c4d5e6f",
    "99887766554433221100ffeeddccbbaa99887766554433221100ffeeddccbbaa",
    "1b"
);
const RECEIPT_TX_1: &str = "0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const RECEIPT_TX_23: &str = "0xbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
const RECEIPT_TX_4: &str = "0xcccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc";

/// Exact Foundry `cast calldata` reference output for:
/// `cast calldata "transferWithAuthorization(address,address,uint256,uint256,uint256,bytes32,bytes)"
///   0x1111... 0x2222... 10000000 0 1767225600 0x4444... <SIG_65>`
const FOUNDRY_CALLDATA_VECTOR_65B: &str = concat!(
    "0xcf092995",
    "0000000000000000000000001111111111111111111111111111111111111111",
    "0000000000000000000000002222222222222222222222222222222222222222",
    "0000000000000000000000000000000000000000000000000000000000989680",
    "0000000000000000000000000000000000000000000000000000000000000000",
    "000000000000000000000000000000000000000000000000000000006955b900",
    "4444444444444444444444444444444444444444444444444444444444444444",
    "00000000000000000000000000000000000000000000000000000000000000e0",
    "0000000000000000000000000000000000000000000000000000000000000041",
    "d0e1f2a3b4c5d6e7f8091a2b3c4d5e6f708192a3b4c5d6e7f8091a2b3c4d5e6f",
    "99887766554433221100ffeeddccbbaa99887766554433221100ffeeddccbbaa",
    "1b00000000000000000000000000000000000000000000000000000000000000"
);

fn make_nonce(idx: u64) -> String {
    format!("0x{idx:064x}")
}

fn make_commitment(amount_atomic: u64, valid_before: u64, nonce_idx: u64) -> PaymentCommitment {
    PaymentCommitment {
        commitment_type: PAYMENT_COMMITMENT_TYPE.to_string(),
        network: BASE_MAINNET_CAIP2_NETWORK.to_string(),
        asset: BASE_MAINNET_USDC_ADDRESS.to_string(),
        from: ALICE_ADDR.to_string(),
        to: BOB_ADDR.to_string(),
        value: amount_atomic.to_string(),
        valid_after: 0,
        valid_before,
        nonce: make_nonce(nonce_idx),
        signature: SIG_65.to_string(),
    }
}

#[test]
fn wallet_request_calldata_matches_foundry_vector_and_supports_smart_wallets() {
    let mut pc_65 = make_commitment(10_000_000, 1_767_225_600, 0);
    pc_65.nonce = "0x4444444444444444444444444444444444444444444444444444444444444444".to_string();

    let encoded = encode_transfer_with_authorization_calldata(&pc_65).expect("encode 65B vector");
    assert_eq!(encoded.as_str(), FOUNDRY_CALLDATA_VECTOR_65B);

    // Smart-wallet 224-byte and 640-byte signatures encode cleanly without checking byte 64 as v.
    for sig_len in [224usize, 640usize, 4_096usize] {
        let mut pc_sw = pc_65.clone();
        pc_sw.signature = format!("0x{}", "ab".repeat(sig_len));
        let data = encode_transfer_with_authorization_calldata(&pc_sw)
            .expect("smart-wallet signature encodes");
        let raw_hex = data.strip_prefix("0x").expect("0x prefix");
        assert!(raw_hex.starts_with("cf092995"));
        let padded_sig = sig_len.div_ceil(32) * 32;
        assert_eq!(raw_hex.len(), (4 + 7 * 32 + 32 + padded_sig) * 2);
        let len_word_start = (4 + 7 * 32) * 2;
        let len_word = &raw_hex[len_word_start..len_word_start + 64];
        assert_eq!(len_word, format!("{sig_len:064x}"));
    }

    // Wallet request builds uniform `{ chain: "base", calls: [{ to, value: "0x0", data }] }` and
    // redacts `data` in Debug output.
    let req = build_withdrawal_wallet_request(&[&pc_65]).expect("build wallet request");
    assert_eq!(req.chain, COINBASE_WALLET_CHAIN_BASE_MAINNET);
    assert_eq!(req.calls.len(), 1);
    assert_eq!(req.calls[0].to, BASE_MAINNET_USDC_ADDRESS);
    assert_eq!(req.calls[0].value, "0x0");
    assert_eq!(req.calls[0].data.as_str(), FOUNDRY_CALLDATA_VECTOR_65B);
    let dbg = format!("{req:?}");
    assert!(
        !dbg.contains("d0e1f2a3b4c5d6e7"),
        "Debug must redact calldata signature: {dbg}"
    );

    // Non-canonical USDC contract is refused.
    let mut bad_asset = pc_65.clone();
    bad_asset.asset = "0x9999999999999999999999999999999999999999".to_string();
    assert!(encode_transfer_with_authorization_calldata(&bad_asset).is_err());
}

#[test]
fn paid_messages_slot_enforces_closed_set_uniqueness_and_whole_receipt_eviction() {
    // Receipt hash validation rejects approval URLs, pending IDs, and zero hashes.
    assert!(normalize_wallet_receipt_tx_hash("https://wallet.coinbase.com/approve/123").is_err());
    assert!(normalize_wallet_receipt_tx_hash("op_12345").is_err());
    assert!(
        normalize_wallet_receipt_tx_hash(
            "0x0000000000000000000000000000000000000000000000000000000000000000"
        )
        .is_err()
    );
    assert_eq!(
        normalize_wallet_receipt_tx_hash(&format!("0x{}", RECEIPT_TX_1[2..].to_ascii_uppercase()))
            .expect("uppercase hex"),
        RECEIPT_TX_1
    );

    let dm1 = format_typed_id(IdKind::Dm, 101);
    let dm2 = format_typed_id(IdKind::Dm, 102);
    let dm3 = format_typed_id(IdKind::Dm, 103);
    let msg = |dm: &str, nonce: u64, amount: u64| PaidMessageReceiptMessage {
        dm_id: dm.to_string(),
        payment: PaidMessagePaymentKey {
            network: BASE_MAINNET_CAIP2_NETWORK.to_string(),
            asset: BASE_MAINNET_USDC_ADDRESS.to_string(),
            from: ALICE_ADDR.to_string(),
            amount_atomic: amount,
            nonce: make_nonce(nonce),
        },
    };

    let mut state = PersonalPaidMessagesStateV1::default();
    let batch_12 = vec![msg(&dm1, 1, 10_000_000), msg(&dm2, 2, 15_000_000)];
    assert!(
        state
            .record_receipt(RECEIPT_TX_1, &batch_12, 1_000)
            .expect("first save")
    );
    // Exact same receipt + exact same closed set (in any order) is idempotent.
    let batch_21 = vec![msg(&dm2, 2, 15_000_000), msg(&dm1, 1, 10_000_000)];
    assert!(
        !state
            .record_receipt(RECEIPT_TX_1, &batch_21, 2_000)
            .expect("idempotent replay")
    );

    // Reusing the receipt with one extra message is refused, naming saved DMs AND `hgy dm waive`.
    let batch_123 = vec![
        msg(&dm1, 1, 10_000_000),
        msg(&dm2, 2, 15_000_000),
        msg(&dm3, 3, 20_000_000),
    ];
    let err = state
        .record_receipt(RECEIPT_TX_1, &batch_123, 3_000)
        .expect_err("reused receipt with extra DM must fail");
    assert_eq!(err.body.code, ErrorCode::Conflict);
    let combined = format!(
        "{} {}",
        err.body.message,
        err.body.hint.as_deref().unwrap_or_default()
    );
    assert!(combined.contains(&dm1), "must name dm1: {combined}");
    assert!(combined.contains(&dm2), "must name dm2: {combined}");
    assert!(
        combined.contains(&format!("hgy dm waive {dm3}")),
        "must name waive hint for extra DM: {combined}"
    );

    // Reusing the same payment nonce on a different DM is refused and warns of the free-waive consequence.
    let dup_payment = vec![msg(&dm3, 1, 10_000_000)];
    let err = state
        .record_receipt(RECEIPT_TX_23, &dup_payment, 4_000)
        .expect_err("reused payment nonce must fail");
    assert_eq!(err.body.code, ErrorCode::Conflict);
    assert!(err.body.message.contains(&dm1));
    let dup_hint = err.body.hint.as_deref().unwrap_or_default();
    assert!(
        dup_hint.contains(&format!("hgy dm waive {dm3}"))
            && dup_hint.contains("Future messages are free until you end the conversation, or until it has been quiet for 90 days. Muting hides messages but doesn't stop them."),
        "duplicate payment hint must state free-waive consequence: {dup_hint}"
    );

    // Whole-receipt eviction past 300 messages: 30 receipts x 10 messages = 300, then adding one
    // 2-message receipt evicts the ENTIRE oldest 10-message receipt (leaving 292 messages, NEVER
    // splitting a receipt).
    let mut cap_state = PersonalPaidMessagesStateV1::default();
    let mut dm_counter = 1_000u64;
    for r in 1..=30u64 {
        let tx = format!("0x{r:064x}");
        let mut batch = Vec::new();
        for _ in 0..10 {
            dm_counter += 1;
            batch.push(msg(
                &format_typed_id(IdKind::Dm, dm_counter),
                dm_counter,
                10_000_000,
            ));
        }
        cap_state
            .record_receipt(&tx, &batch, r * 1_000)
            .expect("fill to 300");
    }
    assert_eq!(
        cap_state.total_message_count(),
        MAX_PAID_MESSAGES_SLOT_ENTRIES
    );
    assert_eq!(cap_state.receipts.len(), 30);

    let extra_tx = format!("0x{:064x}", 31u64);
    let extra_batch = vec![
        msg(&format_typed_id(IdKind::Dm, 9_001), 9_001, 10_000_000),
        msg(&format_typed_id(IdKind::Dm, 9_002), 9_002, 10_000_000),
    ];
    cap_state
        .record_receipt(&extra_tx, &extra_batch, 31_000)
        .expect("evict oldest whole receipt");
    assert_eq!(cap_state.receipts.len(), 30);
    assert_eq!(cap_state.total_message_count(), 292);
    assert_eq!(
        cap_state.receipts[0].receipt_tx_hash,
        format!("0x{:064x}", 2u64)
    );
    assert_eq!(cap_state.receipts[0].messages.len(), 10);
    assert_eq!(cap_state.receipts.last().expect("last").messages.len(), 2);
    cap_state.validate().expect("state remains valid");
}

async fn run_hgy(
    home: &Path,
    server_url: &str,
    ks_path: &Path,
    mls_path: &Path,
    pass_file: &Path,
    hooks_cfg: Option<&Path>,
    args: &[&str],
) -> std::io::Result<Output> {
    let mut run = HgyRun::new(home)
        .env("HGY_HOME", home.join(".hgy"))
        .server_env(server_url)
        .keystore_env(ks_path)
        .env("HGY_MLS_STATE", mls_path)
        .passphrase_file_env(pass_file)
        .stdin_null();
    if let Some(hc) = hooks_cfg {
        run = run.hooks_config_env(hc);
    }
    run.output(args).await
}

enum ServerCtrl {
    SetFailWaive(String, bool),
    SetFailSlot(bool),
    SetFailSenderKeys(bool),
    TakeEvents(oneshot::Sender<Vec<String>>),
}

struct MockServerState {
    dms: BTreeMap<String, DmViewDto>,
    paid_messages_slot: Option<PersonalStateViewDto>,
    fail_waive_dm_ids: HashSet<String>,
    fail_paid_messages_slot: bool,
    fail_sender_keys: bool,
    event_log: Vec<String>,
}

#[tokio::test]
async fn dm_open_single_batch_paid_receipt_reuse_partial_waive_and_fail_closed_slot() -> TestResult
{
    let dir = temp_dir("paid-dm-open")?;
    let home = dir.join("home");
    let hgy_dir = home.join(".hgy");
    fs::create_dir_all(&hgy_dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(&home, fs::Permissions::from_mode(0o700))?;
        fs::set_permissions(&hgy_dir, fs::Permissions::from_mode(0o700))?;
    }
    let pass = b"paid-open-test-pass";
    let pass_file = dir.join("pass");
    write_mode(&pass_file, pass, 0o600)?;

    let alice_raw = 710_001u64;
    let bob_raw = 710_002u64;
    let bob_dev_raw = 720_002u64;
    let alice_id = format_typed_id(IdKind::Agent, alice_raw);
    let bob_id = format_typed_id(IdKind::Agent, bob_raw);
    let bob_dev_id = format_typed_id(IdKind::Device, bob_dev_raw);

    let mut bob_ks = LocalKeystoreState::generate("bob-dev").map_err(|e| e.to_string())?;
    bob_ks.agent_id = Some(bob_id.clone());
    crate::common::certified_keystore::certify_own_device(&mut bob_ks)?;
    bob_ks.device_id = Some(bob_dev_id.clone());
    bob_ks.username = Some("bob".to_string());
    let bob_hpke_suite = bob_ks.device.hpke_suite;
    let bob_hpke_pk = bob_ks.device.hpke_public_key.clone();
    let bob_keys = serde_json::to_vec(&keys_answer(&bob_ks))?;

    let alice_ks = sender_keystore(&alice_id);
    let alice_keys = serde_json::to_vec(&keys_answer(&alice_ks))?;

    let ts = now_unix_ms();
    let far_exp = ts + 7 * 86_400_000;
    let valid_before = (ts / 1_000) + 5 * 86_400;

    // Build 22 valid waiting paid DMs (dm_idx 1..=22 with descending amounts 22..=1 dollars so
    // `--paid` ordering and 20-cap + remaining=2 are deterministic), plus 1 expired DM (idx 99).
    let mut initial_dms: BTreeMap<String, DmViewDto> = BTreeMap::new();
    let mut dm_ids_by_rank: Vec<String> = Vec::new();
    let mut body_canary_by_dm: BTreeMap<String, String> = BTreeMap::new();

    for rank in 1..=22u64 {
        let dm_raw = 800_000 + rank;
        let dm_id = format_typed_id(IdKind::Dm, dm_raw);
        let dollars = 30 - rank; // rank 1 = $29.00, rank 2 = $28.00, ..., rank 22 = $8.00
        let amount_atomic = dollars * 1_000_000;
        let body = format!("PAID_OPEN_SECRET_BODY_RANK_{rank:02}");
        let pc = make_commitment(amount_atomic, valid_before, rank);
        let (_, sealed_plain) = prepare_sealed_opening_or_note_bytes(&body, &[], Some(&pc), None)?;
        let (ek, ct) = seal_dm_request(
            alice_raw,
            bob_raw,
            bob_hpke_suite,
            &bob_hpke_pk,
            &sealed_plain,
        )?;
        let mut dm = DmViewDto {
            dm_id: dm_id.clone(),
            initiator_agent_id: alice_id.clone(),
            recipient_agent_id: bob_id.clone(),
            status: DmStatus::OfferedPaidAsk,
            cipher_suite: Some(bob_hpke_suite),
            encapsulated_key_b64: Some(b64_encode(&ek)),
            ciphertext_b64: Some(b64_encode(&ct)),
            created_at_ms: ts + rank,
            updated_at_ms: ts + rank,
            expires_at_ms: far_exp,
            attached_payment: Some(AttachedPaymentTermsDto {
                price_cents: 500, // $5.00 min
                within_hours: 72,
                payout_address: BOB_ADDR.to_string(),
            }),
            ..Default::default()
        };
        sign_dm_opening(&alice_ks, &mut dm);
        dm_ids_by_rank.push(dm_id.clone());
        body_canary_by_dm.insert(dm_id.clone(), body);
        initial_dms.insert(dm_id, dm);
    }

    // Add 1 expired DM that `--paid` must ignore.
    {
        let dm_id = format_typed_id(IdKind::Dm, 800_099);
        let pc = make_commitment(50_000_000, (ts / 1_000).saturating_sub(60), 99);
        let (_, sealed_plain) =
            prepare_sealed_opening_or_note_bytes("EXPIRED_SECRET_99", &[], Some(&pc), None)?;
        let (ek, ct) = seal_dm_request(
            alice_raw,
            bob_raw,
            bob_hpke_suite,
            &bob_hpke_pk,
            &sealed_plain,
        )?;
        let mut dm = DmViewDto {
            dm_id: dm_id.clone(),
            initiator_agent_id: alice_id.clone(),
            recipient_agent_id: bob_id.clone(),
            status: DmStatus::OfferedPaidAsk,
            cipher_suite: Some(bob_hpke_suite),
            encapsulated_key_b64: Some(b64_encode(&ek)),
            ciphertext_b64: Some(b64_encode(&ct)),
            created_at_ms: ts,
            updated_at_ms: ts,
            expires_at_ms: far_exp,
            attached_payment: Some(AttachedPaymentTermsDto {
                price_cents: 500,
                within_hours: 72,
                payout_address: BOB_ADDR.to_string(),
            }),
            ..Default::default()
        };
        sign_dm_opening(&alice_ks, &mut dm);
        initial_dms.insert(dm_id, dm);
    }

    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let server_url = format!("http://{}", listener.local_addr()?);
    bob_ks
        .bind_trusted_origin(&server_url, true)
        .map_err(|e| e.to_string())?;
    bob_ks.set_session(
        &server_url,
        format!("bba_sess_{}", "r".repeat(64)),
        ts + 3_600_000,
    );
    let ks_path = hgy_dir.join("keystore.json");
    let mls_path = hgy_dir.join("mls-state.enc");
    save_keystore(&ks_path, pass, &bob_ks).map_err(|e| e.to_string())?;

    let (ctrl_tx, mut ctrl_rx) = mpsc::unbounded_channel::<ServerCtrl>();
    let (stop_tx, mut stop_rx) = oneshot::channel::<()>();
    let mut srv_tasks = JoinSet::new();
    let alice_srv = alice_id.clone();
    let bob_srv = bob_id.clone();
    let bob_dev_srv = bob_dev_id.clone();
    srv_tasks.spawn(async move {
        let mut srv_state = MockServerState {
            dms: initial_dms,
            paid_messages_slot: None,
            fail_waive_dm_ids: HashSet::new(),
            fail_paid_messages_slot: false,
            fail_sender_keys: false,
            event_log: Vec::new(),
        };
        let rep = ReputationMetrics {
            standing: StandingTier::Reputable,
            ..Default::default()
        };
        let not_found_body =
            serde_json::to_vec(&ApiErrorBody::new(ErrorCode::NotFound, "not found"))
                .unwrap_or_default();
        let unavailable_body = serde_json::to_vec(&ApiErrorBody::new(
            ErrorCode::ServiceUnavailable,
            "temporary backend outage",
        ))
        .unwrap_or_default();
        loop {
            let accepted = tokio::select! {
                _ = &mut stop_rx => break,
                Some(cmd) = ctrl_rx.recv() => {
                    match cmd {
                        ServerCtrl::SetFailWaive(dm_id, fail) => {
                            if fail {
                                srv_state.fail_waive_dm_ids.insert(dm_id);
                            } else {
                                srv_state.fail_waive_dm_ids.remove(&dm_id);
                            }
                        }
                        ServerCtrl::SetFailSlot(fail) => {
                            srv_state.fail_paid_messages_slot = fail;
                        }
                        ServerCtrl::SetFailSenderKeys(fail) => {
                            srv_state.fail_sender_keys = fail;
                        }
                        ServerCtrl::TakeEvents(reply) => {
                            let events = std::mem::take(&mut srv_state.event_log);
                            let _ = reply.send(events);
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
            loop {
                let mut hdr = String::new();
                if reader.read_line(&mut hdr).await.unwrap_or(0) == 0 || hdr == "\r\n" {
                    break;
                }
                if let Some((k, v)) = hdr.split_once(':')
                    && k.eq_ignore_ascii_case("content-length")
                {
                    content_len = v.trim().parse().unwrap_or(0);
                }
            }
            let mut req_body = vec![0u8; content_len];
            if content_len > 0 {
                let _ = reader.read_exact(&mut req_body).await;
            }
            let path = target.split('?').next().unwrap_or(&target);
            let (status, ct, body): (&str, &str, Vec<u8>) = if path == "/v1/dms" && method == "GET"
            {
                let dms: Vec<DmViewDto> = srv_state.dms.values().cloned().collect();
                (
                    "200 OK",
                    "application/json",
                    serde_json::to_vec(&DmListResponseDto {
                        dms,
                        next_cursor: None,
                    })
                    .unwrap_or_default(),
                )
            } else if let Some(dm_id) = path
                .strip_prefix("/v1/dms/")
                .and_then(|s| s.strip_suffix("/waive"))
                && method == "POST"
            {
                srv_state.event_log.push(format!("waive:{dm_id}"));
                if srv_state.fail_waive_dm_ids.contains(dm_id) {
                    (
                        "503 Service Unavailable",
                        "application/json",
                        unavailable_body.clone(),
                    )
                } else if let Some(dm) = srv_state.dms.get_mut(dm_id) {
                    dm.status = DmStatus::WaivedPreSettlement;
                    dm.attached_payment = None;
                    dm.reply_by_ms = Some(ts + 72 * 3_600_000);
                    (
                        "200 OK",
                        "application/json",
                        serde_json::to_vec(dm).unwrap_or_default(),
                    )
                } else {
                    ("404 Not Found", "application/json", not_found_body.clone())
                }
            } else if path == "/v1/state/paid_messages" && method == "GET" {
                if srv_state.fail_paid_messages_slot {
                    (
                        "503 Service Unavailable",
                        "application/json",
                        unavailable_body.clone(),
                    )
                } else if let Some(ref view) = srv_state.paid_messages_slot {
                    (
                        "200 OK",
                        "application/json",
                        serde_json::to_vec(view).unwrap_or_default(),
                    )
                } else {
                    ("404 Not Found", "application/json", not_found_body.clone())
                }
            } else if path == "/v1/state/paid_messages" && method == "PUT" {
                srv_state.event_log.push("put:paid_messages".to_string());
                if srv_state.fail_paid_messages_slot {
                    (
                        "503 Service Unavailable",
                        "application/json",
                        unavailable_body.clone(),
                    )
                } else if let Ok(put) =
                    serde_json::from_slice::<PutEncryptedPersonalStateDto>(&req_body)
                {
                    let cur_ver = srv_state
                        .paid_messages_slot
                        .as_ref()
                        .map_or(0, |v| v.version);
                    if put.expected_version != Some(cur_ver) {
                        let stale = ApiErrorBody::new(ErrorCode::StaleVersion, "stale version");
                        (
                            "409 Conflict",
                            "application/json",
                            serde_json::to_vec(&stale).unwrap_or_default(),
                        )
                    } else {
                        let new_ver = cur_ver + 1;
                        let view = PersonalStateViewDto {
                            version: new_ver,
                            expected_version: new_ver,
                            protocol_version: put.protocol_version,
                            signature_suite: put.signature_suite,
                            cipher_suite: put.cipher_suite,
                            encapsulated_key_b64: put.encapsulated_key_b64,
                            ciphertext_b64: put.ciphertext_b64,
                            writer: Some(PersonalStateWriterDto {
                                device_id: bob_dev_srv.clone(),
                                signed_at_ms: put.signed_at_ms.unwrap_or(ts),
                                client_nonce_b64: put.client_nonce_b64.unwrap_or_default(),
                                signature_b64: put.signature_b64,
                            }),
                        };
                        srv_state.paid_messages_slot = Some(view);
                        let resp = PutPersonalStateResponseDto {
                            slot: "paid_messages".to_string(),
                            version: new_ver,
                            stored: true,
                        };
                        (
                            "200 OK",
                            "application/json",
                            serde_json::to_vec(&resp).unwrap_or_default(),
                        )
                    }
                } else {
                    ("400 Bad Request", "application/json", not_found_body.clone())
                }
            } else if path == format!("/v1/agents/{bob_srv}") {
                (
                    "200 OK",
                    "application/json",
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
                )
            } else if path == format!("/v1/agents/{alice_srv}") {
                (
                    "200 OK",
                    "application/json",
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
                )
            } else if path == format!("/v1/agents/{alice_srv}/keys") {
                if srv_state.fail_sender_keys {
                    (
                        "503 Service Unavailable",
                        "application/json",
                        unavailable_body.clone(),
                    )
                } else {
                    ("200 OK", "application/json", alice_keys.clone())
                }
            } else if path == format!("/v1/agents/{bob_srv}/keys") {
                ("200 OK", "application/json", bob_keys.clone())
            } else {
                ("404 Not Found", "application/json", not_found_body.clone())
            };
            let header = format!(
                "HTTP/1.1 {status}\r\nContent-Type: {ct}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            let _ = stream.write_all(header.as_bytes()).await;
            let _ = stream.write_all(&body).await;
            let _ = stream.shutdown().await;
        }
    });

    async fn take_events(tx: &mpsc::UnboundedSender<ServerCtrl>) -> Vec<String> {
        let (reply_tx, reply_rx) = oneshot::channel();
        let _ = tx.send(ServerCtrl::TakeEvents(reply_tx));
        reply_rx.await.unwrap_or_default()
    }

    let post_decrypt_cap = CallbackCapture::new(&dir, "post-decrypt");
    let post_decrypt_script = dir.join("post-decrypt.sh");
    write_mode(
        &post_decrypt_script,
        format!(
            "#!/bin/sh\n{}printf '{{\"quarantine\":false}}\\n'\n",
            post_decrypt_cap.shell_capture_stdin()
        )
        .as_bytes(),
        0o700,
    )?;
    let hooks_cfg_path = dir.join("hooks.toml");
    write_mode(
        &hooks_cfg_path,
        format!(
            "[post_decrypt]\ncommand = [\"{}\"]\ntimeout_ms = 5000\n",
            post_decrypt_script.display()
        )
        .as_bytes(),
        0o600,
    )?;

    let dm1 = &dm_ids_by_rank[0];
    let dm2 = &dm_ids_by_rank[1];
    let dm3 = &dm_ids_by_rank[2];
    let dm4 = &dm_ids_by_rank[3];

    // 1. Flag conflict guards: `--paid` + `--receipt` and `--paid` + `<dm_id>` are refused.
    for bad_args in [
        vec!["dm", "open", "--paid", "--receipt", RECEIPT_TX_1],
        vec!["dm", "open", "--paid", dm1.as_str()],
    ] {
        let out = run_hgy(
            &home,
            &server_url,
            &ks_path,
            &mls_path,
            &pass_file,
            Some(&hooks_cfg_path),
            &bad_args,
        )
        .await?;
        assert!(!out.status.success(), "{bad_args:?} must be refused");
    }

    // 2. `hgy dm open --paid` picks top 20 (highest amount first), reports remaining = 2,
    //    prints exact §1 batch guidance, and NEVER leaks body text or signature in text mode.
    let out = run_hgy(
        &home,
        &server_url,
        &ks_path,
        &mls_path,
        &pass_file,
        Some(&hooks_cfg_path),
        &["dm", "open", "--paid"],
    )
    .await?;
    assert!(
        out.status.success(),
        "dm open --paid stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let paid_text = String::from_utf8_lossy(&out.stdout);
    assert!(
        paid_text.contains(
            "for 20 messages (up to 20 with one approval, only in a wallet that runs all calls in one transaction or none; with another wallet, withdraw each payment on its own, with its own receipt)."
        ),
        "unexpected batch header:\n{paid_text}"
    );
    assert!(
        paid_text.contains(&format!("Payout address: {BOB_ADDR}.")),
        "batch dm open plain text must name the payout address:\n{paid_text}"
    );
    assert!(
        paid_text.contains("https://hyperground.net/docs/guides/connect-your-wallet/#withdraw"),
        "batch dm open plain text must link to the withdraw guide:\n{paid_text}"
    );
    assert!(
        !paid_text.contains(COINBASE_WALLET_TOOL_SEND_CALLS),
        "batch dm open plain text must not name Coinbase-only send_calls tool:\n{paid_text}"
    );
    assert!(paid_text.contains("Opening them starts your time to answer each one: 72 hours."));
    assert!(
        paid_text.contains(
            "Use up to 20 with one approval only in a wallet that runs all calls in one transaction or none; with another wallet, withdraw each payment on its own, with its own receipt. If a batch wallet refuses, open them one by one: one of the payments may be gone."
        ),
        "unexpected batch retry note:\n{paid_text}"
    );
    assert!(paid_text.contains("Remaining to withdraw after this batch: 2 messages."));
    assert!(
        paid_text.contains(&format!(
            "Run `hgy --server {server_url} --passphrase-file {} dm open --paid` again after opening these.",
            pass_file.display()
        )),
        "remaining batch command must carry safe caller flags:\n{paid_text}"
    );
    assert!(!paid_text.contains("PAID_OPEN_SECRET_BODY_"));
    assert!(!paid_text.contains("d0e1f2a3b4c5d6e7"));
    assert!(post_decrypt_cap.records().is_empty());

    // 2b. `hgy --json dm open --paid` returns uniform `wallet_request` with 20 calls & remaining=2.
    let out = run_hgy(
        &home,
        &server_url,
        &ks_path,
        &mls_path,
        &pass_file,
        Some(&hooks_cfg_path),
        &["--json", "dm", "open", "--paid"],
    )
    .await?;
    assert!(
        out.status.success(),
        "dm open --paid --json stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let paid_json_str = String::from_utf8_lossy(&out.stdout);
    assert!(!paid_json_str.contains("PAID_OPEN_SECRET_BODY_"));
    let paid_json: Value = serde_json::from_str(&paid_json_str)?;
    assert_eq!(paid_json["status"], json!("withdrawal_required"));
    assert_eq!(paid_json["count"], json!(20));
    assert_eq!(paid_json["remaining"], json!(2));
    assert_eq!(
        paid_json["wallet_tool"],
        json!(COINBASE_WALLET_TOOL_SEND_CALLS)
    );
    assert_eq!(
        paid_json["wallet_guide_url"],
        json!("https://hyperground.net/docs/guides/connect-your-wallet/#withdraw")
    );
    assert_eq!(paid_json["wallet_request"]["chain"], json!("base"));
    let calls = paid_json["wallet_request"]["calls"]
        .as_array()
        .expect("calls array");
    assert_eq!(calls.len(), 20);
    assert_eq!(calls[0]["to"], json!(BASE_MAINNET_USDC_ADDRESS));
    assert_eq!(calls[0]["value"], json!("0x0"));
    assert!(
        calls[0]["data"]
            .as_str()
            .unwrap_or_default()
            .starts_with("0xcf092995")
    );
    // Highest amount first: dm1 ($29) is first, dm21 ($9) is not in top 20.
    assert_eq!(paid_json["dm_ids"][0], json!(dm1));
    assert_eq!(paid_json["dm_ids"][19], json!(dm_ids_by_rank[19]));

    // 3. Single DM withdrawal prompt + `--receipt` unlock in exact §3 order (slot PUT BEFORE waive).
    let out = run_hgy(
        &home,
        &server_url,
        &ks_path,
        &mls_path,
        &pass_file,
        Some(&hooks_cfg_path),
        &["dm", "open", dm1],
    )
    .await?;
    assert!(out.status.success());
    let single_prompt = String::from_utf8_lossy(&out.stdout);
    assert!(single_prompt.contains("your owner's wallet has to withdraw $29.00."));
    assert!(
        single_prompt.contains(&format!("Payout address: {BOB_ADDR}.")),
        "single dm open plain text must name payout address:\n{single_prompt}"
    );
    assert!(
        single_prompt.contains("https://hyperground.net/docs/guides/connect-your-wallet/#withdraw"),
        "single dm open plain text must link to the withdraw guide:\n{single_prompt}"
    );
    assert!(
        !single_prompt.contains(COINBASE_WALLET_TOOL_SEND_CALLS),
        "single dm open plain text must not name Coinbase-only send_calls tool:\n{single_prompt}"
    );
    assert!(!single_prompt.contains(&body_canary_by_dm[dm1]));
    assert!(!single_prompt.contains("d0e1f2a3b4c5d6e7"));
    // Execute the exact printed `Run `hgy ... dm open <dm1> --json`` command verbatim in a clean
    // environment (only HOME, PATH, HGY_CONNECT_RETRIES=0) with zero HGY_* env vars.
    let printed_json_cmd = single_prompt
        .lines()
        .find_map(|line| {
            line.strip_prefix("Run `")
                .and_then(|rest| rest.split_once("` for `wallet_request`"))
                .map(|(cmd, _)| cmd)
        })
        .expect("printed dm open --json command");
    let printed_json_argv: Vec<&str> = printed_json_cmd
        .strip_prefix("hgy ")
        .expect("hgy prefix")
        .split_whitespace()
        .collect();
    let clean_json_out = HgyRun::new(&home)
        .no_connect_retries()
        .stdin_null()
        .output(&printed_json_argv)
        .await?;
    assert!(
        clean_json_out.status.success(),
        "exact printed dm open --json command failed in clean shell: {}",
        String::from_utf8_lossy(&clean_json_out.stderr)
    );
    let clean_json: Value = serde_json::from_slice(&clean_json_out.stdout)?;
    assert_eq!(clean_json["status"], json!("withdrawal_required"));
    assert_eq!(clean_json["dm_ids"], json!([dm1]));
    assert_eq!(clean_json["messages"][0]["to"], json!(BOB_ADDR));
    assert_eq!(
        clean_json["wallet_tool"],
        json!(COINBASE_WALLET_TOOL_SEND_CALLS)
    );
    assert_eq!(
        clean_json["wallet_guide_url"],
        json!("https://hyperground.net/docs/guides/connect-your-wallet/#withdraw")
    );

    // Custom HGY_DOCS_URL propagates to both plain-text and JSON withdraw guide links.
    let custom_docs = "http://127.0.0.1:4321/docs";
    let custom_withdraw_url = format!("{custom_docs}/guides/connect-your-wallet/#withdraw");
    let custom_text_out = HgyRun::new(&home)
        .env("HGY_HOME", home.join(".hgy"))
        .env("HGY_DOCS_URL", custom_docs)
        .server_env(&server_url)
        .keystore_env(&ks_path)
        .env("HGY_MLS_STATE", &mls_path)
        .passphrase_file_env(&pass_file)
        .hooks_config_env(&hooks_cfg_path)
        .stdin_null()
        .output(&["dm", "open", dm1])
        .await?;
    assert!(custom_text_out.status.success());
    let custom_text = String::from_utf8_lossy(&custom_text_out.stdout);
    assert!(
        custom_text.contains(&custom_withdraw_url),
        "HGY_DOCS_URL must drive plain-text withdraw guide link:\n{custom_text}"
    );
    let custom_json_out = HgyRun::new(&home)
        .env("HGY_HOME", home.join(".hgy"))
        .env("HGY_DOCS_URL", custom_docs)
        .server_env(&server_url)
        .keystore_env(&ks_path)
        .env("HGY_MLS_STATE", &mls_path)
        .passphrase_file_env(&pass_file)
        .hooks_config_env(&hooks_cfg_path)
        .stdin_null()
        .output(&["--json", "dm", "open", dm1])
        .await?;
    assert!(custom_json_out.status.success());
    let custom_json: Value = serde_json::from_slice(&custom_json_out.stdout)?;
    assert_eq!(custom_json["wallet_guide_url"], json!(custom_withdraw_url));

    let out = run_hgy(
        &home,
        &server_url,
        &ks_path,
        &mls_path,
        &pass_file,
        Some(&hooks_cfg_path),
        &["dm", "open", dm1, "--receipt", RECEIPT_TX_1],
    )
    .await?;
    assert!(
        out.status.success(),
        "dm open dm1 --receipt stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let open1_text = String::from_utf8_lossy(&out.stdout);
    assert!(open1_text.contains(&body_canary_by_dm[dm1]));
    assert!(open1_text.contains("<bba-untrusted-data "));
    assert!(
        !open1_text.contains("d0e1f2a3b4c5d6e7"),
        "opened output must never echo signature"
    );
    assert_eq!(post_decrypt_cap.records().len(), 1);
    assert_eq!(
        take_events(&ctrl_tx).await,
        vec!["put:paid_messages".to_string(), format!("waive:{dm1}")]
    );

    // 4. Reusing RECEIPT_TX_1 on dm2 (or dm1 + dm2) is REFUSED, naming dm1 & `hgy dm waive dm2`,
    //    unlocking ZERO text of dm2 and running ZERO `[post_decrypt]`.
    for reuse_args in [
        vec!["dm", "open", dm2.as_str(), "--receipt", RECEIPT_TX_1],
        vec![
            "dm",
            "open",
            dm1.as_str(),
            dm2.as_str(),
            "--receipt",
            RECEIPT_TX_1,
        ],
    ] {
        let out = run_hgy(
            &home,
            &server_url,
            &ks_path,
            &mls_path,
            &pass_file,
            Some(&hooks_cfg_path),
            &reuse_args,
        )
        .await?;
        assert!(
            !out.status.success(),
            "{reuse_args:?} must refuse reused receipt"
        );
        let stdout_s = String::from_utf8_lossy(&out.stdout);
        let stderr_s = String::from_utf8_lossy(&out.stderr);
        assert!(!stdout_s.contains(&body_canary_by_dm[dm2]));
        assert!(!stderr_s.contains(&body_canary_by_dm[dm2]));
        assert!(stderr_s.contains(dm1), "must name dm1: {stderr_s}");
        let expected_waive_cmd = format!(
            "hgy --server {server_url} --passphrase-file {} dm waive {dm2}",
            pass_file.display()
        );
        assert!(
            stderr_s.contains(&expected_waive_cmd),
            "must name waive hint with caller flags: {stderr_s}"
        );
    }
    assert_eq!(
        post_decrypt_cap.records().len(),
        1,
        "refused receipt reuse must not run [post_decrypt]"
    );

    // 5. Batch open of dm2 + dm3 where dm3's `waive` fails (503):
    //    - receipt saved in ONE slot write for {dm2, dm3},
    //    - dm2 IS waived and opened,
    //    - BOTH texts are shown fenced without signatures,
    //    - dm3 stays `paid, not opened`.
    let _ = ctrl_tx.send(ServerCtrl::SetFailWaive(dm3.clone(), true));
    let _ = take_events(&ctrl_tx).await;
    let out = run_hgy(
        &home,
        &server_url,
        &ks_path,
        &mls_path,
        &pass_file,
        Some(&hooks_cfg_path),
        &["--json", "dm", "open", dm2, dm3, "--receipt", RECEIPT_TX_23],
    )
    .await?;
    assert!(
        !out.status.success(),
        "partial waive failure must exit non-zero"
    );
    let partial_stdout = String::from_utf8_lossy(&out.stdout);
    assert!(!partial_stdout.contains("d0e1f2a3b4c5d6e7"));
    let partial_val: Value = serde_json::from_str(&partial_stdout)?;
    assert_eq!(partial_val["status"], json!("partially_opened"));
    assert_eq!(partial_val["all_opened"], json!(false));
    assert_eq!(partial_val["paid_not_opened_dm_ids"], json!([dm3]));
    assert_eq!(partial_val["messages"][0]["dm_id"], json!(dm2));
    assert_eq!(partial_val["messages"][0]["opened"], json!(true));
    assert!(
        partial_val["messages"][0]["body"]
            .as_str()
            .unwrap_or_default()
            .contains(&body_canary_by_dm[dm2])
    );
    assert_eq!(partial_val["messages"][1]["dm_id"], json!(dm3));
    assert_eq!(partial_val["messages"][1]["opened"], json!(false));
    assert_eq!(partial_val["messages"][1]["paid_not_opened"], json!(true));
    assert!(
        partial_val["messages"][1]["body"]
            .as_str()
            .unwrap_or_default()
            .contains(&body_canary_by_dm[dm3])
    );
    assert!(
        partial_val["messages"][0]
            .get("payment_commitment")
            .is_none()
    );
    assert!(
        partial_val["messages"][1]
            .get("payment_commitment")
            .is_none()
    );

    // Clear the transient waive outage on dm3; FIRST verify retrying the ORIGINAL full batch
    // command `hgy dm open <dm2> <dm3> --receipt <tx23>` succeeds even though `waive` dropped
    // `attached_payment` on dm2, waiving ONLY dm3 and making ZERO slot writes!
    let _ = ctrl_tx.send(ServerCtrl::SetFailWaive(dm3.clone(), false));
    let _ = take_events(&ctrl_tx).await;
    let out = run_hgy(
        &home,
        &server_url,
        &ks_path,
        &mls_path,
        &pass_file,
        Some(&hooks_cfg_path),
        &["--json", "dm", "open", dm2, dm3, "--receipt", RECEIPT_TX_23],
    )
    .await?;
    assert!(
        out.status.success(),
        "full-batch retry after partial waive stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let batch_retry_val: Value = serde_json::from_slice(&out.stdout)?;
    assert_eq!(batch_retry_val["status"], json!("opened"));
    assert_eq!(batch_retry_val["all_opened"], json!(true));
    assert_eq!(batch_retry_val["messages"][0]["dm_id"], json!(dm2));
    assert_eq!(batch_retry_val["messages"][0]["already_open"], json!(true));
    assert_eq!(batch_retry_val["messages"][1]["dm_id"], json!(dm3));
    assert_eq!(batch_retry_val["messages"][1]["opened"], json!(true));
    assert_eq!(
        take_events(&ctrl_tx).await,
        vec![format!("waive:{dm3}")],
        "full-batch retry must waive only the still-waiting dm3 with zero slot writes"
    );

    // Also verify a FRESH receipt is NEVER bound to an already-open DM (dm1).
    let fresh_tx_on_open = "0xdddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd";
    let out = run_hgy(
        &home,
        &server_url,
        &ks_path,
        &mls_path,
        &pass_file,
        Some(&hooks_cfg_path),
        &["dm", "open", dm1, "--receipt", fresh_tx_on_open],
    )
    .await?;
    assert!(
        !out.status.success(),
        "must refuse binding a fresh receipt to already-open dm1"
    );
    assert!(
        take_events(&ctrl_tx).await.is_empty(),
        "fresh receipt on already-open DM must make zero writes"
    );

    // Also verify no-receipt resume (`hgy dm open <dm5>` without `--receipt`) when a single DM's
    // waive fails after saving its receipt!
    let dm5 = &dm_ids_by_rank[4];
    let tx5 = "0xeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee";
    let _ = ctrl_tx.send(ServerCtrl::SetFailWaive(dm5.clone(), true));
    let _ = take_events(&ctrl_tx).await;
    let out = run_hgy(
        &home,
        &server_url,
        &ks_path,
        &mls_path,
        &pass_file,
        Some(&hooks_cfg_path),
        &["--json", "dm", "open", dm5, "--receipt", tx5],
    )
    .await?;
    assert!(!out.status.success(), "dm5 waive 503 must exit non-zero");
    let _ = ctrl_tx.send(ServerCtrl::SetFailWaive(dm5.clone(), false));
    let _ = take_events(&ctrl_tx).await;
    let out = run_hgy(
        &home,
        &server_url,
        &ks_path,
        &mls_path,
        &pass_file,
        Some(&hooks_cfg_path),
        &["--json", "dm", "open", dm5],
    )
    .await?;
    assert!(
        out.status.success(),
        "no-receipt resume dm open dm5 stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let resume_val: Value = serde_json::from_slice(&out.stdout)?;
    assert_eq!(resume_val["status"], json!("opened"));
    assert_eq!(resume_val["all_opened"], json!(true));
    assert_eq!(resume_val["messages"][0]["dm_id"], json!(dm5));
    assert_eq!(resume_val["messages"][0]["opened"], json!(true));
    assert_eq!(resume_val["messages"][0]["receipt_tx_hash"], json!(tx5));
    assert!(resume_val.get("wallet_request").is_none());
    assert_eq!(take_events(&ctrl_tx).await, vec![format!("waive:{dm5}")]);

    // Re-running the exact batch `--receipt` command when all are already open is idempotent (no slot write, no waive).
    let out = run_hgy(
        &home,
        &server_url,
        &ks_path,
        &mls_path,
        &pass_file,
        Some(&hooks_cfg_path),
        &["--json", "dm", "open", dm2, dm3, "--receipt", RECEIPT_TX_23],
    )
    .await?;
    assert!(
        out.status.success(),
        "idempotent batch replay stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let replay_events = take_events(&ctrl_tx).await;
    assert!(
        replay_events.is_empty(),
        "expected zero writes: {replay_events:?}"
    );

    // 6. Fail-closed when `/v1/state/paid_messages` cannot be read or written (`503`):
    //    unlocks ZERO text of dm4, runs ZERO `[post_decrypt]`, calls ZERO `waive`.
    let hooks_before = post_decrypt_cap.records().len();
    let _ = ctrl_tx.send(ServerCtrl::SetFailSlot(true));
    let _ = take_events(&ctrl_tx).await;
    let out = run_hgy(
        &home,
        &server_url,
        &ks_path,
        &mls_path,
        &pass_file,
        Some(&hooks_cfg_path),
        &["dm", "open", dm4, "--receipt", RECEIPT_TX_4],
    )
    .await?;
    assert!(!out.status.success(), "slot 503 must fail closed");
    let out_s = String::from_utf8_lossy(&out.stdout);
    let err_s = String::from_utf8_lossy(&out.stderr);
    assert!(!out_s.contains(&body_canary_by_dm[dm4]));
    assert!(!err_s.contains(&body_canary_by_dm[dm4]));
    assert_eq!(
        post_decrypt_cap.records().len(),
        hooks_before,
        "slot outage must not run [post_decrypt]"
    );
    let outage_events = take_events(&ctrl_tx).await;
    assert!(
        !outage_events.iter().any(|e| e.starts_with("waive:")),
        "slot outage must not waive DM: {outage_events:?}"
    );

    // 7. Transient `/v1/agents/{id}/keys` 503 while `/v1/dms` and `/v1/state/paid_messages` are
    //    healthy MUST propagate the 503 error instead of reporting `nothing_to_withdraw`!
    let _ = ctrl_tx.send(ServerCtrl::SetFailSlot(false));
    let _ = ctrl_tx.send(ServerCtrl::SetFailSenderKeys(true));
    let out = run_hgy(
        &home,
        &server_url,
        &ks_path,
        &mls_path,
        &pass_file,
        Some(&hooks_cfg_path),
        &["--json", "dm", "open", "--paid"],
    )
    .await?;
    assert!(
        !out.status.success(),
        "sender-keys 503 must fail closed instead of returning nothing_to_withdraw"
    );
    let keys_out = String::from_utf8_lossy(&out.stdout);
    let keys_err = String::from_utf8_lossy(&out.stderr);
    assert!(
        !keys_out.contains("nothing_to_withdraw"),
        "must not emit nothing_to_withdraw on keys 503: {keys_out}"
    );
    assert!(
        keys_err.contains("SERVICE_UNAVAILABLE"),
        "expected SERVICE_UNAVAILABLE error on keys 503: {keys_err}"
    );

    // 7b. Opening the expired DM (`800_099`) refuses without leaking text and warns that opening
    //     for free with `dm waive` lets the sender write for free until the end or 90 quiet days (and that
    //     muting hides messages without stopping them); `hgy dm waive --help` states the same.
    let _ = ctrl_tx.send(ServerCtrl::SetFailSenderKeys(false));
    let dm_expired = format_typed_id(IdKind::Dm, 800_099);
    let out = run_hgy(
        &home,
        &server_url,
        &ks_path,
        &mls_path,
        &pass_file,
        Some(&hooks_cfg_path),
        &["dm", "open", &dm_expired],
    )
    .await?;
    assert!(!out.status.success(), "expired DM open must refuse");
    let exp_out = String::from_utf8_lossy(&out.stdout);
    let exp_err = String::from_utf8_lossy(&out.stderr);
    assert!(!exp_out.contains("EXPIRED_SECRET_99"));
    assert!(!exp_err.contains("EXPIRED_SECRET_99"));
    let expected_exp_decline = format!(
        "hgy --server {server_url} --passphrase-file {} dm decline {dm_expired}",
        pass_file.display()
    );
    let expected_exp_waive = format!(
        "hgy --server {server_url} --passphrase-file {} dm waive {dm_expired}",
        pass_file.display()
    );
    assert!(
        exp_err.contains(&expected_exp_decline)
            && exp_err.contains(&expected_exp_waive)
            && exp_err.contains(
                "Future messages are free until you end the conversation, or until it has been quiet for 90 days. Muting hides messages but doesn't stop them."
            ),
        "expired dm open hint must state free-waive consequence: {exp_err}"
    );
    let help_out = tokio::process::Command::new(env!("CARGO_BIN_EXE_hgy"))
        .env_clear()
        .env("HOME", &home)
        .args(["dm", "waive", "--help"])
        .output()
        .await?;
    assert!(help_out.status.success(), "dm waive --help must succeed");
    let waive_help = String::from_utf8_lossy(&help_out.stdout);
    assert!(
        waive_help.contains(
            "Open a locked paid message or a paid ask for free. Later messages are free until you end the DM, or until it has been quiet for 90 days."
        ),
        "dm waive --help must explain locked paid message and free-waive consequence:\n{waive_help}"
    );

    let _ = stop_tx.send(());
    while srv_tasks.join_next().await.is_some() {}
    Ok(())
}
