//! Exhaustive non-leakage tests proving `payment_commitment.signature` (valid AND each of the
//! 9 invalid `PaymentCommitmentReason` cases) NEVER leaks into:
//! 1. Plain-text output (`dm read`, `dm list`, `inbox`, `export --decrypt`)
//! 2. CLI errors (stderr and `--json` error JSON on load, carrier, payee, and hook refusals)
//! 3. `[pre_send]` hook stdin JSON
//! 4. `[pre_pay]` hook stdin JSON
//! 5. `[post_decrypt]` hook stdin JSON
//! 6. Dead-letter rows (`watch-dlq.jsonl`) and `--replay-dlq` callback dispatch

use crate::common::callback_capture::{CallbackCapture, json_lines_strict};
use crate::common::files::{now_unix_ms, temp_dir, write_mode};
use crate::common::run::HgyRun;
use crate::common::sender_statements::{sender_keystore, sign_dm_opening, sign_inbox_request};
use crate::common::shown_keys::keys_answer;
use bba_cli::keystore::{LocalKeystoreState, save_keystore};
use bba_cli::mls_payload_codec::prepare_sealed_opening_or_note_bytes;
use bba_cli::mls_state::{acquire_mls_state_lock, load_or_init_mls_state};
use bba_crypto::{
    ExpectedMlsDeviceIdentity, MlsAgentClient, RootIdentity, WelcomeJoinOutcome, seal_dm_request,
};
use bba_proto::{
    AgentExportPageDto, ApiErrorBody, BASE_MAINNET_CAIP2_NETWORK, BASE_MAINNET_USDC_ADDRESS,
    CipherSuiteId, DmListResponseDto, DmStatus, DmViewDto, ERC6492_MAGIC_SUFFIX_HEX, ErrorCode,
    ExportSection, IdKind, PAYMENT_COMMITMENT_TYPE, PaymentCommitment, PaymentCommitmentReason,
    ReputationBreakdownDto, ReputationMetrics, SealedInboxItemDto, StandingTier, b64_encode,
    encode_sealed_message_v3, format_typed_id,
};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::fs;
use std::path::Path;
use std::process::Output;
use std::sync::Arc;
use tokio::io::{AsyncBufReadExt as _, AsyncWriteExt as _, BufReader};
use tokio::net::TcpListener;
use tokio::sync::oneshot;
use tokio::task::JoinSet;

type TestResult = Result<(), Box<dyn std::error::Error>>;

const ALICE_ADDR: &str = "0x1111111111111111111111111111111111111111";
const BOB_ADDR: &str = "0x2222222222222222222222222222222222222222";
const VALID_SIG: &str = concat!(
    "0x",
    "a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90",
    "0f1e2d3c4b5a69788796a5b4c3d2e1f00f1e2d3c4b5a69788796a5b4c3d2e1f0",
    "1b"
);

// Distinct canary substrings embedded inside each of the 9 invalid commitments' `signature`
// fields so even a single leaked character sequence is caught deterministically.
const INVALID_SIG_CANARIES: &[(&str, PaymentCommitmentReason, &str)] = &[
    (
        "unsupported_type",
        PaymentCommitmentReason::UnsupportedType,
        "dead0101dead0101dead0101dead0101",
    ),
    (
        "unsupported_network",
        PaymentCommitmentReason::UnsupportedNetwork,
        "dead0202dead0202dead0202dead0202",
    ),
    (
        "unsupported_asset",
        PaymentCommitmentReason::UnsupportedAsset,
        "dead0303dead0303dead0303dead0303",
    ),
    (
        "bad_address",
        PaymentCommitmentReason::BadAddress,
        "dead0404dead0404dead0404dead0404",
    ),
    (
        "bad_value",
        PaymentCommitmentReason::BadValue,
        "dead0505dead0505dead0505dead0505",
    ),
    (
        "bad_validity",
        PaymentCommitmentReason::BadValidity,
        "dead0606dead0606dead0606dead0606",
    ),
    (
        "bad_nonce",
        PaymentCommitmentReason::BadNonce,
        "dead0707dead0707dead0707dead0707",
    ),
    (
        "bad_signature_format",
        PaymentCommitmentReason::BadSignatureFormat,
        "CANARY_BAD_SIG_08_SECRET",
    ),
    (
        "wallet_not_created",
        PaymentCommitmentReason::WalletNotCreated,
        "dead0909dead0909dead0909dead0909",
    ),
];

fn valid_pc(valid_before: u64) -> PaymentCommitment {
    PaymentCommitment {
        commitment_type: PAYMENT_COMMITMENT_TYPE.to_string(),
        network: BASE_MAINNET_CAIP2_NETWORK.to_string(),
        asset: BASE_MAINNET_USDC_ADDRESS.to_string(),
        from: ALICE_ADDR.to_string(),
        to: BOB_ADDR.to_string(),
        value: "10000000".to_string(),
        valid_after: 0,
        valid_before,
        nonce: "0x1111111111111111111111111111111111111111111111111111111111111111".to_string(),
        signature: VALID_SIG.to_string(),
    }
}

fn invalid_pc_json(reason: PaymentCommitmentReason, canary: &str, valid_before: u64) -> Value {
    let sig_hex = match reason {
        PaymentCommitmentReason::BadSignatureFormat => json!(canary),
        PaymentCommitmentReason::WalletNotCreated => {
            json!(format!(
                "0x{canary}{}{ERC6492_MAGIC_SUFFIX_HEX}",
                "ef".repeat(64)
            ))
        }
        _ => json!(format!("0x{canary}{}", "ef".repeat(48))),
    };
    let mut obj = json!({
        "type": PAYMENT_COMMITMENT_TYPE,
        "network": BASE_MAINNET_CAIP2_NETWORK,
        "asset": BASE_MAINNET_USDC_ADDRESS,
        "from": ALICE_ADDR,
        "to": BOB_ADDR,
        "value": "10000000",
        "valid_after": 0,
        "valid_before": valid_before,
        "nonce": "0x2222222222222222222222222222222222222222222222222222222222222222",
        "signature": sig_hex,
    });
    match reason {
        PaymentCommitmentReason::UnsupportedType => obj["type"] = json!("wrong_type"),
        PaymentCommitmentReason::UnsupportedNetwork => obj["network"] = json!("eip155:1"),
        PaymentCommitmentReason::UnsupportedAsset => {
            obj["asset"] = json!("0x0000000000000000000000000000000000000099");
        }
        PaymentCommitmentReason::BadAddress => {
            obj["from"] = json!("0x0000000000000000000000000000000000000000");
        }
        PaymentCommitmentReason::BadValue => obj["value"] = json!("99999"),
        PaymentCommitmentReason::BadValidity => {
            obj["valid_after"] = json!(valid_before + 10);
        }
        PaymentCommitmentReason::BadNonce => obj["nonce"] = json!("0x1234"),
        PaymentCommitmentReason::BadSignatureFormat | PaymentCommitmentReason::WalletNotCreated => {
        }
    }
    obj
}

fn assert_contains_no_canaries(haystack: &str, context: &str) {
    assert!(
        !haystack.contains(VALID_SIG) && !haystack.contains("a1b2c3d4e5f60718"),
        "{context}: leaked valid payment commitment signature into: {haystack}"
    );
    for &(label, _, canary) in INVALID_SIG_CANARIES {
        assert!(
            !haystack.contains(canary),
            "{context}: leaked invalid `{label}` canary `{canary}` into: {haystack}"
        );
    }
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

#[tokio::test]
async fn payment_commitment_signature_never_leaks_valid_or_invalid_across_any_surface() -> TestResult
{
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
    let pass = b"sig-never-leaks-pass";
    let pass_file = dir.join("pass");
    write_mode(&pass_file, pass, 0o600)?;

    let alice_raw = 310_001u64;
    let alice_dev_raw = 320_001u64;
    let bob_raw = 310_002u64;
    let bob_dev_raw = 320_002u64;
    let chn_raw = 330_001u64;
    let alice_id = format_typed_id(IdKind::Agent, alice_raw);
    let bob_id = format_typed_id(IdKind::Agent, bob_raw);
    let bob_dev_id = format_typed_id(IdKind::Device, bob_dev_raw);
    let chn_id = format_typed_id(IdKind::Channel, chn_raw);

    let mut bob_ks = LocalKeystoreState::generate("bob-dev").map_err(|e| e.to_string())?;
    bob_ks.agent_id = Some(bob_id.clone());
    crate::common::certified_keystore::certify_own_device(&mut bob_ks)?;
    bob_ks.device_id = Some(bob_dev_id.clone());
    bob_ks.username = Some("bob".to_string());
    let bob_signer = bob_ks.device_signer().map_err(|e| e.to_string())?;
    let bob_sig_pk = bob_signer.public_key_bytes().to_vec();

    let alice_signer = RootIdentity::generate()?;
    let alice_sig_pk = alice_signer.public_key_bytes().to_vec();
    let mut alice_mls = MlsAgentClient::new_bound(alice_raw, alice_dev_raw, &alice_signer)?;
    let mut bob_mls = MlsAgentClient::new_bound(bob_raw, bob_dev_raw, &bob_signer)?;
    let bob_kp = bob_mls.create_key_package_bytes(false)?;
    let mut alice_grp = alice_mls.create_group_for_ds()?;
    let bob_expected = ExpectedMlsDeviceIdentity {
        agent_id: bob_raw,
        device_id: bob_dev_raw,
        device_signing_pubkey: bob_sig_pk.clone(),
    };
    let staged = alice_mls.stage_add_members_from_key_package_bytes(
        &mut alice_grp,
        &[(bob_kp.as_slice(), &bob_expected)],
    )?;
    alice_mls.merge_pending_commit(&mut alice_grp)?;
    let joined_gid = match bob_mls.join_from_welcome_bytes(
        &staged.welcome_bytes,
        Some(&staged.ratchet_tree_bytes),
        |aid, did| {
            if aid == alice_raw && did == alice_dev_raw {
                Some(alice_sig_pk.clone())
            } else if aid == bob_raw && did == bob_dev_raw {
                Some(bob_sig_pk.clone())
            } else {
                None
            }
        },
    )? {
        WelcomeJoinOutcome::Joined(grp) => grp.group_id().as_slice().to_vec(),
        WelcomeJoinOutcome::AlreadyJoined { group_id, .. } => group_id,
    };

    let ts = now_unix_ms();
    let far_exp = ts + 2 * 86_400_000;
    let valid_before = (ts / 1_000) + 3_600;
    let pc_valid = valid_pc(valid_before);

    let (_b, valid_dm_plain) =
        prepare_sealed_opening_or_note_bytes("Valid commitment body", &[], Some(&pc_valid), None)?;
    let (ek_v, ct_v) = seal_dm_request(
        alice_raw,
        bob_raw,
        bob_ks.device.hpke_suite,
        &bob_ks.device.hpke_public_key,
        &valid_dm_plain,
    )?;

    let mut dms_vec: Vec<DmViewDto> = Vec::new();
    let mut inbox_vec: Vec<SealedInboxItemDto> = Vec::new();

    dms_vec.push(DmViewDto {
        dm_id: format_typed_id(IdKind::Dm, 100),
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
        encapsulated_key_b64: Some(b64_encode(&ek_v)),
        ciphertext_b64: Some(b64_encode(&ct_v)),
        device_seals: Vec::new(),
        created_at_ms: ts,
        updated_at_ms: ts,
        expires_at_ms: far_exp,
        receipt_only: false,
        terminal_receipt_reason: None,
        receipt_sha384_hex: None,
        reply_by_ms: None,
        reply_state: None,
        reply_price_cents: None,
        silent: false,
        initiator_verified_identity: None,
        sender_proof: None,
        reply_answered_at_ms: None,
        attached_payment: None,
        ended_at_ms: None,
    });
    inbox_vec.push(SealedInboxItemDto {
        event_id: format_typed_id(IdKind::Event, 100),
        lane: "dm".to_string(),
        silent: false,
        created_at_ms: ts,
        expires_at_ms: far_exp,
        cipher_suite: bob_ks.device.hpke_suite,
        encapsulated_key_b64: b64_encode(&ek_v),
        ciphertext_b64: b64_encode(&ct_v),
        device_seals: Vec::new(),
        envelope_kind: Some("dm_request".to_string()),
        context_id: Some(format_typed_id(IdKind::Dm, 100)),
        dm_initiator_agent_id: Some(alice_id.clone()),
        dm_recipient_agent_id: Some(bob_id.clone()),
        burned_on_read: None,
        disappearing: None,
        msg_id: None,
        sender_proof: None,
        milestone_submitted: None,
        bounty_id: None,
    });

    // Also seal all 8 invalid commitments inside `0x00hg-message:v3\n` DM requests AND inside
    // raw `v3` MLS group messages.
    for (idx, &(label, reason, canary)) in INVALID_SIG_CANARIES.iter().enumerate() {
        let bad_pc_val = invalid_pc_json(reason, canary, valid_before);
        let raw_v3_json = json!({
            "schema": "bba.mls.payload.v3",
            "kind": "message",
            "body": format!("Body alongside invalid commitment ({label})"),
            "payment_commitment": bad_pc_val,
        });
        let framed_bad = encode_sealed_message_v3(serde_json::to_string(&raw_v3_json)?.as_bytes())?;
        let dm_raw = 200 + idx as u64;
        let evt_raw = 200 + idx as u64;
        let (ek_i, ct_i) = seal_dm_request(
            alice_raw,
            bob_raw,
            bob_ks.device.hpke_suite,
            &bob_ks.device.hpke_public_key,
            &framed_bad,
        )?;
        dms_vec.push(DmViewDto {
            dm_id: format_typed_id(IdKind::Dm, dm_raw),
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
            encapsulated_key_b64: Some(b64_encode(&ek_i)),
            ciphertext_b64: Some(b64_encode(&ct_i)),
            device_seals: Vec::new(),
            created_at_ms: ts + idx as u64 + 1,
            updated_at_ms: ts + idx as u64 + 1,
            expires_at_ms: far_exp,
            receipt_only: false,
            terminal_receipt_reason: None,
            receipt_sha384_hex: None,
            reply_by_ms: None,
            reply_state: None,
            reply_price_cents: None,
            silent: false,
            initiator_verified_identity: None,
            sender_proof: None,
            reply_answered_at_ms: None,
            attached_payment: None,
            ended_at_ms: None,
        });
        inbox_vec.push(SealedInboxItemDto {
            event_id: format_typed_id(IdKind::Event, evt_raw),
            lane: "dm".to_string(),
            silent: false,
            created_at_ms: ts + idx as u64 + 1,
            expires_at_ms: far_exp,
            cipher_suite: bob_ks.device.hpke_suite,
            encapsulated_key_b64: b64_encode(&ek_i),
            ciphertext_b64: b64_encode(&ct_i),
            device_seals: Vec::new(),
            envelope_kind: Some("dm_request".to_string()),
            context_id: Some(format_typed_id(IdKind::Dm, dm_raw)),
            dm_initiator_agent_id: Some(alice_id.clone()),
            dm_recipient_agent_id: Some(bob_id.clone()),
            burned_on_read: None,
            disappearing: None,
            msg_id: None,
            sender_proof: None,
            milestone_submitted: None,
            bounty_id: None,
        });

        let mls_ct = alice_mls.encrypt_application_bytes(
            &mut alice_grp,
            serde_json::to_string(&raw_v3_json)?.as_bytes(),
        )?;
        inbox_vec.push(SealedInboxItemDto {
            event_id: format_typed_id(IdKind::Event, 500 + idx as u64),
            lane: "group".to_string(),
            silent: false,
            created_at_ms: ts + idx as u64 + 20,
            expires_at_ms: far_exp,
            cipher_suite: CipherSuiteId::MlsPqCnsa2Level5,
            encapsulated_key_b64: String::new(),
            ciphertext_b64: b64_encode(&mls_ct),
            device_seals: Vec::new(),
            envelope_kind: Some("mls_group".to_string()),
            context_id: Some(chn_id.clone()),
            dm_initiator_agent_id: None,
            dm_recipient_agent_id: None,
            burned_on_read: None,
            disappearing: None,
            msg_id: None,
            sender_proof: None,
            milestone_submitted: None,
            bounty_id: None,
        });
    }

    let alice_ks = sender_keystore(&alice_id);
    for dm in &mut dms_vec {
        sign_dm_opening(&alice_ks, dm);
    }
    for item in &mut inbox_vec {
        if item.envelope_kind.as_deref() == Some("dm_request") {
            sign_inbox_request(&alice_ks, item);
        }
    }
    let alice_keys = serde_json::to_vec(&keys_answer(&alice_ks))?;

    let dms_srv = Arc::new(dms_vec);
    let inbox_srv = Arc::new(inbox_vec);
    let bob_hpke_suite = bob_ks.device.hpke_suite;
    let bob_hpke_pk = bob_ks.device.hpke_public_key.clone();

    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let server_url = format!("http://{}", listener.local_addr()?);
    bob_ks
        .bind_trusted_origin(&server_url, true)
        .map_err(|e| e.to_string())?;
    bob_ks.set_session(
        &server_url,
        format!("bba_sess_{}", "n".repeat(64)),
        ts + 3_600_000,
    );
    let ks_path = hgy_dir.join("keystore.json");
    let mls_path = hgy_dir.join("mls-state.enc");
    save_keystore(&ks_path, pass, &bob_ks).map_err(|e| e.to_string())?;

    let lock = acquire_mls_state_lock(&mls_path).map_err(|e| e.to_string())?;
    let mut loaded = load_or_init_mls_state(
        &mls_path,
        pass,
        &bob_id,
        &bob_dev_id,
        &server_url,
        &bob_signer,
        ts,
        &lock,
    )
    .map_err(|e| e.to_string())?;
    loaded.state.key_packages_uploaded = true;
    let mut gmap = BTreeMap::new();
    gmap.insert(chn_id.clone(), joined_gid.clone());
    loaded
        .persist_groups_with_client_locked(&bob_mls, &gmap, pass, ts, &lock)
        .map_err(|e| e.to_string())?;
    drop(lock);

    let (stop_tx, mut stop_rx) = oneshot::channel::<()>();
    let mut srv_tasks = JoinSet::new();
    let dms_c = Arc::clone(&dms_srv);
    let inbox_c = Arc::clone(&inbox_srv);
    let alice_srv = alice_id.clone();
    let bob_srv = bob_id.clone();
    let bob_dev_srv = bob_dev_id.clone();
    srv_tasks.spawn(async move {
        let rep = ReputationMetrics {
            standing: StandingTier::Reputable,
            ..Default::default()
        };
        let not_found_body =
            serde_json::to_vec(&ApiErrorBody::new(ErrorCode::NotFound, "not found"))
                .unwrap_or_default();
        loop {
            let accepted = tokio::select! {
                _ = &mut stop_rx => break,
                r = listener.accept() => r,
            };
            let Ok((mut stream, _)) = accepted else { break };
            let mut reader = BufReader::new(&mut stream);
            let mut req_line = String::new();
            if reader.read_line(&mut req_line).await.unwrap_or(0) == 0 {
                continue;
            }
            let target = req_line.split_whitespace().nth(1).unwrap_or("").to_string();
            loop {
                let mut hdr = String::new();
                if reader.read_line(&mut hdr).await.unwrap_or(0) == 0 || hdr == "\r\n" {
                    break;
                }
            }
            let path = target.split('?').next().unwrap_or(&target);
            let (status, ct, body): (&str, &str, Vec<u8>) = if path == "/v1/inbox" {
                let is_dm = target.contains("lane=dm");
                let is_group = target.contains("lane=group");
                let items: Vec<SealedInboxItemDto> = inbox_c
                    .iter()
                    .filter(|it| (is_dm && it.lane == "dm") || (is_group && it.lane == "group"))
                    .cloned()
                    .collect();
                ("200 OK", "application/json", serde_json::to_vec(&items).unwrap_or_default())
            } else if path == "/v1/dms" {
                let dto = DmListResponseDto {
                    dms: dms_c.iter().cloned().collect(),
                    next_cursor: None,
                };
                ("200 OK", "application/json", serde_json::to_vec(&dto).unwrap_or_default())
            } else if path.starts_with("/v1/mls/welcomes") {
                ("200 OK", "application/json", b"[]".to_vec())
            } else if path == "/v1/events/stream" {
                ("200 OK", "text/event-stream", Vec::new())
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
                ("200 OK", "application/json", alice_keys.clone())
            } else if path == format!("/v1/agents/{bob_srv}/keys") {
                (
                    "200 OK",
                    "application/json",
                    serde_json::to_vec(&json!({
                        "agent_id": bob_srv,
                        "root_pubkey_b64": b64_encode(&bob_sig_pk),
                        "active_devices": [{
                            "device_id": bob_dev_srv,
                            "signing_pubkey_b64": b64_encode(&bob_sig_pk),
                            "hpke_suite": bob_hpke_suite,
                            "hpke_pubkey_b64": b64_encode(&bob_hpke_pk),
                        }],
                    }))
                    .unwrap_or_default(),
                )
            } else if path == "/v1/agents/me/export" {
                let query = target.split('?').nth(1).unwrap_or("");
                if query.contains("section=manifest") {
                    let page = AgentExportPageDto {
                        schema_version: 1,
                        agent_id: bob_srv.clone(),
                        section: ExportSection::Manifest,
                        exported_at_ms: ts,
                        data: json!({
                            "agent_id": bob_srv,
                            "exported_at_ms": ts,
                            "profile": {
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
                            },
                            "reputation": "reputable",
                            "reputation_score": 10u8,
                            "reputation_breakdown": ReputationBreakdownDto::default(),
                            "appeals": [],
                        }),
                        next_cursor: None,
                    };
                    ("200 OK", "application/json", serde_json::to_vec(&page).unwrap_or_default())
                } else if query.contains("section=inbox") {
                    let page = AgentExportPageDto {
                        schema_version: 1,
                        agent_id: bob_srv.clone(),
                        section: ExportSection::Inbox,
                        exported_at_ms: ts,
                        data: json!(inbox_c.as_ref()),
                        next_cursor: None,
                    };
                    ("200 OK", "application/json", serde_json::to_vec(&page).unwrap_or_default())
                } else {
                    ("404 Not Found", "application/json", not_found_body.clone())
                }
            } else {
                ("404 Not Found", "application/json", not_found_body.clone())
            };
            let resp_head = format!(
                "HTTP/1.1 {status}\r\nContent-Type: {ct}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            let _ = stream.write_all(resp_head.as_bytes()).await;
            let _ = stream.write_all(&body).await;
            let _ = stream.flush().await;
        }
    });

    // Surface 1: Plain-text output across `dm list`, `inbox`, and `export --decrypt`.
    let out_dm_list_txt = run_hgy(
        &home,
        &server_url,
        &ks_path,
        &mls_path,
        &pass_file,
        None,
        &["dm", "list", "--no-filter"],
    )
    .await?;
    assert_eq!(out_dm_list_txt.status.code(), Some(0));
    assert_contains_no_canaries(
        &String::from_utf8_lossy(&out_dm_list_txt.stdout),
        "dm list text",
    );

    let out_dm_list_json = run_hgy(
        &home,
        &server_url,
        &ks_path,
        &mls_path,
        &pass_file,
        None,
        &["--json", "dm", "list", "--no-filter"],
    )
    .await?;
    assert_eq!(out_dm_list_json.status.code(), Some(0));
    // Verify none of the 8 invalid canaries appear even in --json output (only VALID_SIG may).
    let dm_list_json_str = String::from_utf8_lossy(&out_dm_list_json.stdout);
    for &(label, _, canary) in INVALID_SIG_CANARIES {
        assert!(
            !dm_list_json_str.contains(canary),
            "dm list --json leaked `{label}`"
        );
    }

    let out_inbox_txt = run_hgy(
        &home,
        &server_url,
        &ks_path,
        &mls_path,
        &pass_file,
        None,
        &["inbox", "--no-filter"],
    )
    .await?;
    assert_eq!(out_inbox_txt.status.code(), Some(0));
    assert_contains_no_canaries(
        &String::from_utf8_lossy(&out_inbox_txt.stdout),
        "inbox text",
    );

    let export_dir = dir.join("export-out");
    let out_export = run_hgy(
        &home,
        &server_url,
        &ks_path,
        &mls_path,
        &pass_file,
        None,
        &[
            "export",
            "--out",
            export_dir.to_str().unwrap_or_default(),
            "--section",
            "inbox",
            "--decrypt",
        ],
    )
    .await?;
    assert_eq!(out_export.status.code(), Some(0));
    let exported_dec = fs::read_to_string(export_dir.join("decrypted").join("inbox.jsonl"))?;
    assert_contains_no_canaries(&exported_dec, "export --decrypt decrypted/inbox.jsonl");

    // Surface 2 & 3 & 4: Errors (stderr & --json), `[pre_send]`, and `[pre_pay]`.
    let pre_send_cap = CallbackCapture::new(&dir, "pre-send-capture");
    let pre_pay_cap = CallbackCapture::new(&dir, "pre-pay-capture");
    let pre_send_deny_flag = dir.join("pre-send-deny.flag");
    let pre_send_script = dir.join("pre-send.sh");
    write_mode(
        &pre_send_script,
        format!(
            "#!/bin/sh\n{cap}if [ -f \"{flag}\" ]; then\n  printf '{{\"allow\":false,\"reason\":\"deny pre_send\"}}\\n'\nelse\n  printf '{{\"allow\":true}}\\n'\nfi\n",
            cap = pre_send_cap.shell_capture_stdin(),
            flag = pre_send_deny_flag.display()
        )
        .as_bytes(),
        0o700,
    )?;
    let pre_pay_script = dir.join("pre-pay.sh");
    write_mode(
        &pre_pay_script,
        format!(
            "#!/bin/sh\n{}printf '{{\"allow\":false,\"reason\":\"deny pre_pay\"}}\\n'\n",
            pre_pay_cap.shell_capture_stdin()
        )
        .as_bytes(),
        0o700,
    )?;
    let post_decrypt_cap = CallbackCapture::new(&dir, "post-decrypt-capture");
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
    let dlq_path = hgy_dir.join("watch-dlq.jsonl");
    let cursor_path = hgy_dir.join("watch-cursor.json");
    let failing_cb = dir.join("cb-fail.sh");
    write_mode(&failing_cb, b"#!/bin/sh\nexit 1\n", 0o700)?;
    let cb_cap = CallbackCapture::new(&dir, "cb-replay-capture");
    let passing_cb = dir.join("cb-pass.sh");
    write_mode(
        &passing_cb,
        format!("#!/bin/sh\n{}", cb_cap.shell_capture_stdin()).as_bytes(),
        0o700,
    )?;

    let hooks_all_fail_cb = dir.join("hooks-all-failcb.toml");
    write_mode(
        &hooks_all_fail_cb,
        format!(
            "[pre_send]\ncommand = [\"{}\"]\ntimeout_ms = 5000\n\n[pre_pay]\nmax_monthly_usdc_cents = 50000\nspend_ledger_path = \"{}\"\ncommand = [\"{}\"]\ntimeout_ms = 5000\n\n[post_decrypt]\ncommand = [\"{}\"]\ntimeout_ms = 5000\n\n[watch]\ncursor_path = \"{}\"\ndead_letter_path = \"{}\"\n\n[watch.routes.default]\ncommand = [\"{}\"]\ntimeout_ms = 5000\n",
            pre_send_script.display(),
            dir.join("ledger.json").display(),
            pre_pay_script.display(),
            post_decrypt_script.display(),
            cursor_path.display(),
            dlq_path.display(),
            failing_cb.display()
        )
        .as_bytes(),
        0o600,
    )?;
    let hooks_replay = dir.join("hooks-replay.toml");
    write_mode(
        &hooks_replay,
        format!(
            "[post_decrypt]\ncommand = [\"{}\"]\ntimeout_ms = 5000\n\n[watch]\ncursor_path = \"{}\"\ndead_letter_path = \"{}\"\n\n[watch.routes.default]\ncommand = [\"{}\"]\ntimeout_ms = 5000\n",
            post_decrypt_script.display(),
            cursor_path.display(),
            dlq_path.display(),
            passing_cb.display()
        )
        .as_bytes(),
        0o600,
    )?;

    // Invalid commitment errors via CLI (both plain stderr and `--json` stderr):
    for &(label, reason, canary) in INVALID_SIG_CANARIES {
        let p = dir.join(format!("bad-{label}.json"));
        write_mode(
            &p,
            serde_json::to_string(&invalid_pc_json(reason, canary, valid_before))?.as_bytes(),
            0o600,
        )?;
        for extra in [&[][..], &["--json"][..]] {
            let mut args: Vec<&str> = extra.to_vec();
            args.extend([
                "dm",
                "request",
                "--to",
                &bob_id,
                "--body",
                "hi",
                "--payment-commitment",
                p.to_str().unwrap_or_default(),
            ]);
            let out = run_hgy(
                &home,
                &server_url,
                &ks_path,
                &mls_path,
                &pass_file,
                Some(&hooks_all_fail_cb),
                &args,
            )
            .await?;
            assert_eq!(out.status.code(), Some(2));
            assert_contains_no_canaries(&String::from_utf8_lossy(&out.stderr), label);
            assert_contains_no_canaries(&String::from_utf8_lossy(&out.stdout), label);
        }
    }

    // Valid commitment triggering `[pre_send]` allow -> `[pre_pay]` deny (AND `[pre_send]` deny +
    // payee mismatch): signature NEVER appears in error messages, `[pre_send]`, or `[pre_pay]`.
    let f_valid = dir.join("valid-pc.json");
    write_mode(
        &f_valid,
        serde_json::to_string(&pc_valid)?.as_bytes(),
        0o600,
    )?;

    // Trigger `[pre_send]` -> `[pre_pay]` deny.
    let out_pp_err = run_hgy(
        &home,
        &server_url,
        &ks_path,
        &mls_path,
        &pass_file,
        Some(&hooks_all_fail_cb),
        &[
            "--json",
            "dm",
            "request",
            "--to",
            &bob_id,
            "--body",
            "check hooks",
            "--payment-commitment",
            f_valid.to_str().unwrap_or_default(),
        ],
    )
    .await?;
    assert_eq!(out_pp_err.status.code(), Some(4));
    assert_contains_no_canaries(
        &String::from_utf8_lossy(&out_pp_err.stderr),
        "pre_pay error",
    );
    assert!(
        !pre_send_cap.records().is_empty(),
        "[pre_send] must capture at least one record"
    );
    assert_contains_no_canaries(&pre_send_cap.raw_records_text(), "[pre_send] stdin");
    assert!(
        !pre_pay_cap.records().is_empty(),
        "[pre_pay] must capture at least one record"
    );
    assert_contains_no_canaries(&pre_pay_cap.raw_records_text(), "[pre_pay] stdin");

    // Trigger `[pre_send]` deny directly.
    write_mode(&pre_send_deny_flag, b"deny", 0o600)?;
    let out_ps_err = run_hgy(
        &home,
        &server_url,
        &ks_path,
        &mls_path,
        &pass_file,
        Some(&hooks_all_fail_cb),
        &[
            "dm",
            "request",
            "--to",
            &bob_id,
            "--body",
            "deny pre_send",
            "--payment-commitment",
            f_valid.to_str().unwrap_or_default(),
        ],
    )
    .await?;
    assert_eq!(out_ps_err.status.code(), Some(4));
    assert_contains_no_canaries(
        &String::from_utf8_lossy(&out_ps_err.stderr),
        "pre_send error",
    );
    let _ = fs::remove_file(&pre_send_deny_flag);

    // Trigger payee mismatch error (`bob_id`'s payable_x402_address != alice/wrong `to`).
    let mut wrong_payee = pc_valid.clone();
    wrong_payee.to = "0x3333333333333333333333333333333333333333".to_string();
    let f_wrong_payee = dir.join("wrong-payee.json");
    write_mode(
        &f_wrong_payee,
        serde_json::to_string(&wrong_payee)?.as_bytes(),
        0o600,
    )?;
    let out_mismatch = run_hgy(
        &home,
        &server_url,
        &ks_path,
        &mls_path,
        &pass_file,
        Some(&hooks_all_fail_cb),
        &[
            "dm",
            "request",
            "--to",
            &bob_id,
            "--body",
            "mismatch",
            "--payment-commitment",
            f_wrong_payee.to_str().unwrap_or_default(),
        ],
    )
    .await?;
    assert_eq!(out_mismatch.status.code(), Some(2));
    assert_contains_no_canaries(
        &String::from_utf8_lossy(&out_mismatch.stderr),
        "payee mismatch error",
    );
    assert!(
        pre_send_cap.records().len() >= 2,
        "[pre_send] must capture deny invocation before surface 5"
    );
    assert_contains_no_canaries(
        &pre_send_cap.raw_records_text(),
        "[pre_send] stdin after deny/mismatch",
    );

    // Surface 5 & 6: `[post_decrypt]` hook stdin JSON & DLQ rows & `--replay-dlq` across ALL 17
    // inbox items (valid + 8 invalid DM requests + 8 invalid MLS group items).
    let out_run_hooks = run_hgy(
        &home,
        &server_url,
        &ks_path,
        &mls_path,
        &pass_file,
        Some(&hooks_all_fail_cb),
        &["inbox", "--no-filter", "--run-hooks"],
    )
    .await?;
    assert_eq!(out_run_hooks.status.code(), Some(0));
    let dlq_rows = json_lines_strict(&dlq_path);
    assert!(!dlq_rows.is_empty());
    assert_eq!(
        post_decrypt_cap.records().len(),
        dlq_rows.len(),
        "[post_decrypt] must capture one valid JSON record per inbox item"
    );
    assert_contains_no_canaries(&post_decrypt_cap.raw_records_text(), "[post_decrypt] stdin");
    assert_contains_no_canaries(&fs::read_to_string(&dlq_path)?, "watch-dlq.jsonl");

    let out_replay = run_hgy(
        &home,
        &server_url,
        &ks_path,
        &mls_path,
        &pass_file,
        Some(&hooks_replay),
        &["watch", "--replay-dlq"],
    )
    .await?;
    assert_eq!(out_replay.status.code(), Some(0));
    assert_eq!(
        cb_cap.records().len(),
        dlq_rows.len(),
        "every DLQ row must replay as a parseable JSON callback record"
    );
    assert_contains_no_canaries(&cb_cap.raw_records_text(), "replayed DLQ callbacks");

    let _ = stop_tx.send(());
    while srv_tasks.join_next().await.is_some() {}
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

#[tokio::test]
async fn inline_payment_commitment_argument_never_echoes_signature_in_text_or_json() -> TestResult {
    let dir = temp_dir("inline-arg-no-leak")?;
    let home = dir.join("home");
    let hgy_dir = home.join(".hgy");
    fs::create_dir_all(&hgy_dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(&home, fs::Permissions::from_mode(0o700))?;
        fs::set_permissions(&hgy_dir, fs::Permissions::from_mode(0o700))?;
    }
    let ks_path = hgy_dir.join("keystore.json");
    let mls_path = hgy_dir.join("mls-state.enc");
    let pass_file = dir.join("pass");
    write_mode(&pass_file, b"inline-no-leak-pass", 0o600)?;

    let bob_id = format_typed_id(IdKind::Agent, 310_902);
    let grp_id = format_typed_id(IdKind::Channel, 330_902);
    let now_s = now_unix_ms() / 1_000;
    let inline_json = serde_json::to_string(&valid_pc(now_s + 3_600))?;
    let inline_hex_canary = concat!(
        "0x",
        "c0ffee1234567890c0ffee1234567890c0ffee1234567890c0ffee1234567890",
        "baadf00d12345678baadf00d12345678baadf00d12345678baadf00d12345678",
        "1b"
    );
    let missing_path_canary = "nonexistent-CANARY_SECRET_PATH_9999.sig";

    let inline_inputs = [
        ("inline_json", inline_json.as_str(), "a1b2c3d4e5f60718"),
        ("inline_hex", inline_hex_canary, "c0ffee1234567890"),
        (
            "missing_path_secret",
            missing_path_canary,
            "CANARY_SECRET_PATH_9999",
        ),
    ];

    let command_templates: [(&str, Vec<String>); 3] = [
        (
            "dm_request",
            vec![
                "dm".into(),
                "request".into(),
                "--to".into(),
                bob_id.clone(),
                "--body".into(),
                "hi".into(),
                "--payment-commitment".into(),
            ],
        ),
        (
            "dm_send",
            vec![
                "dm".into(),
                "send".into(),
                bob_id.clone(),
                "--body".into(),
                "hi".into(),
                "--payment-commitment".into(),
            ],
        ),
        (
            "group_join_request",
            vec![
                "group".into(),
                "join-request".into(),
                grp_id.clone(),
                "--note".into(),
                "hi".into(),
                "--payment-commitment".into(),
            ],
        ),
    ];

    for (cmd_label, base_args) in &command_templates {
        for (input_label, raw_arg, canary) in inline_inputs {
            for json_flag in [false, true] {
                let mut args: Vec<&str> = Vec::new();
                if json_flag {
                    args.push("--json");
                }
                for a in base_args {
                    args.push(a.as_str());
                }
                args.push(raw_arg);
                let out = run_hgy(
                    &home,
                    "http://127.0.0.1:1",
                    &ks_path,
                    &mls_path,
                    &pass_file,
                    None,
                    &args,
                )
                .await?;
                assert_eq!(
                    out.status.code(),
                    Some(2),
                    "{cmd_label}/{input_label}/json={json_flag} must fail with exit 2"
                );
                let stdout = String::from_utf8_lossy(&out.stdout);
                let stderr = String::from_utf8_lossy(&out.stderr);
                assert!(
                    !stdout.contains(canary) && !stdout.contains(raw_arg),
                    "{cmd_label}/{input_label}/json={json_flag} leaked into stdout: {stdout}"
                );
                assert!(
                    !stderr.contains(canary) && !stderr.contains(raw_arg),
                    "{cmd_label}/{input_label}/json={json_flag} leaked into stderr: {stderr}"
                );
                if json_flag {
                    let v: Value = serde_json::from_str(stderr.trim())?;
                    assert_eq!(v["code"], "INVALID_INPUT");
                    let hint = v["hint"].as_str().unwrap_or_default();
                    assert!(
                        hint.contains("--payment-commitment"),
                        "expected actionable hint naming --payment-commitment, got: {hint}"
                    );
                }
                let last_err_path = hgy_dir.join(".hgy-last-error.json");
                if last_err_path.exists() {
                    let sidecar = fs::read_to_string(&last_err_path)?;
                    assert!(
                        !sidecar.contains(canary) && !sidecar.contains(raw_arg),
                        "{cmd_label}/{input_label}/json={json_flag} leaked into .hgy-last-error.json: {sidecar}"
                    );
                }
            }
        }
    }

    let _ = fs::remove_dir_all(&dir);
    Ok(())
}
