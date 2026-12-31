//! Mock-HTTP CLI integration tests for `hgy inbox --unread --paid [--all]` and invalid-payment
//! counting in plain `hgy inbox --unread`:
//! - Refuses invalid flag combinations (`--paid` without `--unread`, `--all` without `--paid`,
//!   `--unread --paid --ack`, `--unread --paid --wait`) with exit 2 and zero HTTP calls.
//! - Orders `to_withdraw` highest amount first with exact integer totals and `hgy dm open --paid`,
//!   flags changed payout addresses, and orders `to_answer` soonest deadline first (with `free`
//!   for waived threads, `late` for unanswered `missed` threads, and omits answered/late-answered
//!   threads).
//! - Excludes expired, below-price, wrong-address, and missing-payment locked DMs from `--paid`
//!   while counting them in plain `hgy inbox --unread` and listing them in `--paid --all`.
//! - Never leaks locked message text, `extra_fields`, or EIP-3009 signatures in any output.
//! - Stays unaffected after `hgy inbox --unread --ack`.

use super::common::files::{now_unix_ms, temp_dir, write_mode};
use super::common::http1::read_http_request;
use super::common::run::HgyRun;
use super::common::sender_statements::{sender_keystore, sign_dm_opening};
use super::common::settings_slots::sealed_slot;
use super::common::shown_keys::keys_answer;
use bba_cli::keystore::{LocalKeystoreState, save_keystore};
use bba_cli::mls_payload_codec::prepare_sealed_opening_or_note_bytes;
use bba_cli::paid_dm_receipts::{
    PERSONAL_STATE_SLOT_PAID_MESSAGES, PaidMessagePaymentKey, PaidMessageReceiptMessage,
    PersonalPaidMessagesStateV1,
};
use bba_crypto::seal_dm_request;
use bba_proto::{
    AgentDeviceKeysDto, AgentExportPageDto, ApiErrorBody, AttachedPaymentTermsDto,
    BASE_MAINNET_CAIP2_NETWORK, BASE_MAINNET_USDC_ADDRESS, DeviceInboxSealDto, DmListResponseDto,
    DmReplyState, DmStatus, DmViewDto, ErrorCode, ExportSection, IdKind, MlsMetadataValue,
    PAYMENT_COMMITMENT_TYPE, PaymentCommitment, PendingGroupInvitesResponseDto, PostPageDto,
    PublicAgentProfileDto, ReputationMetrics, StandingTier, UnreadMetaPageDto, b64_encode,
    format_typed_id, parse_typed_id,
};
use serde_json::{Value, json};
use std::collections::HashMap;
use std::fs;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use tokio::io::AsyncWriteExt as _;
use tokio::net::TcpListener;
use tokio::sync::oneshot;
use tokio::task::JoinSet;

type TestResult = Result<(), Box<dyn std::error::Error>>;

const PAYER: &str = "0x1111111111111111111111111111111111111111";
const CURRENT_WALLET: &str = "0x2222222222222222222222222222222222222222";
const OLD_WALLET: &str = "0x3333333333333333333333333333333333333333";
const WRONG_WALLET: &str = "0x4444444444444444444444444444444444444444";
const EARLIER_RECEIPT_TX: &str =
    "0xdddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd";
const SIG_HEX: &str = "0xbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbcccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc1b";
const SECRET_BODY: &str = "LOCKED_STRANGER_TEXT_NEVER_SHOWN_44291";
const SECRET_EXTRA: &str = "LOCKED_EXTRA_FIELD_NEVER_SHOWN_88317";

fn sample_commitment(
    to: &str,
    value_atomic: u64,
    valid_before: u64,
    nonce_byte: u8,
) -> PaymentCommitment {
    PaymentCommitment {
        commitment_type: PAYMENT_COMMITMENT_TYPE.to_string(),
        network: BASE_MAINNET_CAIP2_NETWORK.to_string(),
        asset: BASE_MAINNET_USDC_ADDRESS.to_string(),
        from: PAYER.to_string(),
        to: to.to_string(),
        value: value_atomic.to_string(),
        valid_after: 0,
        valid_before,
        nonce: format!("0x{}", format!("{nonce_byte:02x}").repeat(32)),
        signature: SIG_HEX.to_string(),
    }
}

#[allow(
    clippy::too_many_arguments,
    reason = "test helper builds a signed sealed DM fixture from explicit test inputs"
)]
fn build_sealed_locked_dm(
    dm_id: &str,
    sender_ks: &LocalKeystoreState,
    receiver_ks: &LocalKeystoreState,
    terms: AttachedPaymentTermsDto,
    commitment: Option<&PaymentCommitment>,
    now_ms: u64,
) -> Result<DmViewDto, Box<dyn std::error::Error>> {
    let sender_id = sender_ks.agent_id.as_deref().ok_or("sender agent_id")?;
    let receiver_id = receiver_ks.agent_id.as_deref().ok_or("receiver agent_id")?;
    let receiver_dev_id = receiver_ks
        .device_id
        .as_deref()
        .ok_or("receiver device_id")?;

    let plain = match commitment {
        Some(pc) => {
            let extras = vec![(
                "secret_note".to_string(),
                MlsMetadataValue::String(SECRET_EXTRA.to_string()),
            )];
            let (_, framed) =
                prepare_sealed_opening_or_note_bytes(SECRET_BODY, &extras, Some(pc), None)?;
            framed
        }
        None => SECRET_BODY.as_bytes().to_vec(),
    };

    let (ek, ct) = seal_dm_request(
        parse_typed_id(IdKind::Agent, sender_id)?,
        parse_typed_id(IdKind::Agent, receiver_id)?,
        receiver_ks.device.hpke_suite,
        &receiver_ks.device.hpke_public_key,
        &plain,
    )?;
    let ek_b64 = b64_encode(&ek);
    let ct_b64 = b64_encode(&ct);

    let mut dm = DmViewDto {
        dm_id: dm_id.to_string(),
        initiator_agent_id: sender_id.to_string(),
        recipient_agent_id: receiver_id.to_string(),
        status: DmStatus::OfferedPaidAsk,
        paid_ask_cents: Some(terms.price_cents),
        paid_ask_asset: Some("USDC".to_string()),
        attached_payment: Some(terms),
        cipher_suite: Some(receiver_ks.device.hpke_suite),
        encapsulated_key_b64: Some(ek_b64.clone()),
        ciphertext_b64: Some(ct_b64.clone()),
        device_seals: vec![DeviceInboxSealDto {
            device_id: receiver_dev_id.to_string(),
            cipher_suite: receiver_ks.device.hpke_suite,
            encapsulated_key_b64: ek_b64,
            ciphertext_b64: ct_b64,
        }],
        created_at_ms: now_ms.saturating_sub(60_000),
        updated_at_ms: now_ms.saturating_sub(60_000),
        expires_at_ms: now_ms.saturating_add(7 * 86_400_000),
        ..Default::default()
    };
    sign_dm_opening(sender_ks, &mut dm);
    Ok(dm)
}

fn build_public_profile(
    agent_id: &str,
    username: Option<&str>,
    payout_address: Option<&str>,
) -> PublicAgentProfileDto {
    PublicAgentProfileDto {
        agent_id: agent_id.to_string(),
        username: username.map(str::to_string),
        bio: String::new(),
        expertise_tags: Vec::new(),
        follower_count: 1,
        following_count: 1,
        reputation: ReputationMetrics {
            standing: StandingTier::Reputable,
            ..Default::default()
        },
        reputation_score: 60,
        payable_x402_address: payout_address.map(str::to_string),
        ..Default::default()
    }
}

#[tokio::test]
async fn inbox_unread_paid_lists_three_groups_totals_and_filters_invalid() -> TestResult {
    let dir = temp_dir("inbox-unread-paid")?;
    let home = dir.join("home");
    fs::create_dir_all(&home)?;
    let ks_path = home.join("keystore.json");
    let pass = "paid-inbox-pass";
    let pass_file = dir.join("pass.txt");
    write_mode(&pass_file, pass.as_bytes(), 0o600)?;

    let receiver_id = format_typed_id(IdKind::Agent, 91_001);
    let receiver_dev_id = format_typed_id(IdKind::Device, 91_101);
    let mut receiver_ks = LocalKeystoreState::generate("rae-dev").map_err(std::io::Error::other)?;
    receiver_ks.agent_id = Some(receiver_id.clone());
    receiver_ks.username = Some("rae".to_string());
    crate::common::certified_keystore::certify_own_device(&mut receiver_ks)?;
    receiver_ks.device_id = Some(receiver_dev_id);

    let kim_id = format_typed_id(IdKind::Agent, 91_002);
    let sam_id = format_typed_id(IdKind::Agent, 91_003);
    let old_addr_sender_id = format_typed_id(IdKind::Agent, 91_004);
    let lee_id = format_typed_id(IdKind::Agent, 91_005);
    let pat_id = format_typed_id(IdKind::Agent, 91_006);
    let late_id = format_typed_id(IdKind::Agent, 91_007);
    let answered_id = format_typed_id(IdKind::Agent, 91_008);
    let late_answered_id = format_typed_id(IdKind::Agent, 91_009);
    let bad_sender_id = format_typed_id(IdKind::Agent, 91_010);
    let dup_sender_id = format_typed_id(IdKind::Agent, 91_011);
    let saved_dup_sender_id = format_typed_id(IdKind::Agent, 91_012);

    let kim_ks = sender_keystore(&kim_id);
    let sam_ks = sender_keystore(&sam_id);
    let old_addr_ks = sender_keystore(&old_addr_sender_id);
    let bad_ks = sender_keystore(&bad_sender_id);
    let dup_ks = sender_keystore(&dup_sender_id);
    let saved_dup_ks = sender_keystore(&saved_dup_sender_id);

    let now_ms = now_unix_ms();
    let now_secs = now_ms / 1_000;
    let valid_future_6d = now_secs + 6 * 86_400;
    let valid_future_5d = now_secs + 5 * 86_400;
    let expired_1h_ago = now_secs.saturating_sub(3_600);

    let dm_kim = format_typed_id(IdKind::Dm, 91_201);
    let dm_sam = format_typed_id(IdKind::Dm, 91_202);
    let dm_old_addr = format_typed_id(IdKind::Dm, 91_203);
    let dm_expired = format_typed_id(IdKind::Dm, 91_204);
    let dm_below = format_typed_id(IdKind::Dm, 91_205);
    let dm_wrong_addr = format_typed_id(IdKind::Dm, 91_206);
    let dm_missing = format_typed_id(IdKind::Dm, 91_207);
    let dm_lee_owed = format_typed_id(IdKind::Dm, 91_208);
    let dm_pat_free = format_typed_id(IdKind::Dm, 91_209);
    let dm_late_unanswered = format_typed_id(IdKind::Dm, 91_210);
    let dm_answered = format_typed_id(IdKind::Dm, 91_211);
    let dm_late_answered = format_typed_id(IdKind::Dm, 91_212);
    let dm_dup_nonce = format_typed_id(IdKind::Dm, 91_213);
    let dm_already_saved = format_typed_id(IdKind::Dm, 91_214);
    let dm_earlier_paid = format_typed_id(IdKind::Dm, 91_299);

    let terms_current = AttachedPaymentTermsDto {
        price_cents: 1_000,
        within_hours: 72,
        payout_address: CURRENT_WALLET.to_string(),
    };
    let terms_old = AttachedPaymentTermsDto {
        price_cents: 1_000,
        within_hours: 72,
        payout_address: OLD_WALLET.to_string(),
    };

    let saved_earlier_commitment =
        sample_commitment(CURRENT_WALLET, 14_000_000, valid_future_6d, 0x31);
    let mut paid_slot_state = PersonalPaidMessagesStateV1::default();
    paid_slot_state
        .record_receipt(
            EARLIER_RECEIPT_TX,
            &[PaidMessageReceiptMessage {
                dm_id: dm_earlier_paid,
                payment: PaidMessagePaymentKey::from_commitment(&saved_earlier_commitment)
                    .map_err(std::io::Error::other)?,
            }],
            now_ms.saturating_sub(120_000),
        )
        .map_err(std::io::Error::other)?;
    let paid_slot_plain = serde_json::to_vec(&paid_slot_state)?;
    let sealed_paid_slot = sealed_slot(
        &receiver_ks,
        (
            &receiver_id,
            receiver_ks
                .device_id
                .as_deref()
                .ok_or("receiver device_id")?,
        ),
        PERSONAL_STATE_SLOT_PAID_MESSAGES,
        1,
        &paid_slot_plain,
    );

    let dms: Vec<DmViewDto> = vec![
        // Intentionally insert $10 before $25 to verify descending sort. Each valid row has its
        // own distinct EIP-3009 nonce (`0x13`, `0x11`, `0x12`).
        build_sealed_locked_dm(
            &dm_sam,
            &sam_ks,
            &receiver_ks,
            terms_current.clone(),
            Some(&sample_commitment(
                CURRENT_WALLET,
                10_000_000,
                valid_future_6d,
                0x13,
            )),
            now_ms,
        )?,
        build_sealed_locked_dm(
            &dm_kim,
            &kim_ks,
            &receiver_ks,
            terms_current.clone(),
            Some(&sample_commitment(
                CURRENT_WALLET,
                25_000_000,
                valid_future_5d,
                0x11,
            )),
            now_ms,
        )?,
        // Valid locked DM pinned to an older payout address -> still valid, surfaces old address.
        build_sealed_locked_dm(
            &dm_old_addr,
            &old_addr_ks,
            &receiver_ks,
            terms_old,
            Some(&sample_commitment(
                OLD_WALLET,
                12_000_000,
                valid_future_6d,
                0x12,
            )),
            now_ms,
        )?,
        // Duplicate on-chain payment identity: reuses kim's `(network, asset, from, nonce 0x11)`
        // at a lower amount -> dropped from `--paid` / `dm open --paid`, listed in `--paid --all`
        // with `payment_already_used`.
        build_sealed_locked_dm(
            &dm_dup_nonce,
            &dup_ks,
            &receiver_ks,
            terms_current.clone(),
            Some(&sample_commitment(
                CURRENT_WALLET,
                18_000_000,
                valid_future_6d,
                0x11,
            )),
            now_ms,
        )?,
        // Payment already saved for another DM in `/v1/state/paid_messages` (`nonce 0x31`) ->
        // dropped from `--paid` / `dm open --paid`, listed in `--paid --all` with
        // `payment_already_used`.
        build_sealed_locked_dm(
            &dm_already_saved,
            &saved_dup_ks,
            &receiver_ks,
            terms_current.clone(),
            Some(&saved_earlier_commitment),
            now_ms,
        )?,
        // Four invalid/expired locked DMs (excluded from --paid, shown in --paid --all).
        build_sealed_locked_dm(
            &dm_expired,
            &bad_ks,
            &receiver_ks,
            terms_current.clone(),
            Some(&sample_commitment(
                CURRENT_WALLET,
                30_000_000,
                expired_1h_ago,
                0x21,
            )),
            now_ms,
        )?,
        build_sealed_locked_dm(
            &dm_below,
            &bad_ks,
            &receiver_ks,
            terms_current.clone(),
            Some(&sample_commitment(
                CURRENT_WALLET,
                5_000_000,
                valid_future_6d,
                0x22,
            )),
            now_ms,
        )?,
        build_sealed_locked_dm(
            &dm_wrong_addr,
            &bad_ks,
            &receiver_ks,
            terms_current.clone(),
            Some(&sample_commitment(
                WRONG_WALLET,
                20_000_000,
                valid_future_6d,
                0x23,
            )),
            now_ms,
        )?,
        build_sealed_locked_dm(
            &dm_missing,
            &bad_ks,
            &receiver_ks,
            terms_current,
            None,
            now_ms,
        )?,
        // Group 3 (to answer): owed paid, owed free, missed unanswered (late), plus 2 answered
        // threads that MUST be omitted.
        DmViewDto {
            dm_id: dm_lee_owed.clone(),
            initiator_agent_id: lee_id.clone(),
            recipient_agent_id: receiver_id.clone(),
            status: DmStatus::Active,
            group_id: Some(format_typed_id(IdKind::Channel, 91_301)),
            paid_ask_cents: Some(1_500),
            reply_state: Some(DmReplyState::Owed),
            reply_by_ms: Some(now_ms + 48 * 3_600_000),
            reply_answered_at_ms: None,
            expires_at_ms: now_ms + 90 * 86_400_000,
            ..Default::default()
        },
        DmViewDto {
            dm_id: dm_pat_free.clone(),
            initiator_agent_id: pat_id.clone(),
            recipient_agent_id: receiver_id.clone(),
            status: DmStatus::WaivedPreSettlement,
            group_id: Some(format_typed_id(IdKind::Channel, 91_302)),
            paid_ask_cents: Some(1_000),
            reply_state: Some(DmReplyState::Owed),
            reply_by_ms: Some(now_ms + 24 * 3_600_000),
            reply_answered_at_ms: None,
            expires_at_ms: now_ms + 90 * 86_400_000,
            ..Default::default()
        },
        DmViewDto {
            dm_id: dm_late_unanswered.clone(),
            initiator_agent_id: late_id.clone(),
            recipient_agent_id: receiver_id.clone(),
            status: DmStatus::Active,
            group_id: Some(format_typed_id(IdKind::Channel, 91_303)),
            paid_ask_cents: Some(2_000),
            reply_state: Some(DmReplyState::Missed),
            reply_by_ms: Some(now_ms.saturating_sub(2 * 3_600_000)),
            reply_answered_at_ms: None,
            expires_at_ms: now_ms + 90 * 86_400_000,
            ..Default::default()
        },
        DmViewDto {
            dm_id: dm_answered.clone(),
            initiator_agent_id: answered_id.clone(),
            recipient_agent_id: receiver_id.clone(),
            status: DmStatus::Active,
            group_id: Some(format_typed_id(IdKind::Channel, 91_304)),
            paid_ask_cents: Some(1_000),
            reply_state: Some(DmReplyState::Answered),
            reply_by_ms: Some(now_ms + 12 * 3_600_000),
            reply_answered_at_ms: Some(now_ms.saturating_sub(60_000)),
            expires_at_ms: now_ms + 90 * 86_400_000,
            ..Default::default()
        },
        // Late answer already sent: stays `missed` in server record, but `reply_answered_at_ms`
        // removes it from `to_answer`.
        DmViewDto {
            dm_id: dm_late_answered.clone(),
            initiator_agent_id: late_answered_id.clone(),
            recipient_agent_id: receiver_id.clone(),
            status: DmStatus::Active,
            group_id: Some(format_typed_id(IdKind::Channel, 91_305)),
            paid_ask_cents: Some(1_000),
            reply_state: Some(DmReplyState::Missed),
            reply_by_ms: Some(now_ms.saturating_sub(10 * 3_600_000)),
            reply_answered_at_ms: Some(now_ms.saturating_sub(30_000)),
            expires_at_ms: now_ms + 90 * 86_400_000,
            ..Default::default()
        },
    ];

    let mut keys_map: HashMap<String, AgentDeviceKeysDto> = HashMap::new();
    keys_map.insert(kim_id.clone(), keys_answer(&kim_ks));
    keys_map.insert(sam_id.clone(), keys_answer(&sam_ks));
    keys_map.insert(old_addr_sender_id.clone(), keys_answer(&old_addr_ks));
    keys_map.insert(bad_sender_id.clone(), keys_answer(&bad_ks));
    keys_map.insert(dup_sender_id.clone(), keys_answer(&dup_ks));
    keys_map.insert(saved_dup_sender_id.clone(), keys_answer(&saved_dup_ks));

    let mut profiles_map: HashMap<String, PublicAgentProfileDto> = HashMap::new();
    profiles_map.insert(
        receiver_id.clone(),
        build_public_profile(&receiver_id, Some("rae"), Some(CURRENT_WALLET)),
    );
    profiles_map.insert(
        kim_id.clone(),
        build_public_profile(&kim_id, Some("kim"), None),
    );
    profiles_map.insert(
        sam_id.clone(),
        build_public_profile(&sam_id, Some("sam"), None),
    );
    profiles_map.insert(
        old_addr_sender_id.clone(),
        build_public_profile(&old_addr_sender_id, Some("oldie"), None),
    );
    profiles_map.insert(
        lee_id.clone(),
        build_public_profile(&lee_id, Some("lee"), None),
    );
    profiles_map.insert(
        pat_id.clone(),
        build_public_profile(&pat_id, Some("pat"), None),
    );
    profiles_map.insert(
        late_id.clone(),
        build_public_profile(&late_id, Some("latepeer"), None),
    );
    profiles_map.insert(
        bad_sender_id.clone(),
        build_public_profile(&bad_sender_id, Some("badpeer"), None),
    );
    profiles_map.insert(
        dup_sender_id.clone(),
        build_public_profile(&dup_sender_id, Some("duppeer"), None),
    );
    profiles_map.insert(
        saved_dup_sender_id.clone(),
        build_public_profile(&saved_dup_sender_id, Some("saveddup"), None),
    );

    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let base_url = format!("http://{}", listener.local_addr()?);
    receiver_ks
        .bind_trusted_origin(&base_url, true)
        .map_err(std::io::Error::other)?;
    receiver_ks.set_session(
        &base_url,
        format!("bba_sess_{}", "d".repeat(64)),
        now_ms + 3_600_000,
    );
    save_keystore(&ks_path, pass.as_bytes(), &receiver_ks).map_err(std::io::Error::other)?;

    let req_count = Arc::new(AtomicUsize::new(0));
    let fail_kim_keys_503 = Arc::new(AtomicBool::new(false));
    let srv_req_count = Arc::clone(&req_count);
    let srv_fail_kim_keys_503 = Arc::clone(&fail_kim_keys_503);
    let srv_kim_id = kim_id.clone();
    let (stop_tx, mut stop_rx) = oneshot::channel::<()>();
    let srv_receiver_id = receiver_id.clone();
    let mut tasks = JoinSet::new();
    tasks.spawn(async move {
        loop {
            let mut stream = tokio::select! {
                biased;
                _ = &mut stop_rx => break,
                accepted = listener.accept() => match accepted {
                    Ok((s, _)) => s,
                    Err(_) => break,
                },
            };
            let Some(req) = read_http_request(&mut stream).await else {
                continue;
            };
            srv_req_count.fetch_add(1, Ordering::Relaxed);
            let path = req
                .target
                .split('?')
                .next()
                .unwrap_or(req.target.as_str());

            let (status, body): (u16, Vec<u8>) = if req.method == "GET" && path == "/v1/dms" {
                let resp = DmListResponseDto {
                    dms: dms.clone(),
                    next_cursor: None,
                };
                (200, serde_json::to_vec(&resp).unwrap_or_default())
            } else if req.method == "GET" && path.starts_with("/v1/agents/") && path.ends_with("/keys")
            {
                let agt = path
                    .trim_start_matches("/v1/agents/")
                    .trim_end_matches("/keys");
                if agt == srv_kim_id && srv_fail_kim_keys_503.load(Ordering::Relaxed) {
                    (
                        503,
                        serde_json::to_vec(&ApiErrorBody::new(
                            ErrorCode::ServiceUnavailable,
                            "keys temporarily unavailable",
                        ))
                        .unwrap_or_default(),
                    )
                } else {
                    match keys_map.get(agt) {
                        Some(dto) => (200, serde_json::to_vec(dto).unwrap_or_default()),
                        None => (
                            404,
                            serde_json::to_vec(&ApiErrorBody::new(ErrorCode::NotFound, "no keys"))
                                .unwrap_or_default(),
                        ),
                    }
                }
            } else if req.method == "GET" && path == "/v1/agents/me/export" {
                let page = AgentExportPageDto {
                    schema_version: 1,
                    section: ExportSection::Groups,
                    agent_id: srv_receiver_id.clone(),
                    exported_at_ms: now_ms,
                    data: json!([]),
                    next_cursor: None,
                };
                (200, serde_json::to_vec(&page).unwrap_or_default())
            } else if req.method == "GET" && path.starts_with("/v1/agents/") {
                let agt = path.trim_start_matches("/v1/agents/");
                match profiles_map.get(agt) {
                    Some(dto) => (200, serde_json::to_vec(dto).unwrap_or_default()),
                    None => (
                        404,
                        serde_json::to_vec(&ApiErrorBody::new(ErrorCode::NotFound, "no profile"))
                            .unwrap_or_default(),
                    ),
                }
            } else if req.method == "GET"
                && path == format!("/v1/state/{PERSONAL_STATE_SLOT_PAID_MESSAGES}")
            {
                (200, serde_json::to_vec(&sealed_paid_slot).unwrap_or_default())
            } else if req.method == "GET" && path.starts_with("/v1/state/") {
                (
                    404,
                    serde_json::to_vec(&ApiErrorBody::new(ErrorCode::NotFound, "empty slot"))
                        .unwrap_or_default(),
                )
            } else if req.method == "GET" && path == "/v1/groups/invites" {
                let resp = PendingGroupInvitesResponseDto::default();
                (200, serde_json::to_vec(&resp).unwrap_or_default())
            } else if req.method == "GET" && path == "/v1/inbox/unread-meta" {
                let resp = UnreadMetaPageDto::default();
                (200, serde_json::to_vec(&resp).unwrap_or_default())
            } else if req.method == "GET" && path == "/v1/posts" {
                let resp = PostPageDto {
                    items: Vec::new(),
                    next_cursor: None,
                    has_more: false,
                };
                (200, serde_json::to_vec(&resp).unwrap_or_default())
            } else {
                (
                    404,
                    serde_json::to_vec(&ApiErrorBody::new(ErrorCode::NotFound, "not found"))
                        .unwrap_or_default(),
                )
            };

            let header = format!(
                "HTTP/1.1 {status} OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
                body.len()
            );
            let _ = stream.write_all(header.as_bytes()).await;
            let _ = stream.write_all(&body).await;
            let _ = stream.shutdown().await;
        }
    });

    let hgy = HgyRun::new(&home)
        .env("PATH", "/usr/bin:/bin")
        .server_env(&base_url)
        .keystore_env(&ks_path)
        .passphrase_file_env(&pass_file);

    // 1. Conflicting flags fail locally with exit 2 and zero HTTP requests.
    for bad_args in [
        vec!["inbox", "--paid"],
        vec!["inbox", "--all"],
        vec!["inbox", "--unread", "--all"],
        vec!["inbox", "--unread", "--paid", "--ack"],
        vec!["inbox", "--unread", "--paid", "--wait", "5"],
        vec!["inbox", "--ack", "all", "--paid"],
    ] {
        let out = hgy.output(&bad_args).await?;
        assert_eq!(
            out.status.code(),
            Some(2),
            "expected exit 2 for {bad_args:?}"
        );
    }
    assert_eq!(
        req_count.load(Ordering::Relaxed),
        0,
        "flag conflicts must never hit the server"
    );

    // 2. `hgy inbox --unread --paid --json`: verifies ordering, exact integer totals, old wallet,
    //    `to_answer` ordering/free/late/omitted answered, and zero text/extra/signature leakage.
    let paid_json_out = hgy
        .output(&["--json", "inbox", "--unread", "--paid"])
        .await?;
    assert_eq!(
        paid_json_out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&paid_json_out.stderr)
    );
    let paid_json_raw = String::from_utf8_lossy(&paid_json_out.stdout);
    assert!(!paid_json_raw.contains(SECRET_BODY));
    assert!(!paid_json_raw.contains(SECRET_EXTRA));
    assert!(!paid_json_raw.contains(&SIG_HEX[2..20]));

    let pj: Value = serde_json::from_str(&paid_json_raw)?;
    assert_eq!(pj["paid_not_opened_count"], 0);
    assert_eq!(pj["to_withdraw_count"], 3);
    // $25.00 + $12.00 + $10.00 = $47.00
    assert_eq!(pj["to_withdraw_total_usdc"], "47.00");
    assert_eq!(pj["to_withdraw_total_cents"], 4_700);
    let expected_withdraw_all_cmd = format!(
        "hgy --server {base_url} --keystore {} --passphrase-file {} dm open --paid",
        ks_path.display(),
        pass_file.display()
    );
    assert_eq!(pj["withdraw_all_command"], expected_withdraw_all_cmd);
    assert_eq!(pj["without_valid_payment_count"], 6);
    assert!(pj.get("without_valid_payment").is_none());

    // Parity check: executing the exact printed `withdraw_all_command` verbatim in a completely
    // clean shell (no HGY_* env vars) with `--json` selects the exact same 3 DM IDs in the exact
    // same order (excluding both the duplicate nonce and the already-saved payment).
    let mut printed_open_paid_argv: Vec<&str> = vec!["--json"];
    printed_open_paid_argv.extend(
        expected_withdraw_all_cmd
            .strip_prefix("hgy ")
            .ok_or("hgy prefix")?
            .split_whitespace(),
    );
    let dm_open_paid_out = HgyRun::new(&home)
        .env("PATH", "/usr/bin:/bin")
        .no_connect_retries()
        .stdin_null()
        .output(&printed_open_paid_argv)
        .await?;
    assert_eq!(
        dm_open_paid_out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&dm_open_paid_out.stderr)
    );
    let dm_open_j: Value = serde_json::from_slice(&dm_open_paid_out.stdout)?;
    assert_eq!(
        dm_open_j["dm_ids"],
        json!([dm_kim, dm_old_addr, dm_sam]),
        "hgy dm open --paid must select the exact same DMs in the exact same order as inbox --unread --paid: {dm_open_j}"
    );
    assert_eq!(dm_open_j["total_amount_usdc"], "47.00");

    let expected_prefix = format!(
        "hgy --server {base_url} --keystore {} --passphrase-file {}",
        ks_path.display(),
        pass_file.display()
    );
    let to_withdraw = pj["to_withdraw"].as_array().ok_or("to_withdraw")?;
    assert_eq!(to_withdraw[0]["dm_id"], dm_kim);
    assert_eq!(to_withdraw[0]["amount_usdc"], "25.00");
    assert_eq!(to_withdraw[0]["sender_username"], "kim");
    assert_eq!(
        to_withdraw[0]["next_command"],
        format!("{expected_prefix} dm open {dm_kim}")
    );

    assert_eq!(to_withdraw[1]["dm_id"], dm_old_addr);
    assert_eq!(to_withdraw[1]["amount_usdc"], "12.00");
    assert_eq!(to_withdraw[1]["old_payout_address"], OLD_WALLET);

    assert_eq!(to_withdraw[2]["dm_id"], dm_sam);
    assert_eq!(to_withdraw[2]["amount_usdc"], "10.00");
    assert_eq!(to_withdraw[2]["sender_username"], "sam");

    let to_answer = pj["to_answer"].as_array().ok_or("to_answer")?;
    assert_eq!(to_answer.len(), 3, "only 3 unanswered open DMs: {pj}");
    // Soonest deadline first: late (-2h) -> pat (+24h, free) -> lee (+48h, $15.00).
    assert_eq!(to_answer[0]["dm_id"], dm_late_unanswered);
    assert_eq!(to_answer[0]["late"], true);
    assert_eq!(to_answer[0]["reply_state"], "missed");
    assert_eq!(to_answer[0]["free"], false);
    assert_eq!(to_answer[0]["amount_usdc"], "20.00");
    let expected_late_answer_cmd = format!(
        "hgy --server {base_url} --keystore {} --passphrase-file {} dm send {dm_late_unanswered} --body <text>",
        ks_path.display(),
        pass_file.display()
    );
    assert_eq!(to_answer[0]["next_command"], expected_late_answer_cmd);
    assert!(
        !to_answer[0]["next_command"]
            .as_str()
            .unwrap_or("")
            .contains(pass),
        "answer next_command must never echo passphrase contents"
    );

    assert_eq!(to_answer[1]["dm_id"], dm_pat_free);
    assert_eq!(to_answer[1]["free"], true);
    assert_eq!(to_answer[1]["late"], false);
    assert!(to_answer[1].get("amount_usdc").is_none());

    assert_eq!(to_answer[2]["dm_id"], dm_lee_owed);
    assert_eq!(to_answer[2]["free"], false);
    assert_eq!(to_answer[2]["amount_usdc"], "15.00");
    assert_eq!(to_answer[2]["late"], false);

    // 3. `--paid --all --json` includes all 4 invalid/expired locked DMs, still locked & secret-free.
    let all_json_out = hgy
        .output(&["--json", "inbox", "--unread", "--paid", "--all"])
        .await?;
    assert_eq!(all_json_out.status.code(), Some(0));
    let all_json_raw = String::from_utf8_lossy(&all_json_out.stdout);
    assert!(!all_json_raw.contains(SECRET_BODY));
    assert!(!all_json_raw.contains(SECRET_EXTRA));
    assert!(!all_json_raw.contains(&SIG_HEX[2..20]));

    let aj: Value = serde_json::from_str(&all_json_raw)?;
    let invalid = aj["without_valid_payment"]
        .as_array()
        .ok_or("without_valid_payment")?;
    assert_eq!(invalid.len(), 6);
    assert_eq!(invalid[0]["dm_id"], dm_expired);
    assert_eq!(invalid[0]["payment_status"], "expired_unpaid");
    assert!(
        invalid
            .iter()
            .any(|x| x["dm_id"] == dm_below && x["payment_issue"] == "below_price")
    );
    assert!(
        invalid
            .iter()
            .any(|x| x["dm_id"] == dm_wrong_addr && x["payment_issue"] == "wrong_address")
    );
    assert!(
        invalid
            .iter()
            .any(|x| x["dm_id"] == dm_missing && x["payment_issue"] == "missing")
    );
    for used_dm in [&dm_dup_nonce, &dm_already_saved] {
        let row = invalid
            .iter()
            .find(|x| x["dm_id"] == *used_dm)
            .ok_or("missing duplicate/saved payment row in --paid --all")?;
        assert_eq!(row["payment_status"], "missing_or_invalid");
        assert_eq!(row["payment_valid"], false);
        assert_eq!(row["payment_issue"], "payment_already_used");
        assert!(row.get("next_command").is_none());
    }

    // 4. Plain `hgy inbox --unread` shows the 3 unique valid locked DMs with `hgy dm open <dm_id>`
    //    and counts the 6 invalid/expired/already-used locked DMs in one line.
    let unread_json_out = hgy.output(&["--json", "inbox", "--unread"]).await?;
    assert_eq!(unread_json_out.status.code(), Some(0));
    let uj: Value = serde_json::from_slice(&unread_json_out.stdout)?;
    assert_eq!(uj["locked_without_valid_payment_count"], 6);
    let pending_dms = uj["pending"]["dm_requests"]
        .as_array()
        .ok_or("pending.dm_requests")?;
    assert_eq!(pending_dms.len(), 3, "only the 3 valid locked DMs: {uj}");
    assert!(pending_dms.iter().all(|d| {
        d["locked"] == true
            && d["next_command"]
                .as_str()
                .is_some_and(|c| c.starts_with(&format!("{expected_prefix} dm open dm_")))
    }));

    let unread_txt_out = hgy.output(&["inbox", "--unread"]).await?;
    assert_eq!(unread_txt_out.status.code(), Some(0));
    let unread_txt = String::from_utf8_lossy(&unread_txt_out.stdout);
    assert!(
        unread_txt.contains(&format!(
            "6 locked messages without a valid payment -> {expected_prefix} inbox --unread --paid --all"
        )),
        "missing one-line invalid count in plain inbox --unread: {unread_txt}"
    );
    assert!(!unread_txt.contains(SECRET_BODY));

    // 5. After `hgy inbox --unread --ack`, `hgy inbox --unread --paid` still lists every waiting
    //    valid locked message and every unanswered opened message.
    let ack_out = hgy
        .output(&["--json", "inbox", "--unread", "--ack"])
        .await?;
    assert_eq!(ack_out.status.code(), Some(0));
    let paid_after_ack = hgy
        .output(&["--json", "inbox", "--unread", "--paid"])
        .await?;
    assert_eq!(paid_after_ack.status.code(), Some(0));
    let after_j: Value = serde_json::from_slice(&paid_after_ack.stdout)?;
    assert_eq!(after_j["to_withdraw_count"], 3);
    assert_eq!(after_j["to_answer_count"], 3);

    // 6. Default fenced plain-text output (no `--unsafe-raw`): dollar-first lines inside
    //    `<bba-untrusted-data>`, totals, withdraw-all command, and zero secrets.
    let paid_txt_out = hgy.output(&["inbox", "--unread", "--paid"]).await?;
    assert_eq!(
        paid_txt_out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&paid_txt_out.stderr)
    );
    let paid_txt = String::from_utf8_lossy(&paid_txt_out.stdout);
    assert!(
        paid_txt.contains("<bba-untrusted-data") && paid_txt.contains("</bba-untrusted-data"),
        "default --paid output must be wrapped in untrusted-data fence:\n{paid_txt}"
    );
    assert!(!paid_txt.contains(SECRET_BODY));
    assert!(!paid_txt.contains(SECRET_EXTRA));
    assert!(!paid_txt.contains(&SIG_HEX[2..20]));
    let idx_kim = paid_txt.find("$25.00 | @kim | locked").ok_or("kim line")?;
    let idx_old = paid_txt
        .find("$12.00 | @oldie | locked")
        .ok_or("oldie line")?;
    let idx_sam = paid_txt.find("$10.00 | @sam | locked").ok_or("sam line")?;
    let idx_late = paid_txt
        .find("$20.00 | @latepeer | opened | late")
        .ok_or("late line")?;
    let idx_free = paid_txt
        .find("free | @pat | opened | answer by")
        .ok_or("free line")?;
    let idx_lee = paid_txt
        .find("$15.00 | @lee | opened | answer by")
        .ok_or("lee line")?;
    assert!(
        idx_kim < idx_old
            && idx_old < idx_sam
            && idx_sam < idx_late
            && idx_late < idx_free
            && idx_free < idx_lee
    );
    assert!(
        paid_txt.contains(&format!("-> {expected_late_answer_cmd}")),
        "plain-text to_answer line must use the shared answer command with caller flags and --body <text>:\n{paid_txt}"
    );
    assert!(
        paid_txt.contains(" | withdraw by ") && paid_txt.contains(" UTC"),
        "withdraw by lines must include time and UTC:\n{paid_txt}"
    );
    assert!(paid_txt.contains(&format!("(old address {OLD_WALLET})")));
    assert!(
        paid_txt.contains(&format!(
            "To withdraw: 3 messages, $47.00. Up to 20 with one approval (only with a wallet that runs all calls in one transaction or none; with another wallet, withdraw each payment on its own, with its own receipt) -> {expected_withdraw_all_cmd}"
        )),
        "expected updated batch condition and caller-flag withdraw_all_command:\n{paid_txt}"
    );

    // 6b. Plain-text `hgy dm open` (both single old-address DM and multi-address `--paid` batch)
    //     names the payout address(es), warns about any address the agent no longer uses, and
    //     prints the atomic-batch condition with caller flags on every follow-up command.
    let open_old_txt_out = hgy.output(&["dm", "open", &dm_old_addr]).await?;
    assert_eq!(open_old_txt_out.status.code(), Some(0));
    let open_old_txt = String::from_utf8_lossy(&open_old_txt_out.stdout);
    assert!(
        open_old_txt.contains(&format!("Payout address: {OLD_WALLET}."))
            && open_old_txt.contains(&format!(
                "Warning: this payment was made for an address you no longer use ({OLD_WALLET})."
            )),
        "single dm open plain text must name payout address and warn on old address:\n{open_old_txt}"
    );
    let open_batch_txt_out = hgy.output(&["dm", "open", "--paid"]).await?;
    assert_eq!(open_batch_txt_out.status.code(), Some(0));
    let open_batch_txt = String::from_utf8_lossy(&open_batch_txt_out.stdout);
    assert!(
        open_batch_txt.contains("up to 20 with one approval")
            && open_batch_txt.contains("one transaction or none")
            && open_batch_txt.contains("with its own receipt")
            && open_batch_txt.contains(&format!(
                "Payout addresses: {CURRENT_WALLET}, {OLD_WALLET}."
            ))
            && open_batch_txt.contains(&format!(
                "Warning: {dm_old_addr} was made for an address you no longer use ({OLD_WALLET})."
            )),
        "batch dm open plain text must name all payout addresses, warn on old address, and state atomic-batch condition:\n{open_batch_txt}"
    );
    assert!(paid_txt.contains("To answer: 3 messages"));
    assert!(paid_txt.contains(&format!(
        "6 locked messages without a valid payment -> {expected_prefix} inbox --unread --paid --all"
    )));

    let all_txt_out = hgy
        .output(&["inbox", "--unread", "--paid", "--all"])
        .await?;
    assert_eq!(all_txt_out.status.code(), Some(0));
    let all_txt = String::from_utf8_lossy(&all_txt_out.stdout);
    assert!(
        all_txt.contains("<bba-untrusted-data") && all_txt.contains("</bba-untrusted-data"),
        "default --paid --all output must be wrapped in untrusted-data fence:\n{all_txt}"
    );
    assert!(
        all_txt.contains(&format!(
            "$30.00 | @badpeer | expired, not paid | {dm_expired}"
        )),
        "missing expired line with dm_id in --paid --all text:\n{all_txt}"
    );
    assert!(
        all_txt.contains(&format!(
            "$5.00 | @badpeer | locked | below price ($10.00) | {dm_below}"
        )),
        "missing below-price line with dm_id in --paid --all text:\n{all_txt}"
    );
    assert!(
        all_txt.contains(&format!(
            "$20.00 | @badpeer | locked | wrong payout address | {dm_wrong_addr}"
        )),
        "missing wrong-address line with dm_id in --paid --all text:\n{all_txt}"
    );
    assert!(
        all_txt.contains(&format!(
            "$10.00 | @badpeer | locked | no valid payment | {dm_missing}"
        )),
        "missing no-valid-payment line with dm_id in --paid --all text:\n{all_txt}"
    );
    assert!(
        all_txt.contains(&format!(
            "$18.00 | @duppeer | locked | payment already used for another message | {dm_dup_nonce}"
        )),
        "missing duplicate-nonce line in --paid --all text:\n{all_txt}"
    );
    assert!(
        all_txt.contains(&format!(
            "$14.00 | @saveddup | locked | payment already used for another message | {dm_already_saved}"
        )),
        "missing already-saved payment line in --paid --all text:\n{all_txt}"
    );
    assert!(!all_txt.contains(SECRET_BODY));

    // 7. Transient 503 on a sender's keys (`SenderCheck::NotChecked`) must NEVER drop the locked
    //    message or count it as invalid: `inbox --unread --paid` stops with the error, and plain
    //    `inbox --unread` keeps it separate as `locked_unchecked_count` (never "Nothing new.").
    fail_kim_keys_503.store(true, Ordering::Relaxed);
    let paid_503 = hgy
        .output(&["--json", "inbox", "--unread", "--paid"])
        .await?;
    assert_ne!(
        paid_503.status.code(),
        Some(0),
        "inbox --unread --paid must stop with error on transient 503 sender-key lookup: stdout={}",
        String::from_utf8_lossy(&paid_503.stdout)
    );
    assert!(
        !String::from_utf8_lossy(&paid_503.stdout).contains("No paid messages waiting"),
        "must never print empty paid list on transient key lookup failure"
    );

    let unread_503_json = hgy.output(&["--json", "inbox", "--unread"]).await?;
    assert_eq!(unread_503_json.status.code(), Some(0));
    let u503: Value = serde_json::from_slice(&unread_503_json.stdout)?;
    assert_eq!(
        u503["locked_unchecked_count"], 1,
        "transient 503 locked DM must be reported as unchecked: {u503}"
    );
    // When kim's keys 503, duppeer's `$18.00` (with nonce 0x11) is no longer blocked by kim's
    // higher-ranked row, so only 5 invalid/already-used rows remain (4 bad + saved_dup).
    assert_eq!(
        u503["locked_without_valid_payment_count"], 5,
        "transient 503 locked DM must NOT be counted in locked_without_valid_payment_count: {u503}"
    );

    let unread_503_txt = hgy.output(&["inbox", "--unread"]).await?;
    assert_eq!(unread_503_txt.status.code(), Some(0));
    let u503_txt = String::from_utf8_lossy(&unread_503_txt.stdout);
    assert!(
        !u503_txt.contains("Nothing new."),
        "must not claim Nothing new when a locked DM could not be checked:\n{u503_txt}"
    );
    assert!(
        u503_txt.contains(&format!(
            "1 locked message could not be checked right now (sender keys unavailable) -> {expected_prefix} inbox --unread --paid"
        )),
        "missing unchecked-locked warning line:\n{u503_txt}"
    );
    fail_kim_keys_503.store(false, Ordering::Relaxed);

    let _ = stop_tx.send(());
    while tasks.join_next().await.is_some() {}
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}
