//! Locked paid-message opening inspection tests: verifies sender, dollar amount, last day, and
//! validity extraction across valid, expired, below-price, wrong-address, missing, changed-wallet,
//! and paid-not-opened openings while proving body text, extra_fields, and EIP-3009 signatures
//! never surface in the returned metadata, text line, or JSON fields.

use bba_cli::mls_payload_codec::prepare_sealed_opening_or_note_bytes;
use bba_cli::paid_dm_lock::{
    LockedOpeningPaymentStatus, LockedPaymentIssue, format_locked_opening_text_line,
    format_utc_day_month_time, inspect_verified_locked_opening_bytes,
    is_dm_request_locked_for_receiver, locked_opening_to_json_fields,
};
use bba_proto::{
    AttachedPaymentTermsDto, BASE_MAINNET_CAIP2_NETWORK, BASE_MAINNET_USDC_ADDRESS, DmStatus,
    DmViewDto, IdKind, MlsMetadataValue, PAYMENT_COMMITMENT_TYPE, PaymentCommitment,
    format_typed_id,
};
use serde_json::{Map, Value, json};

const PAYER: &str = "0x1111111111111111111111111111111111111111";
const PAYEE: &str = "0x2222222222222222222222222222222222222222";
const OTHER: &str = "0x3333333333333333333333333333333333333333";
const NONCE: &str = "0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const SIG_HEX: &str = "0xbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbcccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc1b";
const SECRET_BODY: &str = "TOP_SECRET_STRANGER_TEXT_MUST_STAY_LOCKED_99182";
const SECRET_EXTRA: &str = "EXTRA_FIELD_SECRET_MUST_STAY_LOCKED_77421";

// 2027-01-07T12:00:00Z in Unix seconds.
const JAN_7_2027_SECS: u64 = 1_799_323_200;
const JAN_1_2027_SECS: u64 = 1_798_804_800;

fn sample_commitment(
    to: &str,
    value_atomic: u64,
    valid_after: u64,
    valid_before: u64,
) -> PaymentCommitment {
    PaymentCommitment {
        commitment_type: PAYMENT_COMMITMENT_TYPE.to_string(),
        network: BASE_MAINNET_CAIP2_NETWORK.to_string(),
        asset: BASE_MAINNET_USDC_ADDRESS.to_string(),
        from: PAYER.to_string(),
        to: to.to_string(),
        value: value_atomic.to_string(),
        valid_after,
        valid_before,
        nonce: NONCE.to_string(),
        signature: SIG_HEX.to_string(),
    }
}

fn sample_terms(price_cents: u64) -> AttachedPaymentTermsDto {
    AttachedPaymentTermsDto {
        price_cents,
        within_hours: 72,
        payout_address: PAYEE.to_string(),
    }
}

#[test]
fn valid_locked_opening_returns_amount_day_and_validity_without_text_or_signature() {
    let dm_id = format_typed_id(IdKind::Dm, 42);
    let sender_id = format_typed_id(IdKind::Agent, 7);
    let pc = sample_commitment(PAYEE, 10_000_000, 0, JAN_7_2027_SECS);
    let extras = vec![(
        "secret_note".to_string(),
        MlsMetadataValue::String(SECRET_EXTRA.to_string()),
    )];
    let (_, sealed_bytes) =
        prepare_sealed_opening_or_note_bytes(SECRET_BODY, &extras, Some(&pc), None)
            .expect("frame opening");

    let info = inspect_verified_locked_opening_bytes(
        &dm_id,
        &sender_id,
        Some(&sample_terms(1_000)),
        &sealed_bytes,
        Some(PAYEE),
        false,
        JAN_1_2027_SECS,
    );

    assert_eq!(info.status, LockedOpeningPaymentStatus::LockedValid);
    assert_eq!(info.issue, None);
    assert_eq!(info.amount_atomic, Some(10_000_000));
    assert_eq!(info.amount_cents, Some(1_000));
    assert_eq!(info.payable_amount_cents(), Some(1_000));
    assert_eq!(info.amount_display.as_deref(), Some("$10.00"));
    assert_eq!(info.valid_before_ms, Some(JAN_7_2027_SECS * 1_000));
    assert_eq!(info.old_payout_address, None);
    assert_eq!(
        format_utc_day_month_time(JAN_7_2027_SECS * 1_000),
        "7 Jan 12:00 UTC"
    );

    let line = format_locked_opening_text_line(&info, Some("sam"));
    assert_eq!(
        line,
        format!("$10.00 | @sam | locked | withdraw by 7 Jan 12:00 UTC -> hgy dm open {dm_id}")
    );
    assert!(!line.contains(SECRET_BODY));
    assert!(!line.contains(SECRET_EXTRA));
    assert!(!line.contains(&SIG_HEX[2..20]));

    let mut obj = Map::new();
    obj.insert("body".into(), json!(SECRET_BODY));
    obj.insert("extra_fields".into(), json!(SECRET_EXTRA));
    obj.insert("payment_commitment".into(), json!({ "signature": SIG_HEX }));
    locked_opening_to_json_fields(&info, &mut obj);
    let json_text = Value::Object(obj.clone()).to_string();
    assert_eq!(obj["locked"], json!(true));
    assert_eq!(obj["payment_status"], json!("locked_valid"));
    assert_eq!(obj["payment_valid"], json!(true));
    assert_eq!(obj["amount_usdc"], json!("10.00"));
    assert_eq!(obj["amount_cents"], json!(1_000));
    assert_eq!(obj["valid_before"], json!(JAN_7_2027_SECS));
    assert_eq!(obj["next_command"], json!(format!("hgy dm open {dm_id}")));
    assert!(!obj.contains_key("body"));
    assert!(!obj.contains_key("extra_fields"));
    assert!(!obj.contains_key("payment_commitment"));
    assert!(!json_text.contains(SECRET_BODY));
    assert!(!json_text.contains(SECRET_EXTRA));
    assert!(!json_text.contains(&SIG_HEX[2..20]));
}

#[test]
fn invalid_expired_changed_wallet_and_paid_not_opened_states_classify_cleanly() {
    let dm_id = format_typed_id(IdKind::Dm, 43);
    let sender_id = format_typed_id(IdKind::Agent, 8);
    let terms = sample_terms(1_000);

    // 1. Missing payment (plain text opening).
    let missing = inspect_verified_locked_opening_bytes(
        &dm_id,
        &sender_id,
        Some(&terms),
        SECRET_BODY.as_bytes(),
        Some(PAYEE),
        false,
        JAN_1_2027_SECS,
    );
    assert_eq!(missing.status, LockedOpeningPaymentStatus::MissingOrInvalid);
    assert_eq!(missing.issue, Some(LockedPaymentIssue::Missing));
    assert_eq!(missing.payable_amount_atomic(), None);
    assert_eq!(
        format_locked_opening_text_line(&missing, Some("kim")),
        format!("$10.00 | @kim | locked | no valid payment | {dm_id}")
    );

    // 1b. Missing payment with no terms/amount -> leading `locked | ... | <dm_id>`.
    let missing_no_terms = inspect_verified_locked_opening_bytes(
        &dm_id,
        &sender_id,
        None,
        SECRET_BODY.as_bytes(),
        Some(PAYEE),
        false,
        JAN_1_2027_SECS,
    );
    assert_eq!(
        format_locked_opening_text_line(&missing_no_terms, Some("kim")),
        format!("locked | @kim | no valid payment | {dm_id}")
    );

    // 2. Below price ($5.00 < $10.00).
    let below_pc = sample_commitment(PAYEE, 5_000_000, 0, JAN_7_2027_SECS);
    let (_, below_bytes) =
        prepare_sealed_opening_or_note_bytes(SECRET_BODY, &[], Some(&below_pc), None)
            .expect("frame below");
    let below = inspect_verified_locked_opening_bytes(
        &dm_id,
        &sender_id,
        Some(&terms),
        &below_bytes,
        Some(PAYEE),
        false,
        JAN_1_2027_SECS,
    );
    assert_eq!(below.status, LockedOpeningPaymentStatus::MissingOrInvalid);
    assert_eq!(below.issue, Some(LockedPaymentIssue::BelowPrice));
    assert_eq!(below.payable_amount_atomic(), None);
    assert_eq!(
        format_locked_opening_text_line(&below, Some("kim")),
        format!("$5.00 | @kim | locked | below price ($10.00) | {dm_id}")
    );

    // 3. Wrong payout address.
    let wrong_pc = sample_commitment(OTHER, 10_000_000, 0, JAN_7_2027_SECS);
    let (_, wrong_bytes) =
        prepare_sealed_opening_or_note_bytes(SECRET_BODY, &[], Some(&wrong_pc), None)
            .expect("frame wrong");
    let wrong = inspect_verified_locked_opening_bytes(
        &dm_id,
        &sender_id,
        Some(&terms),
        &wrong_bytes,
        Some(PAYEE),
        false,
        JAN_1_2027_SECS,
    );
    assert_eq!(wrong.status, LockedOpeningPaymentStatus::MissingOrInvalid);
    assert_eq!(wrong.issue, Some(LockedPaymentIssue::WrongAddress));

    // 4. Expired without receipt -> expired, not paid.
    let ok_pc = sample_commitment(PAYEE, 15_000_000, 0, JAN_7_2027_SECS);
    let (_, ok_bytes) = prepare_sealed_opening_or_note_bytes(SECRET_BODY, &[], Some(&ok_pc), None)
        .expect("frame ok");
    let expired = inspect_verified_locked_opening_bytes(
        &dm_id,
        &sender_id,
        Some(&terms),
        &ok_bytes,
        Some(PAYEE),
        false,
        JAN_7_2027_SECS + 1,
    );
    assert_eq!(expired.status, LockedOpeningPaymentStatus::ExpiredUnpaid);
    assert_eq!(expired.issue, Some(LockedPaymentIssue::Expired));
    assert_eq!(expired.payable_amount_atomic(), None);
    assert_eq!(
        format_locked_opening_text_line(&expired, Some("kim")),
        format!("$15.00 | @kim | expired, not paid | {dm_id}")
    );

    // 5. Receiver changed payout address since request -> still valid for old address, names old address.
    let moved = inspect_verified_locked_opening_bytes(
        &dm_id,
        &sender_id,
        Some(&terms),
        &ok_bytes,
        Some(OTHER),
        false,
        JAN_1_2027_SECS,
    );
    assert_eq!(moved.status, LockedOpeningPaymentStatus::LockedValid);
    assert_eq!(moved.old_payout_address.as_deref(), Some(PAYEE));
    let moved_line = format_locked_opening_text_line(&moved, Some("kim"));
    assert!(moved_line.contains(PAYEE), "got: {moved_line}");

    // 6. Receipt already saved (`paid, not opened`), even after valid_before passed.
    let paid = inspect_verified_locked_opening_bytes(
        &dm_id,
        &sender_id,
        Some(&terms),
        &ok_bytes,
        Some(PAYEE),
        true,
        JAN_7_2027_SECS + 3_600,
    );
    assert_eq!(paid.status, LockedOpeningPaymentStatus::PaidNotOpened);
    assert_eq!(paid.payable_amount_cents(), Some(1_500));
    assert_eq!(
        format_locked_opening_text_line(&paid, Some("kim")),
        format!("$15.00 | @kim | paid, not opened -> hgy dm open {dm_id}")
    );
}

#[test]
fn receiver_lock_predicate_tracks_request_attachment_and_open_status() {
    let sender = format_typed_id(IdKind::Agent, 1);
    let receiver = format_typed_id(IdKind::Agent, 2);
    let mut dm = DmViewDto {
        dm_id: format_typed_id(IdKind::Dm, 99),
        initiator_agent_id: sender.clone(),
        recipient_agent_id: receiver.clone(),
        status: DmStatus::PendingApproval,
        attached_payment: Some(sample_terms(1_000)),
        ..Default::default()
    };

    assert!(is_dm_request_locked_for_receiver(&dm, &receiver));
    assert!(!is_dm_request_locked_for_receiver(&dm, &sender));

    // Declined or expired paid requests stay locked.
    dm.status = DmStatus::Declined;
    assert!(is_dm_request_locked_for_receiver(&dm, &receiver));
    dm.status = DmStatus::Expired;
    assert!(is_dm_request_locked_for_receiver(&dm, &receiver));

    // Once opened (waive -> Active / WaivedPreSettlement), the lock clears.
    dm.status = DmStatus::WaivedPreSettlement;
    assert!(!is_dm_request_locked_for_receiver(&dm, &receiver));
    dm.status = DmStatus::Active;
    assert!(!is_dm_request_locked_for_receiver(&dm, &receiver));

    // Requests without attached_payment are not price-locked.
    dm.status = DmStatus::PendingApproval;
    dm.attached_payment = None;
    assert!(!is_dm_request_locked_for_receiver(&dm, &receiver));
}
