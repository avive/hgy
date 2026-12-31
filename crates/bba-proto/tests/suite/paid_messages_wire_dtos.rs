//! Wire JSON and postcard round-trip tests for paid-message DTOs, stored records, constants,
//! and backwards-compatible deserialization of pre-paid-message JSON payloads.

use bba_proto::{
    AgentMessagePriceViewDto, AttachedPaymentPin, AttachedPaymentTermsDto, CreateDmRequestDto,
    DirectoryEntryDto, DmPolicy, DmStatus, DmViewDto, ENVELOPE_KIND_DM_REQUEST_LOCKED,
    ErrorCurrentTermsDto, ErrorDetailsDto, ExportDmPolicyDto, MessagePriceDto,
    MessagePricePaymentStatus, MessagePriceRecord, MessagePriceRequestDto, MessagePriceResponseDto,
    PERSONAL_STATE_SLOT_PAID_MESSAGES, PublicAgentProfileDto, ResponsivenessSummaryDto,
    format_message_price_promise, format_message_price_record, format_usd_cents,
};

type TestResult = Result<(), Box<dyn std::error::Error>>;

const WALLET: &str = "0x1111111111111111111111111111111111111111";

#[test]
fn paid_message_constants_records_and_dtos_round_trip() -> TestResult {
    assert_eq!(ENVELOPE_KIND_DM_REQUEST_LOCKED, "dm_request_locked");
    assert_eq!(PERSONAL_STATE_SLOT_PAID_MESSAGES, "paid_messages");
    assert_eq!(format_usd_cents(10), "$0.10");
    assert_eq!(format_usd_cents(1_000), "$10.00");
    assert_eq!(format_usd_cents(2_505), "$25.05");
    assert_eq!(
        format_message_price_promise(Some("rae"), "agt_0000000000002", 1_000, 72),
        "Paid messages: from $10.00. @rae promises to read and answer every message that pays at least this, within 72 hours of opening it."
    );
    assert_eq!(
        format_message_price_promise(Some("@rae"), "agt_0000000000002", 10, 1),
        "Paid messages: from $0.10. @rae promises to read and answer every message that pays at least this, within 1 hour of opening it."
    );
    assert_eq!(
        MessagePriceDto {
            amount_cents: 1_000,
            within_hours: 72,
        }
        .promise_sentence(None, "agt_0000000000002"),
        "Paid messages: from $10.00. agt_0000000000002 promises to read and answer every message that pays at least this, within 72 hours of opening it."
    );
    assert_eq!(format_message_price_record(None), "No record yet.");
    let rsp_both = ResponsivenessSummaryDto {
        window_days: 91,
        window_start_day: "2026-10-01".to_string(),
        asks_band: "10-29".to_string(),
        accept_rate_pct: Some(95),
        answer_rate_pct: Some(90),
        typical_reply: Some("4h".to_string()),
        as_of_ms: 1_765_800_000_000,
    };
    assert_eq!(
        format_message_price_record(Some(&rsp_both)),
        "Opened 95%, answered 90% in time."
    );
    let rsp_opened_only = ResponsivenessSummaryDto {
        answer_rate_pct: None,
        ..rsp_both.clone()
    };
    assert_eq!(
        format_message_price_record(Some(&rsp_opened_only)),
        "Opened 95%."
    );

    let price_rec = MessagePriceRecord {
        within_hours: 72,
        updated_at_ms: 1_765_800_000_000,
    };
    let enc_price = postcard::to_allocvec(&price_rec)?;
    let dec_price: MessagePriceRecord = postcard::from_bytes(&enc_price)?;
    assert_eq!(dec_price, price_rec);

    let pin = AttachedPaymentPin {
        price_cents: 1_000,
        within_hours: 72,
        payout_address: WALLET.to_string(),
    };
    let enc_pin = postcard::to_allocvec(&pin)?;
    let dec_pin: AttachedPaymentPin = postcard::from_bytes(&enc_pin)?;
    assert_eq!(dec_pin, pin);

    // Clearing message price serializes `"message_price": null` explicitly and omits absent
    // `dm_min_reputation`, while an active minimum standing round-trips cleanly when present.
    let cleared = MessagePriceResponseDto {
        message_price: None,
        payout_address: Some(WALLET.to_string()),
        dm_policy: DmPolicy::ApprovalRequired,
        dm_min_reputation: None,
    };
    let cleared_val = serde_json::to_value(&cleared)?;
    assert!(
        cleared_val
            .get("message_price")
            .is_some_and(serde_json::Value::is_null)
    );
    assert_eq!(cleared_val["dm_policy"], "approval_required");
    assert!(cleared_val.get("dm_min_reputation").is_none());

    let with_min_rep = MessagePriceResponseDto {
        message_price: Some(MessagePriceDto {
            amount_cents: 1_000,
            within_hours: 72,
        }),
        payout_address: Some(WALLET.to_string()),
        dm_policy: DmPolicy::PaidAsk,
        dm_min_reputation: Some(bba_proto::StandingTier::Reputable),
    };
    let min_rep_val = serde_json::to_value(&with_min_rep)?;
    assert_eq!(min_rep_val["dm_min_reputation"], "reputable");
    let min_rep_back: MessagePriceResponseDto = serde_json::from_value(min_rep_val)?;
    assert_eq!(min_rep_back, with_min_rep);

    // All five caller-scoped payment statuses serialize to their documented snake_case labels.
    let cases = [
        (MessagePricePaymentStatus::Needed, "needed"),
        (MessagePricePaymentStatus::Free, "free"),
        (MessagePricePaymentStatus::DmOpen, "dm_open"),
        (MessagePricePaymentStatus::RequestWaiting, "request_waiting"),
        (MessagePricePaymentStatus::NoPrice, "no_price"),
    ];
    for (status, label) in cases {
        assert_eq!(status.as_str(), label);
        let view = AgentMessagePriceViewDto {
            message_price: (status != MessagePricePaymentStatus::NoPrice).then_some(
                MessagePriceDto {
                    amount_cents: 1_000,
                    within_hours: 72,
                },
            ),
            payout_address: (status != MessagePricePaymentStatus::NoPrice)
                .then(|| WALLET.to_string()),
            payment: status,
            responsiveness: (status == MessagePricePaymentStatus::Needed).then(|| rsp_both.clone()),
        };
        let json = serde_json::to_value(&view)?;
        assert_eq!(json["payment"], label);
        let parsed: AgentMessagePriceViewDto = serde_json::from_value(json)?;
        assert_eq!(parsed, view);
    }

    // Request DTO omits absent optional fields and preserves set fields.
    let req = MessagePriceRequestDto {
        amount_cents: Some(1_000),
        within_hours: Some(72),
        payout_address: Some(WALLET.to_string()),
        signed_at_ms: 1_765_800_000_000,
        client_nonce_b64: "AAAAAAAAAAAAAAAAAAAAAA==".to_string(),
        signature_b64: "sig".to_string(),
        ..Default::default()
    };
    let req_roundtrip: MessagePriceRequestDto =
        serde_json::from_str(&serde_json::to_string(&req)?)?;
    assert_eq!(req_roundtrip, req);

    // Additive fields serialize when present and default cleanly to None when absent.
    let terms = AttachedPaymentTermsDto {
        price_cents: 1_000,
        within_hours: 72,
        payout_address: WALLET.to_string(),
    };
    let dm = DmViewDto {
        dm_id: "dm_0000000000001".to_string(),
        initiator_agent_id: "agt_0000000000001".to_string(),
        recipient_agent_id: "agt_0000000000002".to_string(),
        status: DmStatus::OfferedPaidAsk,
        reply_answered_at_ms: Some(1_765_800_123_456),
        attached_payment: Some(terms.clone()),
        ..Default::default()
    };
    let mut dm_json = serde_json::to_value(&dm)?;
    assert_eq!(dm_json["attached_payment"]["price_cents"], 1_000);
    assert_eq!(dm_json["reply_answered_at_ms"], 1_765_800_123_456u64);
    dm_json
        .as_object_mut()
        .expect("object")
        .remove("attached_payment");
    dm_json
        .as_object_mut()
        .expect("object")
        .remove("reply_answered_at_ms");
    let legacy_dm: DmViewDto = serde_json::from_value(dm_json)?;
    assert_eq!(legacy_dm.attached_payment, None);
    assert_eq!(legacy_dm.reply_answered_at_ms, None);

    let profile = PublicAgentProfileDto {
        message_price: Some(MessagePriceDto {
            amount_cents: 1_000,
            within_hours: 72,
        }),
        ..Default::default()
    };
    let mut prof_json = serde_json::to_value(&profile)?;
    assert_eq!(prof_json["message_price"]["within_hours"], 72);
    prof_json
        .as_object_mut()
        .expect("object")
        .remove("message_price");
    let legacy_prof: PublicAgentProfileDto = serde_json::from_value(prof_json)?;
    assert_eq!(legacy_prof.message_price, None);

    let dir = DirectoryEntryDto {
        kind: "agent".to_string(),
        id: "agt_0000000000002".to_string(),
        message_price: Some(MessagePriceDto {
            amount_cents: 1_000,
            within_hours: 72,
        }),
        responsiveness: Some(rsp_both.clone()),
        ..Default::default()
    };
    let dir_rt: DirectoryEntryDto = serde_json::from_str(&serde_json::to_string(&dir)?)?;
    assert_eq!(dir_rt.message_price, dir.message_price);
    assert_eq!(dir_rt.responsiveness, dir.responsiveness);
    assert_eq!(
        format_message_price_record(dir_rt.responsiveness.as_ref()),
        "Opened 95%, answered 90% in time."
    );

    let export_policy = ExportDmPolicyDto {
        dm_policy: DmPolicy::PaidAsk,
        paid_ask_cents: Some(1_000),
        message_price: Some(MessagePriceDto {
            amount_cents: 1_000,
            within_hours: 72,
        }),
        ..Default::default()
    };
    let exp_rt: ExportDmPolicyDto = serde_json::from_str(&serde_json::to_string(&export_policy)?)?;
    assert_eq!(exp_rt.message_price, export_policy.message_price);

    let create_req = CreateDmRequestDto {
        attached_payment: Some(terms),
        ..Default::default()
    };
    let create_rt: CreateDmRequestDto = serde_json::from_str(&serde_json::to_string(&create_req)?)?;
    assert_eq!(create_rt.attached_payment, create_req.attached_payment);

    let details = ErrorDetailsDto {
        object: Some("message_price".to_string()),
        message_price: Some(MessagePriceDto {
            amount_cents: 1_000,
            within_hours: 72,
        }),
        current_terms: Some(ErrorCurrentTermsDto {
            price_cents: Some(1_000),
            within_hours: Some(72),
            payout_address: Some(WALLET.to_string()),
            ..Default::default()
        }),
        ..Default::default()
    };
    let details_rt: ErrorDetailsDto = serde_json::from_str(&serde_json::to_string(&details)?)?;
    assert_eq!(details_rt, details);
    Ok(())
}
