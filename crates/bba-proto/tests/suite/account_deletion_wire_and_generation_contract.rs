//! Contract tests for account-deletion wire DTOs, canonical decimal `deletion_generation`
//! validation, `ErrorCode::AccountDeletionPending`, `DirectPayKind` JSON/Postcard parity,
//! and backward-compatible additive `receipt_only` fields on `DmViewDto` & `GroupAccessPassDto`.
#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    reason = "wire contract test assertions"
)]

use bba_proto::{
    AccountDeletionBlockerDto, AccountDeletionBlockerKind, AccountDeletionImpactDto,
    AccountDeletionOwnedGroupOutcome, AccountDeletionOwnedGroupPreviewDto,
    AccountDeletionReceiptDto, AccountDeletionReceiptRequestDto, AccountDeletionReceiptState,
    AccountDeletionState, AccountDeletionStatusDto, AccountDeletionTombstoneImpactDto,
    AccountDeletionTrigger, CancelAccountDeletionRequestDto, CancelAccountDeletionResponseDto,
    CipherSuiteId, ConfirmAccountDeletionRequestDto, DirectPayKind,
    DirectPayReceiptLookupRequestDto, DmStatus, DmViewDto, ErrorCode, GroupAccessPassDto,
    GroupPayMode, RequestAccountDeletionRequestDto, RequestAccountDeletionResponseDto,
    RetryAccountDeletionNoticeRequestDto, TerminalReceiptReason, WIRE_PROTOCOL_VERSION,
    WIRE_PROTOCOL_VERSION_V2, WipeLocalAccountMode, WipeLocalAccountResultDto,
    format_deletion_generation, parse_deletion_generation,
};

fn assert_generation_serde_contract<T>(
    label: &str,
    build: impl Fn(String) -> T,
    extract: impl Fn(&T) -> &str,
) where
    T: serde::Serialize + serde::de::DeserializeOwned + PartialEq + std::fmt::Debug,
{
    let max_gen = format_deletion_generation(u64::MAX).unwrap();
    let valid = build(max_gen.clone());
    let valid_json = serde_json::to_string(&valid).expect("serialize valid u64::MAX generation");
    let roundtrip: T =
        serde_json::from_str(&valid_json).expect("deserialize valid u64::MAX generation");
    assert_eq!(roundtrip, valid, "{label} u64::MAX round-trip mismatch");
    assert_eq!(extract(&roundtrip), max_gen);

    let mut valid_val = serde_json::to_value(&valid).unwrap();
    for invalid in [
        "",
        "0",
        "00",
        "01",
        "0123",
        "+1",
        "-1",
        " 1",
        "1 ",
        "18446744073709551616",
        "999999999999999999999",
        "0x10",
        "12a",
    ] {
        let bad_dto = build(invalid.to_string());
        assert!(
            serde_json::to_string(&bad_dto).is_err(),
            "{label} serialize must reject invalid generation {invalid:?}"
        );
        valid_val["deletion_generation"] = serde_json::Value::String(invalid.to_string());
        assert!(
            serde_json::from_value::<T>(valid_val.clone()).is_err(),
            "{label} deserialize must reject invalid generation {invalid:?}"
        );
    }
}

#[test]
fn deletion_generation_canonical_decimal_contract() {
    assert!(format_deletion_generation(0).is_err());
    // High-bit u64 values beyond JavaScript's 2^53 - 1 safe integer limit round-trip losslessly.
    for val in [
        1u64,
        42,
        (1u64 << 53) + 1,
        7_538_397_413_376_000_001,
        u64::MAX,
    ] {
        let s = format_deletion_generation(val).unwrap();
        assert_eq!(parse_deletion_generation(&s), Ok(val));
    }

    for invalid in [
        "",
        "0",
        "00",
        "01",
        "0123",
        "+1",
        "-1",
        " 1",
        "1 ",
        "18446744073709551616", // u64::MAX + 1
        "999999999999999999999",
        "0x10",
        "12a",
    ] {
        assert!(
            parse_deletion_generation(invalid).is_err(),
            "expected rejection for invalid generation {invalid:?}"
        );
    }

    // Verify u64::MAX round-trip and checked Serde rejection on BOTH serialize & deserialize
    // across all 7 generation-bearing account-deletion DTOs.
    assert_generation_serde_contract(
        "RequestAccountDeletionResponseDto",
        |g| RequestAccountDeletionResponseDto {
            deletion_token: "ab".repeat(32),
            deletion_generation: g,
            expires_at_ms: 100,
            grace_period_days: 7,
        },
        |d| &d.deletion_generation,
    );
    assert_generation_serde_contract(
        "ConfirmAccountDeletionRequestDto",
        |g| ConfirmAccountDeletionRequestDto {
            deletion_generation: g,
            ..Default::default()
        },
        |d| &d.deletion_generation,
    );
    assert_generation_serde_contract(
        "RetryAccountDeletionNoticeRequestDto",
        |g| RetryAccountDeletionNoticeRequestDto {
            deletion_generation: g,
            ..Default::default()
        },
        |d| &d.deletion_generation,
    );
    assert_generation_serde_contract(
        "CancelAccountDeletionRequestDto",
        |g| CancelAccountDeletionRequestDto {
            deletion_generation: g,
            ..Default::default()
        },
        |d| &d.deletion_generation,
    );
    assert_generation_serde_contract(
        "CancelAccountDeletionResponseDto",
        |g| CancelAccountDeletionResponseDto {
            state: AccountDeletionState::Active,
            agent_id: "agt_0000000000001".to_string(),
            deletion_generation: g,
            cancelled_at_ms: 200,
            cancel_seq: 9,
        },
        |d| &d.deletion_generation,
    );
    assert_generation_serde_contract(
        "AccountDeletionStatusDto",
        |g| AccountDeletionStatusDto {
            state: AccountDeletionState::Pending,
            agent_id: "agt_0000000000001".to_string(),
            deletion_generation: Some(g),
            ..Default::default()
        },
        |d| d.deletion_generation.as_deref().unwrap(),
    );
    assert_generation_serde_contract(
        "AccountDeletionReceiptDto",
        |g| AccountDeletionReceiptDto {
            state: AccountDeletionReceiptState::Completed,
            server_origin: "https://hyperground.net".to_string(),
            agent_id: "agt_0000000000001".to_string(),
            deletion_generation: g,
            deleted_at_day_utc: "2026-12-15".to_string(),
            sentinel_seq: 7,
            sentinel_line_sha384_hex: "bb".repeat(48),
            signature_suite: CipherSuiteId::MlDsa87,
            server_key_id: "srv-key-1".to_string(),
            server_signature_b64: "CCCC".to_string(),
        },
        |d| &d.deletion_generation,
    );
}

#[test]
fn account_deletion_pending_error_code_properties() {
    let code = ErrorCode::AccountDeletionPending;
    assert_eq!(code.http_status(), 409);
    assert!(!code.default_retryable());
    assert_eq!(code.cli_exit_code(), 5);
    assert_eq!(code.wire_name(), "ACCOUNT_DELETION_PENDING");
    assert_eq!(code.doc_slug(), "account-deletion-pending");
    assert_eq!(
        serde_json::to_string(&code).unwrap(),
        "\"ACCOUNT_DELETION_PENDING\""
    );
}

#[test]
fn direct_pay_kind_json_and_u8_mappings() {
    assert_eq!(
        serde_json::to_string(&DirectPayKind::DmPaidAskSettle).unwrap(),
        "\"dm_paid_ask_settle\""
    );
    assert_eq!(
        serde_json::to_string(&DirectPayKind::DmPaidAskRefund).unwrap(),
        "\"dm_paid_ask_refund\""
    );
    assert_eq!(
        serde_json::to_string(&DirectPayKind::ChannelPaidAccess).unwrap(),
        "\"group_paid_access\""
    );
    assert_eq!(DirectPayKind::from_u8(0), None);
    assert_eq!(
        DirectPayKind::from_u8(1),
        Some(DirectPayKind::DmPaidAskSettle)
    );
    assert_eq!(
        DirectPayKind::from_u8(2),
        Some(DirectPayKind::DmPaidAskRefund)
    );
    assert_eq!(
        DirectPayKind::from_u8(3),
        Some(DirectPayKind::ChannelPaidAccess)
    );
    assert_eq!(
        DirectPayKind::from_u8(4),
        Some(DirectPayKind::CommunityAdmission)
    );
    assert_eq!(DirectPayKind::from_u8(5), Some(DirectPayKind::ItemPurchase));
    assert_eq!(DirectPayKind::from_u8(6), Some(DirectPayKind::ItemRefund));
    assert_eq!(DirectPayKind::from_u8(7), None);

    // Golden-bytes Postcard contract: `DirectPayKind` encodes as its numeric `u8` discriminant
    // (`1..=6`) when `!is_human_readable()` while JSON keeps the canonical `snake_case`
    // words and rejects numeric discriminants or unknown words.
    for (kind, expected_byte, expected_json) in [
        (
            DirectPayKind::DmPaidAskSettle,
            1u8,
            "\"dm_paid_ask_settle\"",
        ),
        (
            DirectPayKind::DmPaidAskRefund,
            2u8,
            "\"dm_paid_ask_refund\"",
        ),
        (
            DirectPayKind::ChannelPaidAccess,
            3u8,
            "\"group_paid_access\"",
        ),
        (
            DirectPayKind::CommunityAdmission,
            4u8,
            "\"community_admission\"",
        ),
        (DirectPayKind::ItemPurchase, 5u8, "\"item_purchase\""),
        (DirectPayKind::ItemRefund, 6u8, "\"item_refund\""),
    ] {
        let raw = postcard::to_allocvec(&kind).unwrap();
        assert_eq!(raw, vec![expected_byte]);
        assert_eq!(postcard::from_bytes::<DirectPayKind>(&raw).unwrap(), kind);
        assert_eq!(kind.hold_kind(), expected_byte + 2);
        assert_eq!(serde_json::to_string(&kind).unwrap(), expected_json);
        assert_eq!(
            serde_json::from_str::<DirectPayKind>(expected_json).unwrap(),
            kind
        );
    }
    assert!(postcard::from_bytes::<DirectPayKind>(&[0]).is_err());
    assert!(postcard::from_bytes::<DirectPayKind>(&[7]).is_err());
    assert!(serde_json::from_str::<DirectPayKind>("1").is_err());
    assert!(serde_json::from_str::<DirectPayKind>("\"channel_paid_access\"").is_err());
}

#[test]
fn dm_view_and_channel_pass_receipt_only_fields_are_strictly_additive() {
    let legacy_pass_json = r#"{
        "group_id": "grp_0000000000001",
        "agent_id": "agt_0000000000002",
        "mode": "pay_to_join",
        "amount_cents": 500,
        "asset": "USDC",
        "tx_hash": "0xabc",
        "paid_at_ms": 1700000000000
    }"#;
    let decoded_pass: GroupAccessPassDto = serde_json::from_str(legacy_pass_json).unwrap();
    assert!(!decoded_pass.receipt_only);
    assert_eq!(decoded_pass.terminal_receipt_reason, None);
    assert_eq!(decoded_pass.receipt_sha384_hex, None);

    // Default false/None fields are omitted on serialization so ordinary responses stay unchanged.
    let reencoded_pass = serde_json::to_value(&decoded_pass).unwrap();
    assert!(reencoded_pass.get("receipt_only").is_none());
    assert!(reencoded_pass.get("terminal_receipt_reason").is_none());
    assert!(reencoded_pass.get("receipt_sha384_hex").is_none());

    let terminal_pass = GroupAccessPassDto {
        receipt_only: true,
        terminal_receipt_reason: Some(TerminalReceiptReason::ChannelDeleted),
        receipt_sha384_hex: Some("aa".repeat(48)),
        ..decoded_pass
    };
    let terminal_val = serde_json::to_value(&terminal_pass).unwrap();
    assert_eq!(terminal_val["receipt_only"], true);
    assert_eq!(terminal_val["terminal_receipt_reason"], "group_deleted");
    assert_eq!(terminal_val["receipt_sha384_hex"], "aa".repeat(48));

    let legacy_dm_json = r#"{
        "dm_id": "dmr_0000000000001",
        "initiator_agent_id": "agt_0000000000001",
        "recipient_agent_id": "agt_0000000000002",
        "status": "expired",
        "created_at_ms": 1700000000000,
        "updated_at_ms": 1700000001000,
        "expires_at_ms": 1700000002000
    }"#;
    let decoded_dm: DmViewDto = serde_json::from_str(legacy_dm_json).unwrap();
    assert_eq!(decoded_dm.status, DmStatus::Expired);
    assert!(!decoded_dm.receipt_only);
    assert_eq!(decoded_dm.terminal_receipt_reason, None);
    assert_eq!(decoded_dm.receipt_sha384_hex, None);
    let reencoded_dm = serde_json::to_value(&decoded_dm).unwrap();
    assert!(reencoded_dm.get("receipt_only").is_none());
    assert!(reencoded_dm.get("terminal_receipt_reason").is_none());
    assert!(reencoded_dm.get("receipt_sha384_hex").is_none());
}

#[test]
fn account_deletion_dtos_match_wire_defaults_and_omission_rules() {
    let req = RequestAccountDeletionRequestDto::default();
    assert_eq!(req.protocol_version, WIRE_PROTOCOL_VERSION_V2);
    assert_eq!(req.signature_suite, CipherSuiteId::MlDsa87);

    let confirm = ConfirmAccountDeletionRequestDto::default();
    assert_eq!(confirm.protocol_version, WIRE_PROTOCOL_VERSION_V2);
    assert_eq!(confirm.signature_suite, CipherSuiteId::MlDsa87);

    let retry = RetryAccountDeletionNoticeRequestDto::default();
    assert_eq!(retry.protocol_version, WIRE_PROTOCOL_VERSION_V2);
    assert_eq!(retry.signature_suite, CipherSuiteId::MlDsa87);

    let cancel = CancelAccountDeletionRequestDto {
        deletion_generation: "7538397413376000001".to_string(),
        ..Default::default()
    };
    assert_eq!(cancel.protocol_version, WIRE_PROTOCOL_VERSION_V2);
    assert_eq!(cancel.signature_suite, CipherSuiteId::MlDsa87);
    let cancel_json = serde_json::to_value(&cancel).unwrap();
    assert!(cancel_json.get("email").is_none());
    assert_eq!(cancel_json["deletion_generation"], "7538397413376000001");

    let receipt_req = AccountDeletionReceiptRequestDto::default();
    assert_eq!(receipt_req.protocol_version, WIRE_PROTOCOL_VERSION);
    assert_eq!(receipt_req.signature_suite, CipherSuiteId::MlDsa87);

    let status = AccountDeletionStatusDto {
        agent_id: "agt_0000000000001".to_string(),
        blocking_reasons: vec![AccountDeletionBlockerDto {
            kind: AccountDeletionBlockerKind::LockedBounty,
            entity_id: "bty_0000000000009".to_string(),
            retryable: false,
        }],
        ..Default::default()
    };
    let status_val = serde_json::to_value(&status).unwrap();
    assert_eq!(status_val["state"], "active");
    assert_eq!(status_val["grace_period_days"], 7);
    assert!(status_val.get("deletion_generation").is_none());
    assert!(status_val.get("trigger").is_none());
    assert_eq!(status_val["blocking_reasons"][0]["kind"], "locked_bounty");
    assert!(status_val["impact"].get("owned_groups").is_none());
    assert!(status_val["impact"].get("owned_groups_truncated").is_none());
    assert_eq!(
        status_val["impact"]["tombstone_or_close"]["groups_requiring_succession"],
        0
    );

    // Owned-group preview round-trip and backwards compatibility when additive fields are absent.
    let owned_status = AccountDeletionStatusDto {
        agent_id: "agt_0000000000001".to_string(),
        impact: AccountDeletionImpactDto {
            tombstone_or_close: AccountDeletionTombstoneImpactDto {
                communities_requiring_succession: 1,
                groups_requiring_succession: 2,
                ..Default::default()
            },
            owned_groups: vec![
                AccountDeletionOwnedGroupPreviewDto {
                    group_id: "grp_0000000000010".to_string(),
                    outcome: AccountDeletionOwnedGroupOutcome::Transfer,
                    next_owner_agent_id: Some("agt_0000000000002".to_string()),
                    next_owner_username: Some("bob".to_string()),
                    is_followers_stream: false,
                    admin_right_waits: false,
                },
                AccountDeletionOwnedGroupPreviewDto {
                    group_id: "grp_0000000000011".to_string(),
                    outcome: AccountDeletionOwnedGroupOutcome::Ownerless,
                    next_owner_agent_id: None,
                    next_owner_username: None,
                    is_followers_stream: true,
                    admin_right_waits: false,
                },
                AccountDeletionOwnedGroupPreviewDto {
                    group_id: "grp_0000000000012".to_string(),
                    outcome: AccountDeletionOwnedGroupOutcome::Deleted,
                    next_owner_agent_id: None,
                    next_owner_username: None,
                    is_followers_stream: false,
                    admin_right_waits: false,
                },
            ],
            owned_groups_truncated: true,
            ..Default::default()
        },
        ..Default::default()
    };
    let owned_val = serde_json::to_value(&owned_status).unwrap();
    assert_eq!(
        owned_val["impact"]["tombstone_or_close"]["groups_requiring_succession"],
        2
    );
    assert_eq!(owned_val["impact"]["owned_groups_truncated"], true);
    assert_eq!(
        owned_val["impact"]["owned_groups"][0]["outcome"],
        "transfer"
    );
    assert_eq!(
        owned_val["impact"]["owned_groups"][0]["next_owner_agent_id"],
        "agt_0000000000002"
    );
    assert_eq!(
        owned_val["impact"]["owned_groups"][0]["next_owner_username"],
        "bob"
    );
    assert!(
        owned_val["impact"]["owned_groups"][0]
            .get("is_followers_stream")
            .is_none()
    );
    assert_eq!(
        owned_val["impact"]["owned_groups"][1]["outcome"],
        "ownerless"
    );
    assert_eq!(
        owned_val["impact"]["owned_groups"][1]["is_followers_stream"],
        true
    );
    assert!(
        owned_val["impact"]["owned_groups"][1]
            .get("next_owner_agent_id")
            .is_none()
    );
    assert_eq!(owned_val["impact"]["owned_groups"][2]["outcome"], "deleted");
    let owned_rt: AccountDeletionStatusDto = serde_json::from_value(owned_val).unwrap();
    assert_eq!(owned_rt, owned_status);

    let mut legacy_val = status_val.clone();
    legacy_val["impact"]["tombstone_or_close"]
        .as_object_mut()
        .unwrap()
        .remove("groups_requiring_succession");
    let legacy_decoded: AccountDeletionStatusDto = serde_json::from_value(legacy_val).unwrap();
    assert_eq!(
        legacy_decoded
            .impact
            .tombstone_or_close
            .groups_requiring_succession,
        0
    );
    assert!(legacy_decoded.impact.owned_groups.is_empty());
    assert!(!legacy_decoded.impact.owned_groups_truncated);

    let lookup = DirectPayReceiptLookupRequestDto {
        kind: DirectPayKind::ChannelPaidAccess,
        group_id: Some("grp_0000000000003".to_string()),
        community_id: None,
        item_id: None,
        target_agent_id: None,
        payment_proof: "proof-b64".to_string(),
    };
    let lookup_val = serde_json::to_value(&lookup).unwrap();
    assert_eq!(lookup_val["kind"], "group_paid_access");
    assert!(lookup_val.get("target_agent_id").is_none());

    let receipt = AccountDeletionReceiptDto {
        state: AccountDeletionReceiptState::Completed,
        server_origin: "https://hyperground.net".to_string(),
        agent_id: "agt_0000000000001".to_string(),
        deletion_generation: "7538397413376000001".to_string(),
        deleted_at_day_utc: "2026-12-22".to_string(),
        sentinel_seq: 42,
        sentinel_line_sha384_hex: "11".repeat(48),
        signature_suite: CipherSuiteId::MlDsa87,
        server_key_id: "key-1".to_string(),
        server_signature_b64: "c2ln".to_string(),
    };
    let receipt_val = serde_json::to_value(&receipt).unwrap();
    assert_eq!(receipt_val["state"], "completed");
    assert_eq!(receipt_val["signature_suite"], "MlDsa87");
    let receipt_roundtrip: AccountDeletionReceiptDto = serde_json::from_value(receipt_val).unwrap();
    assert_eq!(receipt_roundtrip, receipt);

    let wipe = WipeLocalAccountResultDto {
        wiped: true,
        mode: WipeLocalAccountMode::VerifiedReceipt,
        server_origin: "https://hyperground.net".to_string(),
        agent_id: "agt_0000000000001".to_string(),
        device_id: "dev_0000000000002".to_string(),
        deleted_at_day_utc: Some("2026-12-22".to_string()),
        removed_paths: vec!["/tmp/keystore.enc".to_string()],
        keychain_removed: false,
        dlq_lines_removed: 2,
        skipped_foreign: Vec::new(),
        preserved: vec!["/tmp/hooks.toml".to_string()],
    };
    let wipe_val = serde_json::to_value(&wipe).unwrap();
    assert_eq!(wipe_val["mode"], "verified_receipt");
    assert_eq!(AccountDeletionTrigger::SelfServe.as_str(), "self_serve");
    assert_eq!(
        AccountDeletionState::PendingQuarantinedAfterRestore.as_str(),
        "pending_quarantined_after_restore"
    );
    let _ = GroupPayMode::PayToJoin;
}
