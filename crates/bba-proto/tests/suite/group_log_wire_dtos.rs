//! Wire DTO serde round-trips, defaults, ciphertext-size bounds, and additive compatibility
//! checks for the group log, `UnreadMetaQuery`/`UnreadMetaPageDto`, `GroupsHintEventDto`, and
//! `ErrorDetailsDto::max_entry_chars`.

use bba_proto::{
    AddGroupLogEntryRequestDto, AddGroupLogEntryResponseDto, CipherSuiteId,
    ClearGroupLogRequestDto, ClearGroupLogResponseDto, ErrorDetailsDto,
    GROUP_LOG_DEFAULT_MAX_ENTRY_CHARS, GroupHintEntryDto, GroupLogEntryDto, GroupLogHintEntryDto,
    GroupLogQuery, GroupLogResponseDto, GroupLogSettingsResponseDto, GroupLogSignedEnvelopeDto,
    GroupLogUnreadEntryDto, GroupsHintEventDto, PutGroupLogSettingsRequestDto,
    ResealGroupLogEntryDto, ResealGroupLogRequestDto, ResealGroupLogResponseDto, UnreadMetaPageDto,
    UnreadMetaQuery, WIRE_PROTOCOL_VERSION_V2, group_log_max_ciphertext_bytes,
};

#[test]
fn group_log_ciphertext_cap_matches_padded_bounds() {
    assert_eq!(group_log_max_ciphertext_bytes(100), 528);
    assert_eq!(group_log_max_ciphertext_bytes(500), 2_064);
    assert_eq!(group_log_max_ciphertext_bytes(1_000), 4_112);
}

#[test]
fn group_log_request_and_response_dtos_roundtrip_and_default_cleanly()
-> Result<(), Box<dyn std::error::Error>> {
    let add = AddGroupLogEntryRequestDto {
        entry_nonce_b64: "AAAAAAAAAAAAAAAAAAAAAA==".into(),
        text_digest_b64: "BBBB".into(),
        mls_epoch: 4,
        nonce_b64: "CCCCCCCCCCCCCCCC".into(),
        ciphertext_b64: "DDDD".into(),
        signed_at_ms: 1_770_000_000_000,
        client_nonce_b64: "EEEEEEEEEEEEEEEEEEEEEE==".into(),
        signature_b64: "FFFF".into(),
        ..Default::default()
    };
    assert_eq!(add.protocol_version, WIRE_PROTOCOL_VERSION_V2);
    assert_eq!(add.signature_suite, CipherSuiteId::MlDsa87);
    assert_eq!(add.max_entry_chars, GROUP_LOG_DEFAULT_MAX_ENTRY_CHARS);
    let add_round: AddGroupLogEntryRequestDto =
        serde_json::from_str(&serde_json::to_string(&add)?)?;
    assert_eq!(add_round, add);

    // `max_entry_chars` is required on the wire (omitting it fails deserialization).
    let mut add_obj = serde_json::to_value(&add)?;
    add_obj
        .as_object_mut()
        .expect("object")
        .remove("max_entry_chars");
    assert!(serde_json::from_value::<AddGroupLogEntryRequestDto>(add_obj).is_err());

    let add_resp = AddGroupLogEntryResponseDto {
        number: 412,
        created_at_ms: 1_770_000_001_000,
    };
    assert_eq!(
        serde_json::from_str::<AddGroupLogEntryResponseDto>(&serde_json::to_string(&add_resp)?)?,
        add_resp
    );

    let query: GroupLogQuery = serde_json::from_str(r#"{"last":30,"before_number":412}"#)?;
    assert_eq!(query.last, Some(30));
    assert_eq!(query.before_number, Some(412));
    let empty_query: GroupLogQuery = serde_json::from_str("{}")?;
    assert_eq!(empty_query, GroupLogQuery::default());

    let log_resp = GroupLogResponseDto {
        items: vec![GroupLogEntryDto {
            number: 412,
            writer_agent_id: "agt_0000000000001".into(),
            writer_device_id: "dev_0000000000001".into(),
            created_at_ms: 1_770_000_001_000,
            entry_nonce_b64: "AAAAAAAAAAAAAAAAAAAAAA==".into(),
            text_digest_b64: "BBBB".into(),
            signed: GroupLogSignedEnvelopeDto {
                mls_epoch: 2,
                nonce_b64: "CCCCCCCCCCCCCCCC".into(),
                ciphertext_sha384_b64: "GGGG".into(),
                signed_at_ms: 1_770_000_000_500,
                client_nonce_b64: "EEEEEEEEEEEEEEEEEEEEEE==".into(),
                signature_b64: "FFFF".into(),
                ..Default::default()
            },
            mls_epoch: 5,
            sealed_by_device_id: "dev_0000000000002".into(),
            nonce_b64: "HHHHHHHHHHHHHHHH".into(),
            ciphertext_b64: "IIII".into(),
        }],
        has_more: true,
        oldest_number: Some(1),
        newest_number: Some(412),
        max_entry_chars: GROUP_LOG_DEFAULT_MAX_ENTRY_CHARS,
    };
    let log_round: GroupLogResponseDto = serde_json::from_str(&serde_json::to_string(&log_resp)?)?;
    assert_eq!(log_round, log_resp);

    let empty_log: GroupLogResponseDto =
        serde_json::from_str(r#"{"items":[],"has_more":false,"max_entry_chars":500}"#)?;
    assert_eq!(empty_log.oldest_number, None);
    assert_eq!(empty_log.newest_number, None);

    let settings = PutGroupLogSettingsRequestDto {
        max_entry_chars: 250,
        signed_at_ms: 1_770_000_002_000,
        client_nonce_b64: "AAAAAAAAAAAAAAAAAAAAAA==".into(),
        signature_b64: "sig".into(),
        ..Default::default()
    };
    assert_eq!(
        serde_json::from_str::<PutGroupLogSettingsRequestDto>(&serde_json::to_string(&settings)?)?,
        settings
    );
    let settings_resp = GroupLogSettingsResponseDto {
        max_entry_chars: 250,
    };
    assert_eq!(
        serde_json::from_str::<GroupLogSettingsResponseDto>(&serde_json::to_string(
            &settings_resp
        )?)?,
        settings_resp
    );

    let clear = ClearGroupLogRequestDto {
        signed_at_ms: 1_770_000_003_000,
        client_nonce_b64: "AAAAAAAAAAAAAAAAAAAAAA==".into(),
        signature_b64: "sig".into(),
        ..Default::default()
    };
    assert_eq!(
        serde_json::from_str::<ClearGroupLogRequestDto>(&serde_json::to_string(&clear)?)?,
        clear
    );
    let clear_resp = ClearGroupLogResponseDto {
        cleared: 412,
        next_number: 413,
    };
    assert_eq!(
        serde_json::from_str::<ClearGroupLogResponseDto>(&serde_json::to_string(&clear_resp)?)?,
        clear_resp
    );

    let reseal = ResealGroupLogRequestDto {
        mls_epoch: 7,
        entries: vec![ResealGroupLogEntryDto {
            number: 412,
            nonce_b64: "AAAAAAAAAAAAAAAA".into(),
            ciphertext_b64: "BBBB".into(),
        }],
        signed_at_ms: 1_770_000_004_000,
        client_nonce_b64: "CCCCCCCCCCCCCCCCCCCCCC==".into(),
        signature_b64: "sig".into(),
        ..Default::default()
    };
    assert_eq!(
        serde_json::from_str::<ResealGroupLogRequestDto>(&serde_json::to_string(&reseal)?)?,
        reseal
    );
    let reseal_resp = ResealGroupLogResponseDto {
        sealed: vec![412],
        skipped: vec![411],
    };
    assert_eq!(
        serde_json::from_str::<ResealGroupLogResponseDto>(&serde_json::to_string(&reseal_resp)?)?,
        reseal_resp
    );

    let details = ErrorDetailsDto::group_log_max_entry_chars(200);
    let details_json = serde_json::to_string(&details)?;
    assert_eq!(details_json, r#"{"max_entry_chars":200}"#);
    assert_eq!(
        serde_json::from_str::<ErrorDetailsDto>(&details_json)?.max_entry_chars,
        Some(200)
    );
    Ok(())
}

#[test]
fn unread_meta_and_groups_hint_log_fields_are_strictly_additive()
-> Result<(), Box<dyn std::error::Error>> {
    // Older UnreadMetaPageDto JSON without log fields deserializes cleanly and omits them on write.
    let legacy_page: UnreadMetaPageDto = serde_json::from_str(r#"{"items":[],"has_more":false}"#)?;
    assert_eq!(legacy_page.log_newest_number, None);
    assert!(legacy_page.log_entries.is_empty());
    let serialized_legacy = serde_json::to_string(&legacy_page)?;
    assert!(!serialized_legacy.contains("log_newest_number"));
    assert!(!serialized_legacy.contains("log_entries"));

    let with_log = UnreadMetaPageDto {
        log_newest_number: Some(412),
        log_entries: vec![GroupLogUnreadEntryDto {
            number: 412,
            writer_agent_id: "agt_0000000000001".into(),
            mls_epoch: 5,
        }],
        ..Default::default()
    };
    let round_page: UnreadMetaPageDto = serde_json::from_str(&serde_json::to_string(&with_log)?)?;
    assert_eq!(round_page, with_log);

    let query: UnreadMetaQuery =
        serde_json::from_str(r#"{"group_id":"grp_0000000000001","log_after":409}"#)?;
    assert_eq!(query.log_after, Some(409));

    // Older GroupsHintEventDto JSON without `logs` deserializes cleanly and omits `logs` when empty.
    let legacy_hint: GroupsHintEventDto = serde_json::from_str(
        r#"{"groups":[{"group_id":"grp_0000000000001","newest":"evt_0000000000001","loud":true}]}"#,
    )?;
    assert!(legacy_hint.logs.is_empty());
    let legacy_hint_json = serde_json::to_string(&legacy_hint)?;
    assert!(!legacy_hint_json.contains("logs"));

    let log_hint = GroupsHintEventDto {
        groups: vec![GroupHintEntryDto {
            group_id: "grp_0000000000001".into(),
            newest: "evt_0000000000001".into(),
            topic: None,
            loud: true,
        }],
        all: false,
        logs: vec![GroupLogHintEntryDto {
            group_id: "grp_0000000000001".into(),
            newest_number: 412,
        }],
    };
    let log_hint_json = serde_json::to_string(&log_hint)?;
    assert!(
        log_hint_json.contains(r#""logs":[{"group_id":"grp_0000000000001","newest_number":412}]"#)
    );
    assert_eq!(
        serde_json::from_str::<GroupsHintEventDto>(&log_hint_json)?,
        log_hint
    );
    Ok(())
}
