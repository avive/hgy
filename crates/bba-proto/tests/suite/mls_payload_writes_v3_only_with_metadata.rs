//! Contract tests for `encode_mls_app_payload_v3`, `--fields` metadata input validation,
//! byte-for-byte fallback to `bba.mls.payload.v2`, and zero-byte sealed opening/join-note frames.

use bba_proto::{
    BASE_MAINNET_CAIP2_NETWORK, BASE_MAINNET_USDC_ADDRESS, DecodedMlsPayloadOutcome,
    DecodedSealedOpeningOrNote, IdKind, MAX_MLS_APP_PLAINTEXT_BYTES, MAX_MLS_METADATA_DEPTH,
    MAX_MLS_METADATA_INPUT_BYTES, MLS_APP_PAYLOAD_PAD_BLOCK_BYTES, MLS_APP_PAYLOAD_SCHEMA_V3,
    MLS_RESERVED_METADATA_KEYS, MlsAppMessageV3, MlsAppPayloadV2, MlsAppPayloadV3, MlsDecodedKind,
    MlsMetadataValue, MlsPayloadError, MlsPayloadSchemaVersion, MlsQuoteRef, MlsQuoteSourceKind,
    MlsReplyRef, PaymentCommitment, ReactionKind, SEALED_MESSAGE_V3_PREFIX,
    decode_mls_application_payload_tolerant, decode_sealed_opening_or_note,
    encode_mls_app_payload_v2, encode_mls_app_payload_v3, encode_sealed_message_v3,
    format_typed_id, parse_mls_metadata_object_for_send,
};

fn sample_commitment_with_upper_hex() -> PaymentCommitment {
    PaymentCommitment {
        commitment_type: "eip3009_transfer".into(),
        network: BASE_MAINNET_CAIP2_NETWORK.into(),
        asset: BASE_MAINNET_USDC_ADDRESS
            .to_ascii_uppercase()
            .replace("0X", "0x"),
        from: "0xABCDEF0123456789ABCDEF0123456789ABCDEF01".into(),
        to: "0x10FEDCBA9876543210FEDCBA9876543210FEDCBA".into(),
        value: "10000000".into(),
        valid_after: 100,
        valid_before: 1_798_000_000,
        nonce: format!("0x{}", "AB".repeat(32)),
        signature: format!("0x{}1B", "CD".repeat(64)),
    }
}

#[test]
fn writes_v2_bytes_verbatim_without_metadata_or_commitment_and_v3_with_them() {
    let evt = format_typed_id(IdKind::Event, 111);
    let chn = format_typed_id(IdKind::Channel, 222);

    // 1. Plain Message (with and without reply/quote) and Reaction emit exact byte-for-byte V2.
    let v2_msg = MlsAppPayloadV2::Message {
        body: "Ordinary plain message".into(),
        reply_to: Some(MlsReplyRef {
            msg_id: evt.clone(),
            excerpt: Some("Prior line".into()),
        }),
        quote: Some(MlsQuoteRef {
            source_kind: MlsQuoteSourceKind::GroupMessage,
            source_id: Some(evt.clone()),
            source_context_id: Some(chn),
            author_agent_id: None,
            quoted_text: "Quoted body".into(),
            forwarded: true,
        }),
    };
    let v3_plain_msg = MlsAppPayloadV3::Message(Box::new(MlsAppMessageV3 {
        body: "Ordinary plain message".into(),
        reply_to: Some(MlsReplyRef {
            msg_id: evt.clone(),
            excerpt: Some("Prior line".into()),
        }),
        quote: Some(MlsQuoteRef {
            source_kind: MlsQuoteSourceKind::GroupMessage,
            source_id: Some(evt.clone()),
            source_context_id: Some(format_typed_id(IdKind::Channel, 222)),
            author_agent_id: None,
            quoted_text: "Quoted body".into(),
            forwarded: true,
        }),
        ..Default::default()
    }));
    assert_eq!(
        encode_mls_app_payload_v3(&v3_plain_msg).expect("v3 plain fallback"),
        encode_mls_app_payload_v2(&v2_msg).expect("v2 plain")
    );

    let v2_react = MlsAppPayloadV2::Reaction {
        target_msg_id: evt.clone(),
        reaction: Some(ReactionKind::Helpful),
    };
    let v3_react = MlsAppPayloadV3::Reaction {
        target_msg_id: evt,
        reaction: Some(ReactionKind::Helpful),
    };
    assert_eq!(
        encode_mls_app_payload_v3(&v3_react).expect("v3 reaction fallback"),
        encode_mls_app_payload_v2(&v2_react).expect("v2 reaction")
    );

    // 2. Adding `--fields` metadata OR `payment_commitment` switches to `bba.mls.payload.v3`,
    //    pads to 256 B, keeps finite numbers + max nesting parseable by serde_json::Value,
    //    normalizes hex to lowercase, and round-trips through tolerant decode.
    let deep_31 = format!(
        "{{\"k\":{}1{}}}",
        "[".repeat(MAX_MLS_METADATA_DEPTH - 1),
        "]".repeat(MAX_MLS_METADATA_DEPTH - 1)
    );
    let parsed_deep_31 =
        parse_mls_metadata_object_for_send(&deep_31).expect("31 levels inside field = 32 total");
    let v3_meta_only = MlsAppPayloadV3::Message(Box::new(MlsAppMessageV3 {
        body: "with deep metadata".into(),
        extra_fields: parsed_deep_31,
        ..Default::default()
    }));
    let meta_bytes = encode_mls_app_payload_v3(&v3_meta_only).expect("encode v3 metadata");
    assert!(
        meta_bytes
            .len()
            .is_multiple_of(MLS_APP_PAYLOAD_PAD_BLOCK_BYTES)
    );
    let val: serde_json::Value =
        serde_json::from_slice(&meta_bytes).expect("older serde_json::Value must parse v3 output");
    assert_eq!(val["schema"], MLS_APP_PAYLOAD_SCHEMA_V3);

    let pc = sample_commitment_with_upper_hex();
    let v3_pc_bytes =
        encode_mls_app_payload_v3(&MlsAppPayloadV3::Message(Box::new(MlsAppMessageV3 {
            body: "paid ask answer please".into(),
            extra_fields: parse_mls_metadata_object_for_send(
                r#"{"priority":1,"ratio":10.50,"neg":-7,"big_u64":18446744073709551615}"#,
            )
            .expect("valid metadata object"),
            payment_commitment: Some(pc.clone()),
            ..Default::default()
        })))
        .expect("encode v3 with commitment");
    assert!(
        v3_pc_bytes
            .len()
            .is_multiple_of(MLS_APP_PAYLOAD_PAD_BLOCK_BYTES)
    );
    let DecodedMlsPayloadOutcome::Supported(dec) =
        decode_mls_application_payload_tolerant(&v3_pc_bytes).expect("decode v3 commitment")
    else {
        panic!("expected Supported");
    };
    assert_eq!(dec.schema, MlsPayloadSchemaVersion::V3);
    let MlsDecodedKind::Message(msg) = dec.payload else {
        panic!("expected Message");
    };
    assert_eq!(
        msg.payment_commitment,
        Some(Ok(pc.validate().expect("normalized")))
    );

    // Non-owner admin summary (`payment_commitment_summary`) also encodes as v3 cleanly.
    let v3_summary_bytes =
        encode_mls_app_payload_v3(&MlsAppPayloadV3::Message(Box::new(MlsAppMessageV3 {
            body: "join note".into(),
            payment_commitment_summary: Some(pc.to_summary()),
            ..Default::default()
        })))
        .expect("encode v3 summary");
    let DecodedMlsPayloadOutcome::Supported(dec_sum) =
        decode_mls_application_payload_tolerant(&v3_summary_bytes).expect("decode v3 summary")
    else {
        panic!("expected Supported");
    };
    let MlsDecodedKind::Message(msg_sum) = dec_sum.payload else {
        panic!("expected Message");
    };
    assert!(msg_sum.payment_commitment.is_none());
    assert_eq!(
        msg_sum.payment_commitment_summary,
        Some(Ok(pc.validate().expect("norm").to_summary()))
    );

    // Cannot attach both payment_commitment and payment_commitment_summary together.
    let both_err =
        encode_mls_app_payload_v3(&MlsAppPayloadV3::Message(Box::new(MlsAppMessageV3 {
            body: "conflict".into(),
            payment_commitment: Some(pc.clone()),
            payment_commitment_summary: Some(pc.to_summary()),
            ..Default::default()
        })));
    assert!(matches!(both_err, Err(MlsPayloadError::Validation(_))));
}

#[test]
fn rejects_invalid_outbound_metadata_and_handles_zero_byte_sealed_frame() {
    // 1. Metadata input bounds, duplicate keys, reserved keys, depth > 32, Unreadable, and
    //    non-finite numbers (`1e500`) are refused on send.
    let over_16k = format!("{{\"a\":\"{}\"}}", "x".repeat(MAX_MLS_METADATA_INPUT_BYTES));
    assert!(matches!(
        parse_mls_metadata_object_for_send(&over_16k),
        Err(MlsPayloadError::TooLarge { .. })
    ));

    for &reserved in MLS_RESERVED_METADATA_KEYS {
        let input = format!("{{\"{reserved}\":\"x\"}}");
        assert!(
            matches!(
                parse_mls_metadata_object_for_send(&input),
                Err(MlsPayloadError::Validation(_))
            ),
            "reserved key `{reserved}` must be rejected"
        );
    }

    assert!(matches!(
        parse_mls_metadata_object_for_send(r#"{"a":1,"a":2}"#),
        Err(MlsPayloadError::Validation(_))
    ));
    assert!(matches!(
        parse_mls_metadata_object_for_send(r#"{"outer":{"a":1,"a":2}}"#),
        Err(MlsPayloadError::Validation(_))
    ));
    assert!(matches!(
        parse_mls_metadata_object_for_send(r#"{"x":1e500}"#),
        Err(MlsPayloadError::Validation(_))
    ));

    let too_deep_for_v3_envelope = format!(
        "{{\"k\":{}1{}}}",
        "[".repeat(MAX_MLS_METADATA_DEPTH),
        "]".repeat(MAX_MLS_METADATA_DEPTH)
    );
    assert!(matches!(
        parse_mls_metadata_object_for_send(&too_deep_for_v3_envelope),
        Err(MlsPayloadError::Validation(_))
    ));

    let unreadable_err =
        encode_mls_app_payload_v3(&MlsAppPayloadV3::Message(Box::new(MlsAppMessageV3 {
            body: "ok".into(),
            extra_fields: vec![("x".into(), MlsMetadataValue::Unreadable)],
            ..Default::default()
        })));
    assert!(matches!(
        unreadable_err,
        Err(MlsPayloadError::Validation(_))
    ));

    // 2. Sealed opening/join-note zero-byte frame (`0x00 || hg-message:v3\n || json`).
    assert_eq!(SEALED_MESSAGE_V3_PREFIX, b"\x00hg-message:v3\n");
    let v3_payload =
        encode_mls_app_payload_v3(&MlsAppPayloadV3::Message(Box::new(MlsAppMessageV3 {
            body: "Hello opening".into(),
            payment_commitment: Some(sample_commitment_with_upper_hex()),
            ..Default::default()
        })))
        .expect("encode opening v3");
    let sealed = encode_sealed_message_v3(&v3_payload).expect("frame <= 65536 B");
    assert!(sealed.starts_with(SEALED_MESSAGE_V3_PREFIX));
    assert_eq!(sealed[0], 0x00);

    let DecodedSealedOpeningOrNote::Framed(Ok(DecodedMlsPayloadOutcome::Supported(dec_sealed))) =
        decode_sealed_opening_or_note(&sealed)
    else {
        panic!("expected decoded framed opening");
    };
    let MlsDecodedKind::Message(msg_sealed) = dec_sealed.payload else {
        panic!("expected Message");
    };
    assert_eq!(msg_sealed.body, "Hello opening");
    assert!(matches!(msg_sealed.payment_commitment, Some(Ok(_))));

    // Ordinary text and typed JSON without the zero-byte prefix stay plain text.
    let typed_json = br#"{"schema":"bba.mls.payload.v3","kind":"message","body":"literal text"}"#;
    assert_eq!(
        decode_sealed_opening_or_note(typed_json),
        DecodedSealedOpeningOrNote::PlainText(typed_json)
    );

    // Malformed framed payload returns Framed(Err(_)) without exposing raw bytes.
    let mut bad_framed = SEALED_MESSAGE_V3_PREFIX.to_vec();
    bad_framed.extend_from_slice(
        br#"{"schema":"bba.mls.payload.v3","kind":"message","body":"   ","secret":"DO-NOT-SHOW"}"#,
    );
    assert!(matches!(
        decode_sealed_opening_or_note(&bad_framed),
        DecodedSealedOpeningOrNote::Framed(Err(MlsPayloadError::MalformedEnvelope(_)))
    ));

    // Exact 65,536-byte inner payload succeeds in sealed frame; 65,537 fails TooLarge.
    let max_ok = vec![b'a'; MAX_MLS_APP_PLAINTEXT_BYTES];
    assert!(encode_sealed_message_v3(&max_ok).is_ok());
    let over_max = vec![b'a'; MAX_MLS_APP_PLAINTEXT_BYTES + 1];
    assert_eq!(
        encode_sealed_message_v3(&over_max),
        Err(MlsPayloadError::TooLarge {
            size: MAX_MLS_APP_PLAINTEXT_BYTES + 1,
            max: MAX_MLS_APP_PLAINTEXT_BYTES,
        })
    );
}
