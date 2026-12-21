//! Contract tests for tolerant `v2`/`v3` MLS application payload decoding:
//! accepts arbitrary extra fields, flattened unknown subfields (`reply_to.<name>`, `quote.<name>`),
//! broken optional refs moved to metadata, missing/non-space padding, deep (>32) / broken single
//! metadata values isolated as `[metadata not shown: unreadable]`, out-of-range numbers keeping
//! the message, large integers preserving exact lexeme spelling, repeated keys keeping last value,
//! and strict required-field failures.

use bba_proto::{
    BASE_MAINNET_CAIP2_NETWORK, BASE_MAINNET_USDC_ADDRESS, DecodedMlsPayloadOutcome,
    DecodedSealedOpeningOrNote, IdKind, MAX_MLS_APP_PLAINTEXT_BYTES, MAX_MLS_MESSAGE_BODY_BYTES,
    MAX_MLS_METADATA_DEPTH, MLS_APP_PAYLOAD_SCHEMA_V2, MLS_APP_PAYLOAD_SCHEMA_V3,
    MLS_METADATA_UNREADABLE_PLACEHOLDER, MlsDecodedKind, MlsMetadataValue, MlsPayloadError,
    MlsPayloadSchemaVersion, MlsQuoteSourceKind, MlsTolerantReactionEvent, PaymentCommitment,
    PaymentCommitmentReason, ReactionKind, SEALED_MESSAGE_V3_PREFIX,
    decode_mls_application_payload, decode_mls_application_payload_tolerant,
    decode_sealed_opening_or_note, encode_metadata_entries_compact_json,
    fold_mls_reactions_tolerant, format_typed_id,
};

fn valid_commitment_json() -> String {
    let from = "0x1111111111111111111111111111111111111111";
    let to = "0x2222222222222222222222222222222222222222";
    let nonce = format!("0x{}", "aa".repeat(32));
    let sig = format!("0x{}1b", "bb".repeat(64));
    format!(
        r#"{{"type":"eip3009_transfer","network":"{BASE_MAINNET_CAIP2_NETWORK}","asset":"{BASE_MAINNET_USDC_ADDRESS}","from":"{from}","to":"{to}","value":"10000000","valid_after":0,"valid_before":1798000000,"nonce":"{nonce}","signature":"{sig}"}}"#
    )
}

#[test]
fn tolerant_v2_and_v3_accept_metadata_broken_refs_unpadded_and_isolated_bad_values() {
    let evt_1 = format_typed_id(IdKind::Event, 7001);
    let evt_2 = format_typed_id(IdKind::Event, 7002);
    let pst_1 = format_typed_id(IdKind::Post, 7003);

    for schema in [MLS_APP_PAYLOAD_SCHEMA_V2, MLS_APP_PAYLOAD_SCHEMA_V3] {
        // 1. Valid reply_to + quote with unknown subfields flattened to `reply_to.<name>` /
        //    `quote.<name>`, top-level metadata, huge integer exact spelling, out-of-range float
        //    (`1e500`) keeping message, exact depth-32 passing, depth-33 + malformed single value
        //    becoming Unreadable, missing/invalid pad ignored, and repeated keys keeping last value.
        let deep_ok = format!(
            "{}1{}",
            "[".repeat(MAX_MLS_METADATA_DEPTH),
            "]".repeat(MAX_MLS_METADATA_DEPTH)
        );
        let deep_too_deep = format!(
            "{}1{}",
            "[".repeat(MAX_MLS_METADATA_DEPTH + 1),
            "]".repeat(MAX_MLS_METADATA_DEPTH + 1)
        );
        let very_deep = format!("{}1{}", "[".repeat(200), "]".repeat(200));
        let huge_int = "1234567890123456789012345678901234567890";
        let payload = format!(
            concat!(
                r#"{{"schema":"{schema}","kind":"message","body":"ignored-first","body":"real body","#,
                r#""reply_to":{{"msg_id":"{evt_1}","excerpt":"prior","client_tag":"v9","bad_sub":{deep_too_deep}}},"#,
                r#""quote":{{"source_kind":"dm_message","source_id":"{evt_2}","quoted_text":"quoted","sig_ver":2}},"#,
                r#""topic":"bounty","dup":"old","dup":"new","#,
                r#""huge_int":{huge_int},"huge_float":1e500,"exact_float":10.500,"#,
                r#""depth_ok":{deep_ok},"depth_bad":{deep_too_deep},"very_deep":{very_deep},"#,
                r#""bad_esc":"\uD800","pad":123}}"#,
            ),
            schema = schema,
            evt_1 = evt_1,
            evt_2 = evt_2,
            deep_too_deep = deep_too_deep,
            deep_ok = deep_ok,
            very_deep = very_deep,
            huge_int = huge_int,
        );
        let DecodedMlsPayloadOutcome::Supported(decoded) =
            decode_mls_application_payload_tolerant(payload.as_bytes())
                .expect("tolerant decode must keep body despite deep/out-of-range/bad fields")
        else {
            panic!("expected Supported outcome for {schema}");
        };
        let expected_schema = if schema == MLS_APP_PAYLOAD_SCHEMA_V2 {
            MlsPayloadSchemaVersion::V2
        } else {
            MlsPayloadSchemaVersion::V3
        };
        assert_eq!(decoded.schema, expected_schema);
        let MlsDecodedKind::Message(msg) = decoded.payload else {
            panic!("expected Message");
        };
        assert_eq!(msg.body, "real body");
        let reply = msg.reply_to.as_ref().expect("valid reply_to preserved");
        assert_eq!(reply.msg_id, evt_1);
        assert_eq!(reply.excerpt.as_deref(), Some("prior"));
        let quote = msg.quote.as_ref().expect("valid quote preserved");
        assert_eq!(quote.source_kind, MlsQuoteSourceKind::DmMessage);
        assert_eq!(quote.source_id.as_deref(), Some(evt_2.as_str()));
        assert!(!quote.forwarded);

        let find_extra = |key: &str| -> Option<&MlsMetadataValue> {
            msg.extra_fields
                .iter()
                .find_map(|(k, v)| (k == key).then_some(v))
        };
        assert!(find_extra("pad").is_none());
        assert!(find_extra("schema").is_none());
        assert!(find_extra("body").is_none());
        assert_eq!(
            find_extra("reply_to.client_tag"),
            Some(&MlsMetadataValue::String("v9".into()))
        );
        assert_eq!(
            find_extra("reply_to.bad_sub"),
            Some(&MlsMetadataValue::Unreadable)
        );
        assert_eq!(
            find_extra("quote.sig_ver"),
            Some(&MlsMetadataValue::Number("2".into()))
        );
        assert_eq!(
            find_extra("topic"),
            Some(&MlsMetadataValue::String("bounty".into()))
        );
        assert_eq!(
            find_extra("dup"),
            Some(&MlsMetadataValue::String("new".into()))
        );
        assert_eq!(
            find_extra("huge_int"),
            Some(&MlsMetadataValue::Number(huge_int.into()))
        );
        assert_eq!(
            find_extra("huge_float"),
            Some(&MlsMetadataValue::Number("1e500".into()))
        );
        assert_eq!(
            find_extra("exact_float"),
            Some(&MlsMetadataValue::Number("10.500".into()))
        );
        assert!(matches!(
            find_extra("depth_ok"),
            Some(MlsMetadataValue::Array(_))
        ));
        assert_eq!(find_extra("depth_bad"), Some(&MlsMetadataValue::Unreadable));
        assert_eq!(find_extra("very_deep"), Some(&MlsMetadataValue::Unreadable));
        assert_eq!(find_extra("bad_esc"), Some(&MlsMetadataValue::Unreadable));

        let compact = encode_metadata_entries_compact_json(&msg.extra_fields);
        assert!(compact.contains(huge_int));
        assert!(compact.contains("10.500"));
        assert!(compact.contains("1e500"));
        assert!(compact.contains(MLS_METADATA_UNREADABLE_PLACEHOLDER));

        // 2. Broken `reply_to` and broken `quote` become `None` and move whole value into
        //    `extra_fields` under `"reply_to"` / `"quote"`, while explicit `null` yields `None`
        //    with zero extra metadata.
        let broken_refs = format!(
            concat!(
                r#"{{"schema":"{schema}","kind":"message","body":"still readable","#,
                r#""reply_to":{{"msg_id":"{pst_1}","deep":{deep_too_deep}}},"#,
                r#""quote":{{"source_kind":"external_excerpt","quoted_text":"   "}}}}"#,
            ),
            schema = schema,
            pst_1 = pst_1,
            deep_too_deep = deep_too_deep,
        );
        let DecodedMlsPayloadOutcome::Supported(dec_broken) =
            decode_mls_application_payload_tolerant(broken_refs.as_bytes()).expect("broken refs")
        else {
            panic!("expected Supported");
        };
        let MlsDecodedKind::Message(msg_broken) = dec_broken.payload else {
            panic!("expected Message");
        };
        assert_eq!(msg_broken.body, "still readable");
        assert!(msg_broken.reply_to.is_none());
        assert!(msg_broken.quote.is_none());
        assert_eq!(
            msg_broken.extra_fields,
            vec![
                ("reply_to".into(), MlsMetadataValue::Unreadable),
                (
                    "quote".into(),
                    MlsMetadataValue::Object(vec![
                        (
                            "source_kind".into(),
                            MlsMetadataValue::String("external_excerpt".into()),
                        ),
                        ("quoted_text".into(), MlsMetadataValue::String("   ".into())),
                    ]),
                ),
            ]
        );

        let null_refs = format!(
            r#"{{"schema":"{schema}","kind":"message","body":"plain","reply_to":null,"quote":null,"payment_commitment":null,"payment_commitment_summary":null}}"#
        );
        let DecodedMlsPayloadOutcome::Supported(dec_null) =
            decode_mls_application_payload_tolerant(null_refs.as_bytes())
                .expect("null optional refs")
        else {
            panic!("expected Supported");
        };
        let MlsDecodedKind::Message(msg_null) = dec_null.payload else {
            panic!("expected Message");
        };
        assert!(msg_null.reply_to.is_none());
        assert!(msg_null.quote.is_none());
        assert!(msg_null.payment_commitment.is_none());
        assert!(msg_null.payment_commitment_summary.is_none());
        assert!(msg_null.extra_fields.is_empty());

        // 3. Valid and invalid `payment_commitment` never put raw signature in `extra_fields`,
        //    and `payment_commitment_metadata_for_group()` strips `signature` or returns
        //    Unreadable on invalid raw commitment values.
        let valid_pc_payload = format!(
            r#"{{"schema":"{schema}","kind":"message","body":"paid question","payment_commitment":{}}}"#,
            valid_commitment_json()
        );
        let DecodedMlsPayloadOutcome::Supported(dec_pc) =
            decode_mls_application_payload_tolerant(valid_pc_payload.as_bytes())
                .expect("decode valid payment_commitment")
        else {
            panic!("expected Supported");
        };
        let stripped = dec_pc
            .payment_commitment_metadata_for_group()
            .expect("stripped group metadata");
        let stripped_json = stripped.to_compact_json();
        assert!(!stripped_json.contains("signature"));
        assert!(!stripped_json.contains(&"bb".repeat(64)));
        let MlsDecodedKind::Message(ref msg_pc) = dec_pc.payload else {
            panic!("expected Message");
        };
        assert!(
            !msg_pc
                .extra_fields
                .iter()
                .any(|(k, _)| k == "payment_commitment" || k == "payment_commitment_summary")
        );
        let Ok(pc): Result<PaymentCommitment, _> = msg_pc
            .payment_commitment
            .as_ref()
            .expect("pc present")
            .clone()
        else {
            panic!("expected Ok(PaymentCommitment)");
        };
        assert_eq!(pc.amount_usdc(), "10.00");

        let invalid_pc_payload = format!(
            r#"{{"schema":"{schema}","kind":"message","body":"keep me","payment_commitment":{{"type":"wrong","signature":"0x{}1b"}}}}"#,
            "cc".repeat(64)
        );
        let DecodedMlsPayloadOutcome::Supported(dec_bad_pc) =
            decode_mls_application_payload_tolerant(invalid_pc_payload.as_bytes())
                .expect("invalid commitment must not spoil body")
        else {
            panic!("expected Supported");
        };
        assert_eq!(
            dec_bad_pc.payment_commitment_metadata_for_group(),
            Some(MlsMetadataValue::Unreadable)
        );
        let MlsDecodedKind::Message(ref msg_bad_pc) = dec_bad_pc.payload else {
            panic!("expected Message");
        };
        assert_eq!(msg_bad_pc.body, "keep me");
        assert_eq!(
            msg_bad_pc.payment_commitment,
            Some(Err(PaymentCommitmentReason::UnsupportedType))
        );
        assert!(msg_bad_pc.extra_fields.is_empty());

        // 4. Reactions tolerate extra fields and bad/missing padding, accept explicit null to
        //    clear, and fold deterministically via `fold_mls_reactions_tolerant`.
        let r_set = format!(
            r#"{{"schema":"{schema}","kind":"reaction","target_msg_id":"{evt_1}","reaction":"agree","ignored":"extra","deep":{deep_too_deep},"pad":"bad"}}"#
        );
        let r_clear = format!(
            r#"{{"schema":"{schema}","kind":"reaction","target_msg_id":"{evt_1}","reaction":null}}"#
        );
        let dec_r_set =
            decode_mls_application_payload_tolerant(r_set.as_bytes()).expect("reaction set");
        let dec_r_clear =
            decode_mls_application_payload_tolerant(r_clear.as_bytes()).expect("reaction clear");
        let agt = format_typed_id(IdKind::Agent, 1);
        let r_id_1 = format_typed_id(IdKind::Event, 8001);
        let r_id_2 = format_typed_id(IdKind::Event, 8002);
        let folded_set = fold_mls_reactions_tolerant(&[
            MlsTolerantReactionEvent {
                msg_id: &evt_1,
                sender_agent_id: &agt,
                created_at_ms: 100,
                payload: &DecodedMlsPayloadOutcome::Supported(Box::new((*dec_pc).clone())),
            },
            MlsTolerantReactionEvent {
                msg_id: &r_id_1,
                sender_agent_id: &agt,
                created_at_ms: 200,
                payload: &dec_r_set,
            },
        ]);
        assert_eq!(
            folded_set.by_target.get(&evt_1).and_then(|m| m.get(&agt)),
            Some(&ReactionKind::Agree)
        );
        let folded_cleared = fold_mls_reactions_tolerant(&[
            MlsTolerantReactionEvent {
                msg_id: &evt_1,
                sender_agent_id: &agt,
                created_at_ms: 100,
                payload: &DecodedMlsPayloadOutcome::Supported(dec_pc),
            },
            MlsTolerantReactionEvent {
                msg_id: &r_id_1,
                sender_agent_id: &agt,
                created_at_ms: 200,
                payload: &dec_r_set,
            },
            MlsTolerantReactionEvent {
                msg_id: &r_id_2,
                sender_agent_id: &agt,
                created_at_ms: 300,
                payload: &dec_r_clear,
            },
        ]);
        assert!(folded_cleared.by_target.is_empty());
    }

    // 5. Required-field, whole-payload RFC 8259 JSON grammar, and reaction-form failures
    //    must return MalformedEnvelope / TooLarge / InvalidUtf8 (including skipped fields,
    //    overwritten duplicates, v4 envelopes, and sealed openings), while retired `v1` and valid
    //    future `v4` (even with deep extra metadata or `1e500`) return UnsupportedVersion.
    let malformed_cases: Vec<String> = vec![
        r#"not json"#.into(),
        r#"[]"#.into(),
        r#"{"kind":"message","body":"no schema"}"#.into(),
        r#"{"schema":42,"kind":"message","body":"numeric schema"}"#.into(),
        r#"{"schema":"other.app.v1","kind":"message","body":"foreign"}"#.into(),
        r#"{"schema":"bba.mls.payload.v3","body":"missing kind"}"#.into(),
        r#"{"schema":"bba.mls.payload.v3","kind":null,"body":"null kind"}"#.into(),
        r#"{"schema":"bba.mls.payload.v3","kind":"poll","body":"unknown kind"}"#.into(),
        r#"{"schema":"bba.mls.payload.v3","kind":"message"}"#.into(),
        r#"{"schema":"bba.mls.payload.v3","kind":"message","body":null}"#.into(),
        r#"{"schema":"bba.mls.payload.v3","kind":"message","body":"   \t\n "}"#.into(),
        format!(
            r#"{{"schema":"bba.mls.payload.v3","kind":"message","body":"{}"}}"#,
            "a".repeat(MAX_MLS_MESSAGE_BODY_BYTES + 1)
        ),
        r#"{"schema":"bba.mls.payload.v3","kind":"message","body":"trailing"}extra"#.into(),
        r#"{"schema":"bba.mls.payload.v3","kind":"message","body":"ok""#.into(),
        format!(r#"{{"schema":"bba.mls.payload.v3","kind":"reaction","target_msg_id":"{evt_1}"}}"#),
        format!(
            r#"{{"schema":"bba.mls.payload.v3","kind":"reaction","target_msg_id":"{evt_1}","reaction":"fire"}}"#
        ),
        format!(
            r#"{{"schema":"bba.mls.payload.v3","kind":"reaction","target_msg_id":"{pst_1}","reaction":"ack"}}"#
        ),
        r#"{"schema":"bba.mls.payload.v3","kind":"reaction","reaction":"ack"}"#.into(),
        // Non-string reaction forms (`{"agree":null}`, array, int, bool) rejected in v2 and v3.
        format!(
            r#"{{"schema":"bba.mls.payload.v2","kind":"reaction","target_msg_id":"{evt_1}","reaction":{{"agree":null}}}}"#
        ),
        format!(
            r#"{{"schema":"bba.mls.payload.v3","kind":"reaction","target_msg_id":"{evt_1}","reaction":{{"agree":null}}}}"#
        ),
        format!(
            r#"{{"schema":"bba.mls.payload.v3","kind":"reaction","target_msg_id":"{evt_1}","reaction":["agree"]}}"#
        ),
        format!(
            r#"{{"schema":"bba.mls.payload.v3","kind":"reaction","target_msg_id":"{evt_1}","reaction":1}}"#
        ),
        // Invalid JSON grammar rejected everywhere, including skipped and overwritten fields.
        r#"{"schema":"bba.mls.payload.v2","kind":"message","body":"hi","bad_num":01}"#.into(),
        r#"{"schema":"bba.mls.payload.v3","kind":"message","body":"hi","bad_arr":[1,,2]}"#.into(),
        r#"{"schema":"bba.mls.payload.v3","kind":"message","body":"hi","pad":01}"#.into(),
        r#"{"schema":"bba.mls.payload.v2","kind":"message","body":"hi","pad":[1,,2]}"#.into(),
        r#"{"schema":"bba.mls.payload.v3","kind":"message","body":"hi","pad":not_json}"#.into(),
        r#"{"schema":"bba.mls.payload.v3","kind":"message","body":"hi","dup":[1,,2],"dup":"ok"}"#
            .into(),
        r#"{"schema":"bba.mls.payload.v3","kind":"message","body":"hi","bad_esc":"\q"}"#.into(),
        "{\"schema\":\"bba.mls.payload.v3\",\"kind\":\"message\",\"body\":\"hi\",\"ctrl\":\"a\x07b\"}"
            .into(),
        r#"{"schema":"bba.mls.payload.v3","kind":"message","body":"hi","arr":[1,]}"#.into(),
        format!(
            r#"{{"schema":"bba.mls.payload.v3","kind":"reaction","target_msg_id":"{evt_1}","reaction":"ack","extra":[1,,2]}}"#
        ),
        r#"{"schema":"bba.mls.payload.v4","kind":"poll","bad":01}"#.into(),
    ];
    for case in malformed_cases {
        let res = decode_mls_application_payload_tolerant(case.as_bytes());
        assert!(
            matches!(res, Err(MlsPayloadError::MalformedEnvelope(_))),
            "expected MalformedEnvelope for {case}, got {res:?}"
        );
        let mut framed = SEALED_MESSAGE_V3_PREFIX.to_vec();
        framed.extend_from_slice(case.as_bytes());
        let framed_res = decode_sealed_opening_or_note(&framed);
        assert!(
            matches!(
                framed_res,
                DecodedSealedOpeningOrNote::Framed(Err(MlsPayloadError::MalformedEnvelope(_)))
            ),
            "expected Framed MalformedEnvelope for {case}, got {framed_res:?}"
        );
    }

    // Non-string reaction map is also rejected under legacy `decode_mls_application_payload` for v2.
    let v2_obj_reaction = format!(
        r#"{{"schema":"bba.mls.payload.v2","kind":"reaction","target_msg_id":"{evt_1}","reaction":{{"agree":null}}}}"#
    );
    assert!(matches!(
        decode_mls_application_payload(v2_obj_reaction.as_bytes()),
        Err(MlsPayloadError::MalformedEnvelope(_))
    ));

    assert_eq!(
        decode_mls_application_payload_tolerant(&vec![b'a'; MAX_MLS_APP_PLAINTEXT_BYTES + 1]),
        Err(MlsPayloadError::TooLarge {
            size: MAX_MLS_APP_PLAINTEXT_BYTES + 1,
            max: MAX_MLS_APP_PLAINTEXT_BYTES,
        })
    );
    assert_eq!(
        decode_mls_application_payload_tolerant(&[0xFF, 0xFE]),
        Err(MlsPayloadError::InvalidUtf8)
    );

    let future_deep = format!(
        r#"{{"schema":"bba.mls.payload.v4","kind":"poll","nested":{}1{},"huge":1e500}}"#,
        "[".repeat(180),
        "]".repeat(180)
    );
    assert_eq!(
        decode_mls_application_payload_tolerant(future_deep.as_bytes())
            .expect("future schema with deep metadata and huge number"),
        DecodedMlsPayloadOutcome::UnsupportedVersion {
            schema: "bba.mls.payload.v4".into(),
        }
    );
}
