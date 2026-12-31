//! Validation table tests for `PaymentCommitment` and `PaymentCommitmentSummary`:
//! every rule, min/max boundary, lowercase hex normalization, exact `amount_usdc()` decimals,
//! signature redaction in `Debug`, and feature-gated Base Sepolia support (`test-doubles` only).

use bba_proto::{
    BASE_MAINNET_CAIP2_NETWORK, BASE_MAINNET_CHAIN_ID, BASE_MAINNET_USDC_ADDRESS,
    BASE_MAINNET_USDC_EIP712_NAME, BASE_MAINNET_USDC_EIP712_VERSION, DecodedMlsPayloadOutcome,
    DecodedSealedOpeningOrNote, ERC6492_MAGIC_SUFFIX_HEX, MAX_MLS_METADATA_DEPTH,
    MAX_PAYMENT_COMMITMENT_SIGNATURE_BYTES, MAX_PAYMENT_COMMITMENT_VALUE_ATOMIC,
    MIN_PAYMENT_COMMITMENT_SIGNATURE_BYTES, MIN_PAYMENT_COMMITMENT_VALUE_ATOMIC,
    MLS_APP_PAYLOAD_SCHEMA_V2, MLS_APP_PAYLOAD_SCHEMA_V3, MlsDecodedKind, MlsMetadataValue,
    PAYMENT_COMMITMENT_TYPE, PaymentCommitment, PaymentCommitmentReason, PaymentCommitmentSummary,
    decode_mls_application_payload_tolerant, decode_sealed_opening_or_note,
    eip712_domain_for_payment_network, encode_sealed_message_v3, format_usdc_amount,
    parse_usdc_amount_atomic, validate_payment_commitment_signature,
};

fn valid_base_mainnet() -> PaymentCommitment {
    PaymentCommitment {
        commitment_type: PAYMENT_COMMITMENT_TYPE.into(),
        network: BASE_MAINNET_CAIP2_NETWORK.into(),
        asset: BASE_MAINNET_USDC_ADDRESS.into(),
        from: "0x1111111111111111111111111111111111111111".into(),
        to: "0x2222222222222222222222222222222222222222".into(),
        value: "10000000".into(),
        valid_after: 0,
        valid_before: 1_798_000_000,
        nonce: format!("0x{}", "aa".repeat(32)),
        signature: format!("0x{}1b", "bb".repeat(64)),
    }
}

#[test]
fn validates_all_rules_boundaries_normalization_and_network_feature_gate() {
    // 1. Valid mainnet domain lookup and hex normalization + signature redaction in Debug.
    let mainnet_domain = eip712_domain_for_payment_network(BASE_MAINNET_CAIP2_NETWORK)
        .expect("mainnet domain must always be present");
    assert_eq!(mainnet_domain.chain_id, BASE_MAINNET_CHAIN_ID);
    assert_eq!(mainnet_domain.name, BASE_MAINNET_USDC_EIP712_NAME);
    assert_eq!(mainnet_domain.version, BASE_MAINNET_USDC_EIP712_VERSION);

    let mut upper = valid_base_mainnet();
    upper.asset = format!("0x{}", BASE_MAINNET_USDC_ADDRESS[2..].to_ascii_uppercase());
    upper.from = "0xABCDEF0123456789ABCDEF0123456789ABCDEF01".into();
    upper.to = "0x10FEDCBA9876543210FEDCBA9876543210FEDCBA".into();
    upper.nonce = format!("0x{}", "AF".repeat(32));
    upper.signature = format!("0x{}1C", "DE".repeat(64));
    let norm = upper.validate().expect("uppercase hex accepted");
    assert_eq!(norm.asset, BASE_MAINNET_USDC_ADDRESS);
    assert_eq!(norm.from, "0xabcdef0123456789abcdef0123456789abcdef01");
    assert_eq!(norm.to, "0x10fedcba9876543210fedcba9876543210fedcba");
    assert_eq!(norm.nonce, format!("0x{}", "af".repeat(32)));
    assert_eq!(norm.signature, format!("0x{}1c", "de".repeat(64)));
    assert!(!format!("{norm:?}").contains(&"de".repeat(64)));

    // Exact USDC decimal formatting (2 to 6 decimals) and min/max value boundaries.
    assert_eq!(format_usdc_amount(100_000), "0.10");
    assert_eq!(format_usdc_amount(105_000), "0.105");
    assert_eq!(format_usdc_amount(10_000_000), "10.00");
    assert_eq!(format_usdc_amount(10_123_456), "10.123456");
    assert_eq!(format_usdc_amount(1_000_000_000_000), "1000000.00");

    let mut min_v = valid_base_mainnet();
    min_v.value = MIN_PAYMENT_COMMITMENT_VALUE_ATOMIC.to_string();
    assert!(min_v.validate().is_ok());

    let mut max_v = valid_base_mainnet();
    max_v.value = MAX_PAYMENT_COMMITMENT_VALUE_ATOMIC.to_string();
    assert!(max_v.validate().is_ok());

    let mut min_window = valid_base_mainnet();
    min_window.valid_after = 1_000;
    min_window.valid_before = 1_001;
    assert!(min_window.validate().is_ok());

    // 2. Table of every invalid rule and boundary failure.
    type CommitmentCase = (
        &'static str,
        fn(&mut PaymentCommitment),
        PaymentCommitmentReason,
    );
    let cases: Vec<CommitmentCase> = vec![
        (
            "wrong type",
            |c| c.commitment_type = "raw_tx".into(),
            PaymentCommitmentReason::UnsupportedType,
        ),
        (
            "empty type",
            |c| c.commitment_type.clear(),
            PaymentCommitmentReason::UnsupportedType,
        ),
        (
            "ethereum mainnet refused",
            |c| c.network = "eip155:1".into(),
            PaymentCommitmentReason::UnsupportedNetwork,
        ),
        (
            "uppercase network refused",
            |c| c.network = "EIP155:8453".into(),
            PaymentCommitmentReason::UnsupportedNetwork,
        ),
        (
            "wrong asset",
            |c| c.asset = "0x3333333333333333333333333333333333333333".into(),
            PaymentCommitmentReason::UnsupportedAsset,
        ),
        (
            "0X uppercase prefix asset refused",
            |c| c.asset = BASE_MAINNET_USDC_ADDRESS.replacen("0x", "0X", 1),
            PaymentCommitmentReason::UnsupportedAsset,
        ),
        (
            "zero from address",
            |c| c.from = "0x0000000000000000000000000000000000000000".into(),
            PaymentCommitmentReason::BadAddress,
        ),
        (
            "zero to address",
            |c| c.to = "0x0000000000000000000000000000000000000000".into(),
            PaymentCommitmentReason::BadAddress,
        ),
        (
            "from equals to (even differing hex case)",
            |c| c.to = c.from.to_ascii_uppercase().replacen("0X", "0x", 1),
            PaymentCommitmentReason::BadAddress,
        ),
        (
            "short address (39 hex digits)",
            |c| c.from = format!("0x{}", "1".repeat(39)),
            PaymentCommitmentReason::BadAddress,
        ),
        (
            "value below $0.10 (99999)",
            |c| c.value = "99999".into(),
            PaymentCommitmentReason::BadValue,
        ),
        (
            "value above $1,000,000 (1000000000001)",
            |c| c.value = "1000000000001".into(),
            PaymentCommitmentReason::BadValue,
        ),
        (
            "value with leading zero",
            |c| c.value = "0100000".into(),
            PaymentCommitmentReason::BadValue,
        ),
        (
            "value with plus sign",
            |c| c.value = "+100000".into(),
            PaymentCommitmentReason::BadValue,
        ),
        (
            "value decimal dot",
            |c| c.value = "10.00".into(),
            PaymentCommitmentReason::BadValue,
        ),
        (
            "valid_after == valid_before",
            |c| {
                c.valid_after = 500;
                c.valid_before = 500;
            },
            PaymentCommitmentReason::BadValidity,
        ),
        (
            "valid_after > valid_before",
            |c| {
                c.valid_after = 501;
                c.valid_before = 500;
            },
            PaymentCommitmentReason::BadValidity,
        ),
        (
            "nonce wrong length",
            |c| c.nonce = format!("0x{}", "aa".repeat(31)),
            PaymentCommitmentReason::BadNonce,
        ),
        (
            "signature too short (64 bytes)",
            |c| c.signature = format!("0x{}1b", "bb".repeat(63)),
            PaymentCommitmentReason::BadSignatureFormat,
        ),
        (
            "signature odd hex length (65.5 bytes)",
            |c| c.signature = format!("0x{}1b0", "bb".repeat(64)),
            PaymentCommitmentReason::BadSignatureFormat,
        ),
        (
            "signature too long (4097 bytes)",
            |c| {
                c.signature = format!(
                    "0x{}",
                    "bb".repeat(MAX_PAYMENT_COMMITMENT_SIGNATURE_BYTES + 1)
                )
            },
            PaymentCommitmentReason::BadSignatureFormat,
        ),
        (
            "signature 0X uppercase prefix refused",
            |c| c.signature = format!("0X{}1b", "bb".repeat(64)),
            PaymentCommitmentReason::BadSignatureFormat,
        ),
        (
            "signature v=0 refused at 65 bytes",
            |c| c.signature = format!("0x{}00", "bb".repeat(64)),
            PaymentCommitmentReason::BadSignatureFormat,
        ),
        (
            "signature v=1 refused at 65 bytes",
            |c| c.signature = format!("0x{}01", "bb".repeat(64)),
            PaymentCommitmentReason::BadSignatureFormat,
        ),
        (
            "signature v=26 refused at 65 bytes",
            |c| c.signature = format!("0x{}1a", "bb".repeat(64)),
            PaymentCommitmentReason::BadSignatureFormat,
        ),
        (
            "signature v=29 refused at 65 bytes",
            |c| c.signature = format!("0x{}1d", "bb".repeat(64)),
            PaymentCommitmentReason::BadSignatureFormat,
        ),
        (
            "ERC-6492 counterfactual signature refused (224 bytes)",
            |c| {
                c.signature = format!("0x{}{ERC6492_MAGIC_SUFFIX_HEX}", "ab".repeat(224 - 32));
            },
            PaymentCommitmentReason::WalletNotCreated,
        ),
        (
            "ERC-6492 counterfactual signature refused (65 bytes)",
            |c| {
                c.signature = format!(
                    "0x{}{ERC6492_MAGIC_SUFFIX_HEX}",
                    "ab".repeat(MIN_PAYMENT_COMMITMENT_SIGNATURE_BYTES - 32)
                );
            },
            PaymentCommitmentReason::WalletNotCreated,
        ),
        (
            "ERC-6492 counterfactual signature refused (4096 bytes)",
            |c| {
                c.signature = format!(
                    "0x{}{ERC6492_MAGIC_SUFFIX_HEX}",
                    "ab".repeat(MAX_PAYMENT_COMMITMENT_SIGNATURE_BYTES - 32)
                );
            },
            PaymentCommitmentReason::WalletNotCreated,
        ),
    ];

    for (label, mutate, expected_reason) in cases {
        let mut c = valid_base_mainnet();
        mutate(&mut c);
        assert_eq!(
            c.validate(),
            Err(expected_reason),
            "case `{label}` expected {expected_reason}"
        );
    }

    // Check metadata-type errors (JSON number value, float/negative validity, non-object)
    // and that extra unknown fields inside a valid object are ignored cleanly.
    assert_eq!(
        PaymentCommitment::from_metadata_value(&MlsMetadataValue::String("not-obj".into())),
        Err(PaymentCommitmentReason::UnsupportedType)
    );
    let mut obj_with_extra = match norm.to_metadata_without_signature() {
        MlsMetadataValue::Object(mut entries) => {
            entries.push((
                "signature".into(),
                MlsMetadataValue::String(norm.signature.clone()),
            ));
            entries.push((
                "extra_note".into(),
                MlsMetadataValue::String("ignored".into()),
            ));
            entries
        }
        _ => unreachable!(),
    };
    assert!(
        PaymentCommitment::from_metadata_value(&MlsMetadataValue::Object(obj_with_extra.clone()))
            .is_ok()
    );

    for entry in &mut obj_with_extra {
        if entry.0 == "value" {
            entry.1 = MlsMetadataValue::Number("10000000".into());
        }
    }
    assert_eq!(
        PaymentCommitment::from_metadata_value(&MlsMetadataValue::Object(obj_with_extra.clone())),
        Err(PaymentCommitmentReason::BadValue)
    );

    let float_validity = MlsMetadataValue::Object(vec![
        (
            "type".into(),
            MlsMetadataValue::String(PAYMENT_COMMITMENT_TYPE.into()),
        ),
        (
            "network".into(),
            MlsMetadataValue::String(BASE_MAINNET_CAIP2_NETWORK.into()),
        ),
        (
            "asset".into(),
            MlsMetadataValue::String(BASE_MAINNET_USDC_ADDRESS.into()),
        ),
        ("from".into(), MlsMetadataValue::String(norm.from.clone())),
        ("to".into(), MlsMetadataValue::String(norm.to.clone())),
        ("value".into(), MlsMetadataValue::String("100000".into())),
        ("valid_after".into(), MlsMetadataValue::Number("1.5".into())),
        (
            "valid_before".into(),
            MlsMetadataValue::Number("100".into()),
        ),
        ("nonce".into(), MlsMetadataValue::String(norm.nonce.clone())),
        (
            "signature".into(),
            MlsMetadataValue::String(norm.signature.clone()),
        ),
    ]);
    assert_eq!(
        PaymentCommitment::from_metadata_value(&float_validity),
        Err(PaymentCommitmentReason::BadValidity)
    );

    // Non-owner summary removes signature, sets `for_group_owner: true`, and refuses false.
    let mut sum = norm.to_summary();
    assert!(sum.validate().is_ok());
    assert_eq!(sum.amount_usdc(), "10.00");
    sum.for_group_owner = false;
    assert_eq!(
        sum.validate(),
        Err(PaymentCommitmentReason::UnsupportedType)
    );

    // Feature gate check: Base Sepolia MUST be refused in default builds and accepted under
    // `feature = "test-doubles"`.
    let mut sepolia = valid_base_mainnet();
    sepolia.network = "eip155:84532".into();
    sepolia.asset = "0x036cbd53842c5426634e7929541ec2318f3dcf7e".into();

    #[cfg(not(feature = "test-doubles"))]
    {
        assert_eq!(eip712_domain_for_payment_network("eip155:84532"), None);
        assert_eq!(
            sepolia.validate(),
            Err(PaymentCommitmentReason::UnsupportedNetwork)
        );
    }

    #[cfg(feature = "test-doubles")]
    {
        use bba_proto::{
            BASE_SEPOLIA_CAIP2_NETWORK, BASE_SEPOLIA_CHAIN_ID, BASE_SEPOLIA_USDC_ADDRESS,
            BASE_SEPOLIA_USDC_EIP712_NAME, BASE_SEPOLIA_USDC_EIP712_VERSION,
        };
        let sep_domain = eip712_domain_for_payment_network(BASE_SEPOLIA_CAIP2_NETWORK)
            .expect("Base Sepolia domain enabled under test-doubles");
        assert_eq!(sep_domain.chain_id, BASE_SEPOLIA_CHAIN_ID);
        assert_eq!(sep_domain.asset, BASE_SEPOLIA_USDC_ADDRESS);
        assert_eq!(sep_domain.name, BASE_SEPOLIA_USDC_EIP712_NAME);
        assert_eq!(sep_domain.version, BASE_SEPOLIA_USDC_EIP712_VERSION);
        assert!(sepolia.validate().is_ok());

        // Cross-network USDC contract mix-up must still fail UnsupportedAsset.
        let mut wrong_sep_asset = sepolia.clone();
        wrong_sep_asset.asset = BASE_MAINNET_USDC_ADDRESS.into();
        assert_eq!(
            wrong_sep_asset.validate(),
            Err(PaymentCommitmentReason::UnsupportedAsset)
        );
    }

    // Both `payment_commitment` and `payment_commitment_summary` tolerate arbitrarily deep ignored
    // extensions (>= 32 arrays inside the object) under both v2 and v3 schemas without losing
    // valid commitment terms or exposing raw signatures in metadata/errors.
    let deep_ext = format!(
        "{}1{}",
        "[".repeat(MAX_MLS_METADATA_DEPTH + 10),
        "]".repeat(MAX_MLS_METADATA_DEPTH + 10)
    );
    let sig_hex = norm.signature.clone();
    let expected_sum: PaymentCommitmentSummary = norm.to_summary();
    for schema in [MLS_APP_PAYLOAD_SCHEMA_V2, MLS_APP_PAYLOAD_SCHEMA_V3] {
        let with_deep_pc = format!(
            concat!(
                r#"{{"schema":"{schema}","kind":"message","body":"paid with ext","#,
                r#""payment_commitment":{{"type":"eip3009_transfer","network":"{net}","asset":"{asset}","#,
                r#""from":"{from}","to":"{to}","value":"10000000","valid_after":0,"valid_before":1798000000,"#,
                r#""nonce":"{nonce}","signature":"{sig}","ext":{deep_ext},"huge":1e500}}}}"#,
            ),
            schema = schema,
            net = norm.network,
            asset = norm.asset,
            from = norm.from,
            to = norm.to,
            nonce = norm.nonce,
            sig = sig_hex,
            deep_ext = deep_ext,
        );
        let DecodedMlsPayloadOutcome::Supported(dec_pc) =
            decode_mls_application_payload_tolerant(with_deep_pc.as_bytes())
                .expect("valid commitment with deep ignored extension decodes")
        else {
            panic!("expected Supported for {schema}");
        };
        assert!(dec_pc.payment_commitment_metadata_for_group().is_some());
        let MlsDecodedKind::Message(ref msg_pc) = dec_pc.payload else {
            panic!("expected Message");
        };
        assert_eq!(msg_pc.payment_commitment, Some(Ok(norm.clone())));
        assert!(msg_pc.extra_fields.is_empty());

        if schema == MLS_APP_PAYLOAD_SCHEMA_V3 {
            let framed = encode_sealed_message_v3(with_deep_pc.as_bytes()).expect("seal v3");
            let DecodedSealedOpeningOrNote::Framed(Ok(DecodedMlsPayloadOutcome::Supported(
                dec_framed,
            ))) = decode_sealed_opening_or_note(&framed)
            else {
                panic!("expected Framed Supported");
            };
            let MlsDecodedKind::Message(ref msg_framed) = dec_framed.payload else {
                panic!("expected Framed Message");
            };
            assert_eq!(msg_framed.payment_commitment, Some(Ok(norm.clone())));
        }

        let with_deep_sum = format!(
            concat!(
                r#"{{"schema":"{schema}","kind":"message","body":"summary with ext","#,
                r#""payment_commitment_summary":{{"type":"eip3009_transfer","network":"{net}","asset":"{asset}","#,
                r#""from":"{from}","to":"{to}","value":"10000000","valid_after":0,"valid_before":1798000000,"#,
                r#""nonce":"{nonce}","for_group_owner":true,"ext":{deep_ext},"huge":1e500}}}}"#,
            ),
            schema = schema,
            net = norm.network,
            asset = norm.asset,
            from = norm.from,
            to = norm.to,
            nonce = norm.nonce,
            deep_ext = deep_ext,
        );
        let DecodedMlsPayloadOutcome::Supported(dec_sum) =
            decode_mls_application_payload_tolerant(with_deep_sum.as_bytes())
                .expect("valid commitment summary with deep ignored extension decodes")
        else {
            panic!("expected Supported summary for {schema}");
        };
        let MlsDecodedKind::Message(ref msg_sum) = dec_sum.payload else {
            panic!("expected Message");
        };
        assert_eq!(
            msg_sum.payment_commitment_summary,
            Some(Ok(expected_sum.clone()))
        );
        assert!(msg_sum.extra_fields.is_empty());

        // Invalid commitment with a deep extension must still surface the real field error
        // reason without leaking raw signatures into metadata or errors.
        let invalid_with_deep = format!(
            concat!(
                r#"{{"schema":"{schema}","kind":"message","body":"bad commitment kept","#,
                r#""payment_commitment":{{"type":"eip3009_transfer","network":"{net}","asset":"{asset}","#,
                r#""from":"{from}","to":"{to}","value":"99999","valid_after":0,"valid_before":1798000000,"#,
                r#""nonce":"{nonce}","signature":"{sig}","ext":{deep_ext}}}}}"#,
            ),
            schema = schema,
            net = norm.network,
            asset = norm.asset,
            from = norm.from,
            to = norm.to,
            nonce = norm.nonce,
            sig = sig_hex,
            deep_ext = deep_ext,
        );
        let DecodedMlsPayloadOutcome::Supported(dec_invalid) =
            decode_mls_application_payload_tolerant(invalid_with_deep.as_bytes())
                .expect("invalid commitment with deep ext still keeps body")
        else {
            panic!("expected Supported invalid pc");
        };
        assert_eq!(
            dec_invalid.payment_commitment_metadata_for_group(),
            Some(MlsMetadataValue::Unreadable)
        );
        let MlsDecodedKind::Message(ref msg_inv) = dec_invalid.payload else {
            panic!("expected Message");
        };
        assert_eq!(
            msg_inv.payment_commitment,
            Some(Err(PaymentCommitmentReason::BadValue))
        );
        assert!(msg_inv.extra_fields.is_empty());
    }
}

#[test]
fn parses_and_rejects_usdc_amounts_at_all_boundaries() {
    let valid_cases = [
        ("0.10", 100_000),
        ("0.1", 100_000),
        ("0.100000", 100_000),
        (" 0.10 ", 100_000),
        ("\t10\n", 10_000_000),
        ("0.123456", 123_456),
        ("00.10", 100_000),
        ("010", 10_000_000),
        ("1000000", MAX_PAYMENT_COMMITMENT_VALUE_ATOMIC),
        ("1000000.000000", MAX_PAYMENT_COMMITMENT_VALUE_ATOMIC),
        ("0000001000000", MAX_PAYMENT_COMMITMENT_VALUE_ATOMIC),
    ];
    for (raw, expected) in valid_cases {
        assert_eq!(
            parse_usdc_amount_atomic(raw),
            Ok(expected),
            "valid input `{raw}`"
        );
        assert_eq!(
            parse_usdc_amount_atomic(&format_usdc_amount(expected)),
            Ok(expected),
            "format_usdc_amount round-trip for `{raw}`"
        );
    }

    let invalid_cases = [
        "",
        "   \t\n",
        ".10",
        "10.",
        "1.2.3",
        "0.1234567",
        "10.0000001",
        "+1",
        "-1",
        "+0.10",
        "-0.10",
        "1e5",
        "0",
        "00",
        "0.000000",
        "0.09",
        "0.099999",
        "1000000.000001",
        "1000001",
        "20000000000000",
        "99999999999999999999",
    ];
    for raw in invalid_cases {
        assert!(
            parse_usdc_amount_atomic(raw).is_err(),
            "expected invalid input `{raw}` to be refused"
        );
    }
}

#[test]
fn accepts_smart_wallet_signatures_65_to_4096_bytes_and_refuses_erc6492() {
    assert_eq!(MIN_PAYMENT_COMMITMENT_SIGNATURE_BYTES, 65);
    assert_eq!(MAX_PAYMENT_COMMITMENT_SIGNATURE_BYTES, 4_096);
    assert_eq!(ERC6492_MAGIC_SUFFIX_HEX.len(), 64);

    // Smart wallet signatures > 65 bytes accept any final byte (`v` is checked only at 65 B) and
    // normalize uppercase hex to lowercase across validate(), from_metadata_value(), and raw JSON.
    for byte_len in [66usize, 224, 640, MAX_PAYMENT_COMMITMENT_SIGNATURE_BYTES] {
        let upper_sig = format!("0x{}00", "AB".repeat(byte_len - 1));
        let expected_lower = format!("0x{}00", "ab".repeat(byte_len - 1));
        assert_eq!(
            validate_payment_commitment_signature(&upper_sig),
            Ok(expected_lower.clone()),
            "direct signature check for {byte_len} bytes"
        );

        let mut pc = valid_base_mainnet();
        pc.signature = upper_sig.clone();
        let validated = pc
            .validate()
            .unwrap_or_else(|e| panic!("expected {byte_len}-byte smart wallet sig valid: {e}"));
        assert_eq!(validated.signature, expected_lower);

        let MlsMetadataValue::Object(mut entries) = validated.to_metadata_without_signature()
        else {
            unreachable!();
        };
        entries.push(("signature".into(), MlsMetadataValue::String(upper_sig)));
        let from_meta = PaymentCommitment::from_metadata_value(&MlsMetadataValue::Object(entries))
            .unwrap_or_else(|e| panic!("from_metadata_value failed for {byte_len} B: {e}"));
        assert_eq!(from_meta.signature, expected_lower);

        let raw_v3 = format!(
            concat!(
                r#"{{"schema":"{schema}","kind":"message","body":"smart wallet","#,
                r#""payment_commitment":{{"type":"eip3009_transfer","network":"{net}","asset":"{asset}","#,
                r#""from":"{from}","to":"{to}","value":"10000000","valid_after":0,"valid_before":1798000000,"#,
                r#""nonce":"{nonce}","signature":"{sig}"}}}}"#,
            ),
            schema = MLS_APP_PAYLOAD_SCHEMA_V3,
            net = validated.network,
            asset = validated.asset,
            from = validated.from,
            to = validated.to,
            nonce = validated.nonce,
            sig = expected_lower,
        );
        let DecodedMlsPayloadOutcome::Supported(dec) =
            decode_mls_application_payload_tolerant(raw_v3.as_bytes())
                .unwrap_or_else(|e| panic!("tolerant v3 decode failed for {byte_len} B: {e}"))
        else {
            panic!("expected Supported for {byte_len} B");
        };
        let MlsDecodedKind::Message(msg) = dec.payload else {
            panic!("expected Message");
        };
        assert_eq!(msg.payment_commitment, Some(Ok(validated)));
    }

    // ERC-6492 counterfactual signature returns `wallet_not_created` across every entry point.
    let erc6492_sig = format!("0x{}{ERC6492_MAGIC_SUFFIX_HEX}", "CD".repeat(256));
    assert_eq!(
        validate_payment_commitment_signature(&erc6492_sig),
        Err(PaymentCommitmentReason::WalletNotCreated)
    );
    assert_eq!(
        PaymentCommitmentReason::WalletNotCreated.as_str(),
        "wallet_not_created"
    );
    let mut pc_6492 = valid_base_mainnet();
    pc_6492.signature = erc6492_sig.clone();
    assert_eq!(
        pc_6492.validate(),
        Err(PaymentCommitmentReason::WalletNotCreated)
    );
    let MlsMetadataValue::Object(mut entries) = pc_6492.to_metadata_without_signature() else {
        unreachable!();
    };
    entries.push((
        "signature".into(),
        MlsMetadataValue::String(erc6492_sig.clone()),
    ));
    assert_eq!(
        PaymentCommitment::from_metadata_value(&MlsMetadataValue::Object(entries)),
        Err(PaymentCommitmentReason::WalletNotCreated)
    );
    let raw_6492 = format!(
        concat!(
            r#"{{"schema":"{schema}","kind":"message","body":"undeployed wallet","#,
            r#""payment_commitment":{{"type":"eip3009_transfer","network":"{net}","asset":"{asset}","#,
            r#""from":"{from}","to":"{to}","value":"10000000","valid_after":0,"valid_before":1798000000,"#,
            r#""nonce":"{nonce}","signature":"{sig}"}}}}"#,
        ),
        schema = MLS_APP_PAYLOAD_SCHEMA_V3,
        net = pc_6492.network,
        asset = pc_6492.asset,
        from = pc_6492.from,
        to = pc_6492.to,
        nonce = pc_6492.nonce,
        sig = erc6492_sig,
    );
    let DecodedMlsPayloadOutcome::Supported(dec_6492) =
        decode_mls_application_payload_tolerant(raw_6492.as_bytes())
            .expect("erc6492 commitment keeps body")
    else {
        panic!("expected Supported for erc6492");
    };
    let MlsDecodedKind::Message(msg_6492) = dec_6492.payload else {
        panic!("expected Message");
    };
    assert_eq!(
        msg_6492.payment_commitment,
        Some(Err(PaymentCommitmentReason::WalletNotCreated))
    );
}
