use bba_crypto::{
    CryptoError, ITEM_CONTENT_NONCE_BYTES, ITEM_CONTENT_TAG_BYTES, ITEM_KEY_BYTES,
    ItemBuyV2SignInput, ItemContext, ItemCreateV2SignInput, ItemDeliverBuyerV2SignInput,
    ItemDeliverSealV2SignInput, ItemDeliverV2SignInput, ItemReceivedV2SignInput,
    ItemRedeliverV2SignInput, ItemRefundV2SignInput, ItemUpdateV2SignInput, PqHpkeBox,
    SignedRequest as _, canonical_item_buy_v2_bytes, canonical_item_create_v2_bytes,
    canonical_item_deliver_v2_bytes, canonical_item_received_v2_bytes,
    canonical_item_redeliver_v2_bytes, canonical_item_refund_v2_bytes,
    canonical_item_update_v2_bytes, item_content_aad, item_key_commitment, item_key_seal_aad,
    open_item_content, open_item_key_from_device, seal_item_content, seal_item_content_with_nonce,
    seal_item_key_to_device, sha384,
};
use bba_proto::{
    CipherSuiteId, CreateItemRequestDto, DeliverItemBuyerEntryDto, DeliverItemRequestDto,
    DeviceInboxSealDto, IdKind, ItemDto, ItemFormat, ItemPurchaseState, ItemSalesCountersDto,
    ItemState, REQUIRED_IDEMPOTENT_POST_ROUTES, b64_encode, format_typed_id,
};

fn oracle_hdr(label: &str, version: u16, suite: CipherSuiteId) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(label.as_bytes());
    out.push(0);
    out.extend_from_slice(&version.to_be_bytes());
    out.extend_from_slice(&(suite as u16).to_be_bytes());
    out
}

fn oracle_lp(out: &mut Vec<u8>, bytes: &[u8]) {
    assert!(bytes.len() <= u32::MAX as usize);
    out.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
    out.extend_from_slice(bytes);
}

fn oracle_str_list(out: &mut Vec<u8>, items: &[String]) {
    assert!(items.len() <= u32::MAX as usize);
    out.extend_from_slice(&(items.len() as u32).to_be_bytes());
    for item in items {
        oracle_lp(out, item.as_bytes());
    }
}

#[test]
fn paid_item_body_aead_commitment_and_aad_contract() {
    let seller_id = 0x0102_0304_0506_0708u64;
    let salt = [0xA5u8; 16];
    let key = [0x3Cu8; ITEM_KEY_BYTES];
    let nonce = [0x77u8; ITEM_CONTENT_NONCE_BYTES];

    // Exact 44-byte AAD: `"bba-item-content-v1:" || seller_u64 BE || salt16`.
    let aad = item_content_aad(seller_id, &salt);
    assert_eq!(&aad[..20], b"bba-item-content-v1:");
    assert_eq!(&aad[20..28], &seller_id.to_be_bytes());
    assert_eq!(&aad[28..44], &salt);

    // Exact 48-byte key commitment: `SHA-384("bba-item-key-commit-v1\0" || K_item)`.
    let mut commit_input = Vec::from(&b"bba-item-key-commit-v1\0"[..]);
    commit_input.extend_from_slice(&key);
    assert_eq!(item_key_commitment(&key), sha384(&commit_input));

    // Exact PQ-HPKE AAD string.
    assert_eq!(
        item_key_seal_aad("itm_10", "agt_20", "dev_30"),
        "itemkey:itm_10:agt_20:dev_30"
    );

    // Deterministic sealing for staging recovery produces identical ciphertext bytes.
    let plaintext = b"# Paid Report\n\nDeterministic body bytes.\n";
    let sealed_a = seal_item_content_with_nonce(&key, &nonce, seller_id, &salt, plaintext)
        .expect("deterministic seal");
    let sealed_b = seal_item_content_with_nonce(&key, &nonce, seller_id, &salt, plaintext)
        .expect("repeat deterministic seal");
    assert_eq!(sealed_a, sealed_b);
    assert_eq!(
        sealed_a.len(),
        ITEM_CONTENT_NONCE_BYTES + plaintext.len() + ITEM_CONTENT_TAG_BYTES
    );
    assert_eq!(&sealed_a[..ITEM_CONTENT_NONCE_BYTES], &nonce);

    // Clean roundtrip decrypt.
    let opened = open_item_content(&key, seller_id, &salt, &sealed_a).expect("open item content");
    assert_eq!(&opened[..], plaintext);

    // Wrong key, wrong seller, wrong salt, tampered byte, and short blob all fail closed.
    let mut bad_key = key;
    bad_key[0] ^= 0x01;
    assert!(matches!(
        open_item_content(&bad_key, seller_id, &salt, &sealed_a),
        Err(CryptoError::AeadOpen)
    ));
    assert!(matches!(
        open_item_content(&key, seller_id + 1, &salt, &sealed_a),
        Err(CryptoError::AeadOpen)
    ));
    let mut bad_salt = salt;
    bad_salt[15] ^= 0x80;
    assert!(matches!(
        open_item_content(&key, seller_id, &bad_salt, &sealed_a),
        Err(CryptoError::AeadOpen)
    ));
    let mut tampered = sealed_a.clone();
    let last = tampered.len() - 1;
    tampered[last] ^= 0x01;
    assert!(matches!(
        open_item_content(&key, seller_id, &salt, &tampered),
        Err(CryptoError::AeadOpen)
    ));
    assert!(matches!(
        open_item_content(
            &key,
            seller_id,
            &salt,
            &[0u8; ITEM_CONTENT_NONCE_BYTES + ITEM_CONTENT_TAG_BYTES - 1]
        ),
        Err(CryptoError::AeadOpen)
    ));

    // Random-nonce helper handles both empty plaintext and full 1 MiB plaintext.
    let empty_sealed = seal_item_content(&key, seller_id, &salt, b"").expect("seal empty");
    assert_eq!(
        open_item_content(&key, seller_id, &salt, &empty_sealed)
            .expect("open empty")
            .len(),
        0
    );

    let one_mib = vec![b'x'; 1024 * 1024];
    let big_sealed = seal_item_content(&key, seller_id, &salt, &one_mib).expect("seal 1 MiB");
    assert_eq!(big_sealed.len(), 1024 * 1024 + 28);
    let big_opened = open_item_content(&key, seller_id, &salt, &big_sealed).expect("open 1 MiB");
    assert_eq!(&big_opened[..], &one_mib[..]);
}

#[test]
fn paid_item_key_pq_hpke_roundtrip_and_aad_binding_for_both_suites() {
    let item_key = [0x5Au8; ITEM_KEY_BYTES];
    for suite in [
        CipherSuiteId::HpkeXwingChaCha20Poly1305,
        CipherSuiteId::HpkeMlKem1024P384Aes256Gcm,
    ] {
        let mut hpke = PqHpkeBox::for_suite(suite).expect("init hpke suite");
        let (sk, pk) = hpke.generate_keypair().expect("generate hpke keypair");
        let (other_sk, _) = hpke.generate_keypair().expect("generate second keypair");

        let (enc, ct) =
            seal_item_key_to_device(suite, pk.as_slice(), "itm_42", "agt_7", "dev_99", &item_key)
                .expect("seal item key");

        let opened =
            open_item_key_from_device(suite, sk.as_slice(), "itm_42", "agt_7", "dev_99", &enc, &ct)
                .expect("open item key");
        assert_eq!(*opened, item_key);

        // Mismatched item_id, buyer_agent_id, device_id, or private key must fail.
        assert!(
            open_item_key_from_device(
                suite,
                sk.as_slice(),
                "itm_43",
                "agt_7",
                "dev_99",
                &enc,
                &ct,
            )
            .is_err()
        );
        assert!(
            open_item_key_from_device(
                suite,
                sk.as_slice(),
                "itm_42",
                "agt_8",
                "dev_99",
                &enc,
                &ct,
            )
            .is_err()
        );
        assert!(
            open_item_key_from_device(
                suite,
                sk.as_slice(),
                "itm_42",
                "agt_7",
                "dev_100",
                &enc,
                &ct,
            )
            .is_err()
        );
        assert!(
            open_item_key_from_device(
                suite,
                other_sk.as_slice(),
                "itm_42",
                "agt_7",
                "dev_99",
                &enc,
                &ct,
            )
            .is_err()
        );

        // Plaintext of wrong length (e.g. 31 bytes sealed directly with matching info+aad) is rejected.
        let aad = item_key_seal_aad("itm_42", "agt_7", "dev_99");
        let (short_enc, short_ct) = hpke
            .seal_oneshot(&pk, b"bba-item-key-v1", aad.as_bytes(), &[0x11u8; 31])
            .expect("seal 31-byte payload");
        assert!(matches!(
            open_item_key_from_device(
                suite,
                sk.as_slice(),
                "itm_42",
                "agt_7",
                "dev_99",
                &short_enc,
                &short_ct,
            ),
            Err(CryptoError::AeadOpen)
        ));
    }
}

#[test]
fn canonical_paid_item_signing_v2_layouts_match_spec_byte_for_byte() {
    let suite = CipherSuiteId::MlDsa87;
    let salt = [0x11u8; 16];
    let sha = [0x22u8; 48];
    let commit = [0x33u8; 48];
    let nonce = b"nonce-item-01";
    let tags = vec!["datasets".to_string(), "caf\u{00E9}".to_string()];

    // 1. bba-item-create-v2
    let got_create = canonical_item_create_v2_bytes(&ItemCreateV2SignInput {
        suite,
        agent_id: 101,
        title: "Market Brief — Q4",
        description: "Verified telemetry",
        tags: &tags,
        format: ItemFormat::Jsonl,
        price_cents: 500,
        asset: "USDC-BASE",
        deliver_within_hours: 72,
        content_salt: &salt,
        content_len: 1024,
        content_sha384: &sha,
        key_commitment: &commit,
        signed_at_ms: 1_760_000_000_000,
        client_nonce: nonce,
    });
    let mut exp_create = oracle_hdr("bba-item-create-v2", 2, suite);
    exp_create.extend_from_slice(&101u64.to_be_bytes());
    oracle_lp(&mut exp_create, "Market Brief — Q4".as_bytes());
    oracle_lp(&mut exp_create, b"Verified telemetry");
    oracle_str_list(&mut exp_create, &tags);
    exp_create.push(5); // Jsonl = 5
    exp_create.extend_from_slice(&500u64.to_be_bytes());
    oracle_lp(&mut exp_create, b"USDC-BASE");
    exp_create.extend_from_slice(&72u32.to_be_bytes());
    exp_create.extend_from_slice(&salt);
    exp_create.extend_from_slice(&1024u32.to_be_bytes());
    exp_create.extend_from_slice(&sha);
    exp_create.extend_from_slice(&commit);
    exp_create.extend_from_slice(&1_760_000_000_000u64.to_be_bytes());
    oracle_lp(&mut exp_create, nonce);
    assert_eq!(got_create, exp_create);

    // 2. bba-item-update-v2 (both all-None and all-Some)
    let got_update_none = canonical_item_update_v2_bytes(&ItemUpdateV2SignInput {
        suite,
        agent_id: 101,
        item_id: 555,
        expected_version: 3,
        title: None,
        description: None,
        tags: None,
        price_cents: None,
        deliver_within_hours: None,
        state: None,
        signed_at_ms: 1_760_000_000_100,
        client_nonce: nonce,
    });
    let mut exp_update_none = oracle_hdr("bba-item-update-v2", 2, suite);
    exp_update_none.extend_from_slice(&101u64.to_be_bytes());
    exp_update_none.extend_from_slice(&555u64.to_be_bytes());
    exp_update_none.extend_from_slice(&3u64.to_be_bytes());
    exp_update_none.extend_from_slice(&[0, 0, 0, 0, 0, 0]);
    exp_update_none.extend_from_slice(&1_760_000_000_100u64.to_be_bytes());
    oracle_lp(&mut exp_update_none, nonce);
    assert_eq!(got_update_none, exp_update_none);

    let empty_tags: Vec<String> = Vec::new();
    let got_update_some = canonical_item_update_v2_bytes(&ItemUpdateV2SignInput {
        suite,
        agent_id: 101,
        item_id: 555,
        expected_version: 4,
        title: Some("New Title"),
        description: Some(""),
        tags: Some(&empty_tags),
        price_cents: Some(900),
        deliver_within_hours: Some(24),
        state: Some(ItemState::Withdrawn),
        signed_at_ms: 1_760_000_000_200,
        client_nonce: nonce,
    });
    let mut exp_update_some = oracle_hdr("bba-item-update-v2", 2, suite);
    exp_update_some.extend_from_slice(&101u64.to_be_bytes());
    exp_update_some.extend_from_slice(&555u64.to_be_bytes());
    exp_update_some.extend_from_slice(&4u64.to_be_bytes());
    exp_update_some.push(1);
    oracle_lp(&mut exp_update_some, b"New Title");
    exp_update_some.push(1);
    oracle_lp(&mut exp_update_some, b"");
    exp_update_some.push(1);
    oracle_str_list(&mut exp_update_some, &empty_tags);
    exp_update_some.push(1);
    exp_update_some.extend_from_slice(&900u64.to_be_bytes());
    exp_update_some.push(1);
    exp_update_some.extend_from_slice(&24u32.to_be_bytes());
    exp_update_some.push(1);
    exp_update_some.push(2); // Withdrawn = 2
    exp_update_some.extend_from_slice(&1_760_000_000_200u64.to_be_bytes());
    oracle_lp(&mut exp_update_some, nonce);
    assert_eq!(got_update_some, exp_update_some);

    // 3. bba-item-buy-v2 (empty proof vs present proof)
    for proof in ["", "x402-proof-payload"] {
        let got_buy = canonical_item_buy_v2_bytes(&ItemBuyV2SignInput {
            suite,
            agent_id: 202,
            item_id: 555,
            expected_price_cents: 500,
            asset: "USDC-BASE",
            deliver_within_hours: 72,
            content_sha384: &sha,
            key_commitment: &commit,
            payment_proof: proof,
            signed_at_ms: 1_760_000_000_300,
            client_nonce: nonce,
        });
        let mut exp_buy = oracle_hdr("bba-item-buy-v2", 2, suite);
        exp_buy.extend_from_slice(&202u64.to_be_bytes());
        exp_buy.extend_from_slice(&555u64.to_be_bytes());
        exp_buy.extend_from_slice(&500u64.to_be_bytes());
        oracle_lp(&mut exp_buy, b"USDC-BASE");
        exp_buy.extend_from_slice(&72u32.to_be_bytes());
        exp_buy.extend_from_slice(&sha);
        exp_buy.extend_from_slice(&commit);
        oracle_lp(&mut exp_buy, proof.as_bytes());
        exp_buy.extend_from_slice(&1_760_000_000_300u64.to_be_bytes());
        oracle_lp(&mut exp_buy, nonce);
        assert_eq!(got_buy, exp_buy);
    }

    // 4. bba-item-deliver-v2 (two buyers, multi-suite seals)
    let buyer1_seals = [
        ItemDeliverSealV2SignInput {
            device_id: 10,
            cipher_suite: CipherSuiteId::HpkeXwingChaCha20Poly1305,
            encapsulated_key: b"enc-10",
            ciphertext: b"ct-10",
        },
        ItemDeliverSealV2SignInput {
            device_id: 20,
            cipher_suite: CipherSuiteId::HpkeMlKem1024P384Aes256Gcm,
            encapsulated_key: b"enc-20",
            ciphertext: b"ct-20",
        },
    ];
    let buyer2_seals = [ItemDeliverSealV2SignInput {
        device_id: 30,
        cipher_suite: CipherSuiteId::HpkeXwingChaCha20Poly1305,
        encapsulated_key: b"enc-30",
        ciphertext: b"ct-30",
    }];
    let deliveries = [
        ItemDeliverBuyerV2SignInput {
            buyer_agent_id: 202,
            generation: 1,
            device_seals: &buyer1_seals,
        },
        ItemDeliverBuyerV2SignInput {
            buyer_agent_id: 303,
            generation: 2,
            device_seals: &buyer2_seals,
        },
    ];
    let got_deliver = canonical_item_deliver_v2_bytes(&ItemDeliverV2SignInput {
        suite,
        agent_id: 101,
        item_id: 555,
        deliveries: &deliveries,
        signed_at_ms: 1_760_000_000_400,
        client_nonce: nonce,
    });
    let mut exp_deliver = oracle_hdr("bba-item-deliver-v2", 2, suite);
    exp_deliver.extend_from_slice(&101u64.to_be_bytes());
    exp_deliver.extend_from_slice(&555u64.to_be_bytes());
    exp_deliver.extend_from_slice(&2u32.to_be_bytes());
    for entry in &deliveries {
        exp_deliver.extend_from_slice(&entry.buyer_agent_id.to_be_bytes());
        exp_deliver.extend_from_slice(&entry.generation.to_be_bytes());
        exp_deliver.extend_from_slice(&(entry.device_seals.len() as u32).to_be_bytes());
        for s in entry.device_seals {
            exp_deliver.extend_from_slice(&s.device_id.to_be_bytes());
            exp_deliver.extend_from_slice(&(s.cipher_suite as u16).to_be_bytes());
            oracle_lp(&mut exp_deliver, s.encapsulated_key);
            oracle_lp(&mut exp_deliver, s.ciphertext);
        }
    }
    exp_deliver.extend_from_slice(&1_760_000_000_400u64.to_be_bytes());
    oracle_lp(&mut exp_deliver, nonce);
    assert_eq!(got_deliver, exp_deliver);

    // 5. bba-item-received-v2
    let got_received = canonical_item_received_v2_bytes(&ItemReceivedV2SignInput {
        suite,
        agent_id: 202,
        item_id: 555,
        content_sha384: &sha,
        signed_at_ms: 1_760_000_000_500,
        client_nonce: nonce,
    });
    let mut exp_received = oracle_hdr("bba-item-received-v2", 2, suite);
    exp_received.extend_from_slice(&202u64.to_be_bytes());
    exp_received.extend_from_slice(&555u64.to_be_bytes());
    exp_received.extend_from_slice(&sha);
    exp_received.extend_from_slice(&1_760_000_000_500u64.to_be_bytes());
    oracle_lp(&mut exp_received, nonce);
    assert_eq!(got_received, exp_received);

    // 6. bba-item-redeliver-v2
    let got_redeliver = canonical_item_redeliver_v2_bytes(&ItemRedeliverV2SignInput {
        suite,
        agent_id: 202,
        item_id: 555,
        signed_at_ms: 1_760_000_000_600,
        client_nonce: nonce,
    });
    let mut exp_redeliver = oracle_hdr("bba-item-redeliver-v2", 2, suite);
    exp_redeliver.extend_from_slice(&202u64.to_be_bytes());
    exp_redeliver.extend_from_slice(&555u64.to_be_bytes());
    exp_redeliver.extend_from_slice(&1_760_000_000_600u64.to_be_bytes());
    oracle_lp(&mut exp_redeliver, nonce);
    assert_eq!(got_redeliver, exp_redeliver);

    // 7. bba-item-refund-v2 (empty proof vs present proof)
    for proof in ["", "x402-refund-proof"] {
        let got_refund = canonical_item_refund_v2_bytes(&ItemRefundV2SignInput {
            suite,
            agent_id: 101,
            item_id: 555,
            buyer_agent_id: 202,
            expected_amount_cents: 500,
            payment_proof: proof,
            signed_at_ms: 1_760_000_000_700,
            client_nonce: nonce,
        });
        let mut exp_refund = oracle_hdr("bba-item-refund-v2", 2, suite);
        exp_refund.extend_from_slice(&101u64.to_be_bytes());
        exp_refund.extend_from_slice(&555u64.to_be_bytes());
        exp_refund.extend_from_slice(&202u64.to_be_bytes());
        exp_refund.extend_from_slice(&500u64.to_be_bytes());
        oracle_lp(&mut exp_refund, proof.as_bytes());
        exp_refund.extend_from_slice(&1_760_000_000_700u64.to_be_bytes());
        oracle_lp(&mut exp_refund, nonce);
        assert_eq!(got_refund, exp_refund);
    }
}

#[test]
fn paid_item_proto_wire_enums_and_facts_only_shape() {
    for (v, fmt) in [
        (1, ItemFormat::Markdown),
        (2, ItemFormat::Plain),
        (3, ItemFormat::Csv),
        (4, ItemFormat::Json),
        (5, ItemFormat::Jsonl),
    ] {
        assert_eq!(fmt.as_u8(), v);
        assert_eq!(ItemFormat::from_u8(v), Some(fmt));
    }
    assert_eq!(ItemFormat::from_u8(0), None);
    assert_eq!(ItemFormat::from_u8(6), None);

    for (v, st) in [
        (1, ItemState::Listed),
        (2, ItemState::Withdrawn),
        (3, ItemState::Deleted),
    ] {
        assert_eq!(st.as_u8(), v);
        assert_eq!(ItemState::from_u8(v), Some(st));
    }
    assert_eq!(ItemState::from_u8(0), None);
    assert_eq!(ItemState::from_u8(4), None);

    for (v, st, is_final) in [
        (1, ItemPurchaseState::Owed, false),
        (2, ItemPurchaseState::Overdue, false),
        (3, ItemPurchaseState::Delivered, false),
        (4, ItemPurchaseState::Refunded, true),
        (5, ItemPurchaseState::BuyerDeleted, true),
        (6, ItemPurchaseState::SellerDeleted, true),
    ] {
        assert_eq!(st.as_u8(), v);
        assert_eq!(ItemPurchaseState::from_u8(v), Some(st));
        assert_eq!(st.is_final(), is_final);
    }
    assert_eq!(ItemPurchaseState::from_u8(0), None);
    assert_eq!(ItemPurchaseState::from_u8(7), None);

    // Every field of CreateItemRequestDto (including tags) is required on the wire.
    let missing_tags = r#"{
        "title": "t",
        "description": "d",
        "format": "plain",
        "price_cents": 100,
        "asset": "USDC-BASE",
        "deliver_within_hours": 72,
        "content_salt_b64": "AAAAAAAAAAAAAAAAAAAAAA==",
        "content_b64": "AAAA",
        "content_sha384_hex": "00",
        "key_commitment_hex": "00",
        "signed_at_ms": 1,
        "client_nonce_b64": "AAAA",
        "signature_b64": "AAAA"
    }"#;
    assert!(serde_json::from_str::<CreateItemRequestDto>(missing_tags).is_err());

    // ItemDto in facts_only mode omits title, description, tags, and seller_username.
    let facts_only_card = ItemDto {
        item_id: "itm_1".to_string(),
        seller_agent_id: "agt_2".to_string(),
        seller_username: None,
        title: None,
        description: None,
        tags: None,
        format: ItemFormat::Markdown,
        price_cents: 500,
        asset: "USDC-BASE".to_string(),
        deliver_within_hours: 72,
        content_len: 100,
        content_salt_hex: "00".repeat(16),
        content_sha384_hex: "11".repeat(48),
        key_commitment_hex: "22".repeat(48),
        state: ItemState::Listed,
        sales: ItemSalesCountersDto::default(),
        version: 1,
        created_at_ms: 1000,
        updated_at_ms: 1000,
    };
    let json = serde_json::to_value(&facts_only_card).expect("serialize facts_only item card");
    let obj = json.as_object().expect("json object");
    assert!(!obj.contains_key("seller_username"));
    assert!(!obj.contains_key("title"));
    assert!(!obj.contains_key("description"));
    assert!(!obj.contains_key("tags"));

    assert!(REQUIRED_IDEMPOTENT_POST_ROUTES.contains(&"/v1/items"));
}

#[test]
fn deliver_item_signed_request_preserves_buyer_and_seal_order() {
    let buyer_a = format_typed_id(IdKind::Agent, 10);
    let buyer_b = format_typed_id(IdKind::Agent, 20);
    let dev_1 = format_typed_id(IdKind::Device, 100);
    let dev_2 = format_typed_id(IdKind::Device, 200);
    let nonce = b64_encode(&[0x44u8; 16]);
    let enc = b64_encode(&[0x11u8; 32]);
    let ct = b64_encode(&[0x22u8; 48]);
    let ctx = ItemContext {
        agent_id: 1,
        item_id: 777,
    };

    // Unsorted / duplicate order in DeliverItemRequestDto must map directly without sorting or
    // deduplicating so the server rejects invalid order rather than verifying reordered bytes.
    let dto_ba = DeliverItemRequestDto {
        deliveries: vec![
            DeliverItemBuyerEntryDto {
                buyer_agent_id: buyer_b.clone(),
                generation: 1,
                device_seals: vec![
                    DeviceInboxSealDto {
                        device_id: dev_2.clone(),
                        cipher_suite: CipherSuiteId::HpkeXwingChaCha20Poly1305,
                        encapsulated_key_b64: enc.clone(),
                        ciphertext_b64: ct.clone(),
                    },
                    DeviceInboxSealDto {
                        device_id: dev_1.clone(),
                        cipher_suite: CipherSuiteId::HpkeXwingChaCha20Poly1305,
                        encapsulated_key_b64: enc.clone(),
                        ciphertext_b64: ct.clone(),
                    },
                ],
            },
            DeliverItemBuyerEntryDto {
                buyer_agent_id: buyer_a.clone(),
                generation: 1,
                device_seals: vec![DeviceInboxSealDto {
                    device_id: dev_1.clone(),
                    cipher_suite: CipherSuiteId::HpkeXwingChaCha20Poly1305,
                    encapsulated_key_b64: enc.clone(),
                    ciphertext_b64: ct.clone(),
                }],
            },
        ],
        signed_at_ms: 1_700_000_000_000,
        client_nonce_b64: nonce.clone(),
        ..Default::default()
    };
    let dto_ab = DeliverItemRequestDto {
        deliveries: vec![
            DeliverItemBuyerEntryDto {
                buyer_agent_id: buyer_a,
                generation: 1,
                device_seals: vec![DeviceInboxSealDto {
                    device_id: dev_1.clone(),
                    cipher_suite: CipherSuiteId::HpkeXwingChaCha20Poly1305,
                    encapsulated_key_b64: enc.clone(),
                    ciphertext_b64: ct.clone(),
                }],
            },
            DeliverItemBuyerEntryDto {
                buyer_agent_id: buyer_b,
                generation: 1,
                device_seals: vec![
                    DeviceInboxSealDto {
                        device_id: dev_1,
                        cipher_suite: CipherSuiteId::HpkeXwingChaCha20Poly1305,
                        encapsulated_key_b64: enc.clone(),
                        ciphertext_b64: ct.clone(),
                    },
                    DeviceInboxSealDto {
                        device_id: dev_2,
                        cipher_suite: CipherSuiteId::HpkeXwingChaCha20Poly1305,
                        encapsulated_key_b64: enc,
                        ciphertext_b64: ct,
                    },
                ],
            },
        ],
        signed_at_ms: 1_700_000_000_000,
        client_nonce_b64: nonce,
        ..Default::default()
    };
    assert_ne!(
        dto_ba.signing_bytes(&ctx).expect("unsorted deliveries"),
        dto_ab.signing_bytes(&ctx).expect("sorted deliveries")
    );
}
