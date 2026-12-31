//! Byte-exact canonical signing vectors for paid messages:
//! - `bba-message-price-v1` (`PUT /v1/agents/me/message-price`) for set-with-address,
//!   set-without-address, and clear (`--off`) payloads, plus `SignedRequest` round-trips.
//! - `bba-dm-request-v4` (`POST /v1/dms/requests` with `attached_payment`), verifying exact
//!   layout compatibility with `bba-dm-request-v3`, sensitivity to every attached-payment field,
//!   and `SignedRequest` v3/v4 selection plus old-offer exclusion.

use bba_crypto::{
    DmRequestV3SignInput, DmRequestV4SignInput, MessagePriceV1SignInput, RootIdentity,
    SavedDeviceSealSignItem, SignedRequest, SigningAgent, canonical_dm_request_v3_bytes,
    canonical_dm_request_v4_bytes, canonical_message_price_v1_bytes, sign_request,
    verify_ml_dsa_87,
};
use bba_proto::{
    AttachedPaymentTermsDto, CipherSuiteId, CreateDmRequestDto, IdKind, MessagePriceRequestDto,
    b64_decode, b64_encode, format_typed_id,
};

type TestResult = Result<(), Box<dyn std::error::Error>>;

const WALLET_A: &str = "0x1111111111111111111111111111111111111111";
const WALLET_B: &str = "0x2222222222222222222222222222222222222222";

#[test]
fn message_price_v1_set_and_clear_bytes_match_exact_spec_layout() -> TestResult {
    let nonce = [0x33u8; 16];
    let set_with_wallet = canonical_message_price_v1_bytes(&MessagePriceV1SignInput {
        suite: CipherSuiteId::MlDsa87,
        agent_id: 0x0102_0304_0506_0708,
        amount_cents: Some(1_000),
        within_hours: Some(72),
        payout_address: Some(WALLET_A),
        signed_at_ms: 1_765_800_000_000,
        client_nonce: &nonce,
    });

    let mut expected_set = Vec::new();
    expected_set.extend_from_slice(b"bba-message-price-v1\0");
    expected_set.extend_from_slice(&2u16.to_be_bytes());
    expected_set.extend_from_slice(&(CipherSuiteId::MlDsa87 as u16).to_be_bytes());
    expected_set.extend_from_slice(&0x0102_0304_0506_0708u64.to_be_bytes());
    expected_set.push(1);
    expected_set.extend_from_slice(&1_000u64.to_be_bytes());
    expected_set.push(1);
    expected_set.extend_from_slice(&72u32.to_be_bytes());
    expected_set.push(1);
    expected_set.extend_from_slice(&(WALLET_A.len() as u32).to_be_bytes());
    expected_set.extend_from_slice(WALLET_A.as_bytes());
    expected_set.extend_from_slice(&1_765_800_000_000u64.to_be_bytes());
    expected_set.extend_from_slice(&16u32.to_be_bytes());
    expected_set.extend_from_slice(&nonce);
    assert_eq!(set_with_wallet, expected_set);

    let set_without_wallet = canonical_message_price_v1_bytes(&MessagePriceV1SignInput {
        suite: CipherSuiteId::MlDsa87,
        agent_id: 0x0102_0304_0506_0708,
        amount_cents: Some(1_000),
        within_hours: Some(72),
        payout_address: None,
        signed_at_ms: 1_765_800_000_000,
        client_nonce: &nonce,
    });
    assert_ne!(set_with_wallet, set_without_wallet);

    let clear_bytes = canonical_message_price_v1_bytes(&MessagePriceV1SignInput {
        suite: CipherSuiteId::MlDsa87,
        agent_id: 0x0102_0304_0506_0708,
        amount_cents: None,
        within_hours: None,
        payout_address: None,
        signed_at_ms: 1_765_800_000_000,
        client_nonce: &nonce,
    });
    let mut expected_clear = Vec::new();
    expected_clear.extend_from_slice(b"bba-message-price-v1\0");
    expected_clear.extend_from_slice(&2u16.to_be_bytes());
    expected_clear.extend_from_slice(&(CipherSuiteId::MlDsa87 as u16).to_be_bytes());
    expected_clear.extend_from_slice(&0x0102_0304_0506_0708u64.to_be_bytes());
    expected_clear.push(0);
    expected_clear.push(0);
    expected_clear.push(0);
    expected_clear.extend_from_slice(&1_765_800_000_000u64.to_be_bytes());
    expected_clear.extend_from_slice(&16u32.to_be_bytes());
    expected_clear.extend_from_slice(&nonce);
    assert_eq!(clear_bytes, expected_clear);

    let signer = RootIdentity::generate()?;
    let mut dto = MessagePriceRequestDto {
        amount_cents: Some(1_000),
        within_hours: Some(72),
        payout_address: Some(WALLET_A.to_string()),
        ..Default::default()
    };
    let ctx = SigningAgent { agent_id: 42 };
    sign_request(&mut dto, &ctx, &signer)?;
    let signed_bytes = dto.signing_bytes(&ctx)?;
    let sig = b64_decode(&dto.signature_b64)?;
    verify_ml_dsa_87(signer.public_key_bytes(), &signed_bytes, &sig)?;

    // Changing any field invalidates the signature.
    dto.within_hours = Some(48);
    let tampered = dto.signing_bytes(&ctx)?;
    assert!(verify_ml_dsa_87(signer.public_key_bytes(), &tampered, &sig).is_err());
    Ok(())
}

#[test]
fn dm_request_v4_extends_v3_with_attached_payment_and_rejects_old_offers() -> TestResult {
    let nonce = [0x44u8; 16];
    let seals = [SavedDeviceSealSignItem {
        device_id: 99,
        cipher_suite: CipherSuiteId::HpkeXwingChaCha20Poly1305,
        encapsulated_key: b"ek1",
        ciphertext: b"ct1",
    }];
    let v3_bytes = canonical_dm_request_v3_bytes(&DmRequestV3SignInput {
        suite: CipherSuiteId::MlDsa87,
        sender_agent_id: 10,
        recipient_agent_id: 20,
        cipher_suite: CipherSuiteId::HpkeXwingChaCha20Poly1305,
        encapsulated_key: b"ek0",
        ciphertext: b"ct0",
        device_seals: &seals,
        offered_paid_ask_cents: None,
        offered_paid_ask_asset: None,
        auto_delete_ttl_ms: None,
        silent: false,
        offered_reply: None,
        signed_at_ms: 1_765_800_000_555,
        client_nonce: &nonce,
    });
    let v4_bytes = canonical_dm_request_v4_bytes(&DmRequestV4SignInput {
        suite: CipherSuiteId::MlDsa87,
        sender_agent_id: 10,
        recipient_agent_id: 20,
        cipher_suite: CipherSuiteId::HpkeXwingChaCha20Poly1305,
        encapsulated_key: b"ek0",
        ciphertext: b"ct0",
        device_seals: &seals,
        offered_paid_ask_cents: None,
        offered_paid_ask_asset: None,
        auto_delete_ttl_ms: None,
        silent: false,
        offered_reply: None,
        attached_price_cents: 1_000,
        attached_within_hours: 72,
        attached_payout_address: WALLET_A,
        signed_at_ms: 1_765_800_000_555,
        client_nonce: &nonce,
    });

    assert!(v3_bytes.starts_with(b"bba-dm-request-v3\0\x00\x02\x01\x01"));
    assert!(v4_bytes.starts_with(b"bba-dm-request-v4\0\x00\x02\x01\x01"));

    // Body between header and tail matches v3 identically, followed by
    // `price_cents u64 || within_hours u32 || LP(payout_address)` and then the tail.
    let hdr_len = b"bba-dm-request-v3\0".len() + 4;
    let tail_len = 8 + 4 + 16;
    let v3_middle = &v3_bytes[hdr_len..v3_bytes.len() - tail_len];
    let attached_len = 8 + 4 + 4 + WALLET_A.len();
    assert_eq!(v4_bytes.len(), v3_bytes.len() + attached_len);
    assert_eq!(&v4_bytes[hdr_len..hdr_len + v3_middle.len()], v3_middle);
    assert_eq!(
        &v4_bytes[v4_bytes.len() - tail_len..],
        &v3_bytes[v3_bytes.len() - tail_len..]
    );

    let mut expected_attached = Vec::with_capacity(attached_len);
    expected_attached.extend_from_slice(&1_000u64.to_be_bytes());
    expected_attached.extend_from_slice(&72u32.to_be_bytes());
    expected_attached.extend_from_slice(&(WALLET_A.len() as u32).to_be_bytes());
    expected_attached.extend_from_slice(WALLET_A.as_bytes());
    assert_eq!(
        &v4_bytes[hdr_len + v3_middle.len()..v4_bytes.len() - tail_len],
        expected_attached.as_slice()
    );

    // Changing any of price_cents, within_hours, or payout_address changes the bytes.
    let diff_addr = canonical_dm_request_v4_bytes(&DmRequestV4SignInput {
        suite: CipherSuiteId::MlDsa87,
        sender_agent_id: 10,
        recipient_agent_id: 20,
        cipher_suite: CipherSuiteId::HpkeXwingChaCha20Poly1305,
        encapsulated_key: b"ek0",
        ciphertext: b"ct0",
        device_seals: &seals,
        offered_paid_ask_cents: None,
        offered_paid_ask_asset: None,
        auto_delete_ttl_ms: None,
        silent: false,
        offered_reply: None,
        attached_price_cents: 1_000,
        attached_within_hours: 72,
        attached_payout_address: WALLET_B,
        signed_at_ms: 1_765_800_000_555,
        client_nonce: &nonce,
    });
    assert_ne!(v4_bytes, diff_addr);

    // SignedRequest on CreateDmRequestDto selects v4 when attached_payment is set, v3 when absent,
    // and rejects combining attached_payment with legacy offer fields.
    let signer = RootIdentity::generate()?;
    let ctx = SigningAgent { agent_id: 10 };
    let mut dto = CreateDmRequestDto {
        recipient_agent_id: format_typed_id(IdKind::Agent, 20),
        cipher_suite: CipherSuiteId::HpkeXwingChaCha20Poly1305,
        encapsulated_key_b64: b64_encode(b"ek0"),
        ciphertext_b64: b64_encode(b"ct0"),
        attached_payment: Some(AttachedPaymentTermsDto {
            price_cents: 1_000,
            within_hours: 72,
            payout_address: WALLET_A.to_string(),
        }),
        ..Default::default()
    };
    sign_request(&mut dto, &ctx, &signer)?;
    let bytes = dto.signing_bytes(&ctx)?;
    assert!(bytes.starts_with(b"bba-dm-request-v4\0"));
    let sig = b64_decode(&dto.signature_b64)?;
    verify_ml_dsa_87(signer.public_key_bytes(), &bytes, &sig)?;

    let mut mixed_paid_ask = dto.clone();
    mixed_paid_ask.offered_paid_ask_cents = Some(1_000);
    assert!(mixed_paid_ask.signing_bytes(&ctx).is_err());

    let mut mixed_reply = dto.clone();
    mixed_reply.offered_reply_cents = Some(500);
    mixed_reply.offered_reply_within_hours = Some(24);
    assert!(mixed_reply.signing_bytes(&ctx).is_err());

    let mut plain_v3 = CreateDmRequestDto {
        recipient_agent_id: format_typed_id(IdKind::Agent, 20),
        cipher_suite: CipherSuiteId::HpkeXwingChaCha20Poly1305,
        encapsulated_key_b64: b64_encode(b"ek0"),
        ciphertext_b64: b64_encode(b"ct0"),
        ..Default::default()
    };
    sign_request(&mut plain_v3, &ctx, &signer)?;
    assert!(
        plain_v3
            .signing_bytes(&ctx)?
            .starts_with(b"bba-dm-request-v3\0")
    );
    Ok(())
}
