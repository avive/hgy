//! Canonical byte layout, domain separation, and ML-DSA-87 verification tests for
//! `canonical_channel_invite_accept_v2_bytes` (`POST /v1/groups/{id}/invites/accept`).

use bba_crypto::{
    RootIdentity, canonical_channel_invite_accept_v2_bytes,
    canonical_channel_invite_decline_v2_bytes, canonical_channel_invite_v2_bytes, verify_ml_dsa_87,
};
use bba_proto::CipherSuiteId;

#[test]
fn channel_invite_accept_v2_layout_domain_separation_and_roundtrip() {
    let channel_id = 0x0193_a1b2_c3d4_0501u64;
    let signed_at_ms = 1_796_000_000_000u64;
    let nonce = [0xc0u8; 16];

    let bytes = canonical_channel_invite_accept_v2_bytes(
        CipherSuiteId::MlDsa87,
        channel_id,
        signed_at_ms,
        &nonce,
    );

    // Exact 69-byte layout:
    // "bba-channel-invite-accept-v2" (28 B) || 0x00 (1 B)
    // || protocol_version = 2 (u16 BE, 2 B) || suite_u16_be (2 B)
    // || channel_id (u64 BE, 8 B) || signed_at_ms (u64 BE, 8 B)
    // || LP(nonce): 16 (u32 BE, 4 B) || nonce (16 B) = 69 bytes.
    assert_eq!(bytes.len(), 28 + 1 + 2 + 2 + 8 + 8 + 4 + 16);
    assert_eq!(&bytes[0..28], b"bba-channel-invite-accept-v2");
    assert_eq!(bytes[28], 0x00);
    assert_eq!(&bytes[29..31], &2u16.to_be_bytes());
    assert_eq!(
        &bytes[31..33],
        &(CipherSuiteId::MlDsa87 as u16).to_be_bytes()
    );
    assert_eq!(&bytes[33..41], &channel_id.to_be_bytes());
    assert_eq!(&bytes[41..49], &signed_at_ms.to_be_bytes());
    assert_eq!(&bytes[49..53], &16u32.to_be_bytes());
    assert_eq!(&bytes[53..69], &nonce);

    // Strict domain separation against invite and decline layouts.
    let decline = canonical_channel_invite_decline_v2_bytes(
        CipherSuiteId::MlDsa87,
        channel_id,
        signed_at_ms,
        &nonce,
    );
    assert_ne!(bytes, decline);
    let invite = canonical_channel_invite_v2_bytes(
        CipherSuiteId::MlDsa87,
        channel_id,
        0,
        signed_at_ms,
        &nonce,
    );
    assert_ne!(bytes, invite);

    // Sensitivity to every signed parameter.
    let diff_suite = canonical_channel_invite_accept_v2_bytes(
        CipherSuiteId::HpkeXwingChaCha20Poly1305,
        channel_id,
        signed_at_ms,
        &nonce,
    );
    let diff_channel = canonical_channel_invite_accept_v2_bytes(
        CipherSuiteId::MlDsa87,
        channel_id + 1,
        signed_at_ms,
        &nonce,
    );
    let diff_ts = canonical_channel_invite_accept_v2_bytes(
        CipherSuiteId::MlDsa87,
        channel_id,
        signed_at_ms + 1,
        &nonce,
    );
    let mut nonce_flipped = nonce;
    nonce_flipped[15] ^= 0x01;
    let diff_nonce = canonical_channel_invite_accept_v2_bytes(
        CipherSuiteId::MlDsa87,
        channel_id,
        signed_at_ms,
        &nonce_flipped,
    );
    for other in [&diff_suite, &diff_channel, &diff_ts, &diff_nonce] {
        assert_ne!(&bytes, other);
    }

    // ML-DSA-87 sign and verify round-trip.
    let kp = RootIdentity::generate().expect("generate ML-DSA-87 keypair");
    let sig = kp.sign_bytes(&bytes).expect("sign accept-invite v2");
    verify_ml_dsa_87(kp.public_key_bytes(), &bytes, &sig)
        .expect("signature over canonical_channel_invite_accept_v2_bytes must verify");
    for other in [&diff_channel, &diff_ts, &diff_nonce] {
        assert!(verify_ml_dsa_87(kp.public_key_bytes(), other, &sig).is_err());
    }
}
