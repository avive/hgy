//! Canonical byte layout, domain-separation, and ML-DSA-87 signature verification tests for
//! `canonical_signup_verify_confirmed_v2_bytes` (`POST /v1/signup/verify` no-code confirmation-link
//! flow, `docs/design/24-signup-with-chatgpt.md` §2.2).

use bba_crypto::{
    RootIdentity, canonical_signup_verify_bytes, canonical_signup_verify_confirmed_v2_bytes,
    verify_ml_dsa_87,
};
use bba_proto::CipherSuiteId;

#[test]
fn signup_verify_confirmed_v2_exact_layout_domain_separation_and_roundtrip() {
    let token = "3f9a0c2e7b1d4e5f8a9b0c1d2e3f4a5b";
    let bytes = canonical_signup_verify_confirmed_v2_bytes(CipherSuiteId::MlDsa87, token);

    // Exact 71-byte layout for a 32-char hex signup_token:
    // "bba-signup-verify-confirmed-v2" (30 B) || 0x00 (1 B)
    // || protocol_version = 2 (u16 BE, 2 B) || suite_u16_be (2 B)
    // || LP(signup_token): len_u32_be (4 B) || signup_token (32 B)
    assert_eq!(bytes.len(), 30 + 1 + 2 + 2 + 4 + token.len());
    assert_eq!(&bytes[0..30], b"bba-signup-verify-confirmed-v2");
    assert_eq!(bytes[30], 0x00);
    assert_eq!(&bytes[31..33], &2u16.to_be_bytes());
    assert_eq!(
        &bytes[33..35],
        &(CipherSuiteId::MlDsa87 as u16).to_be_bytes()
    );
    assert_eq!(&bytes[35..39], &(token.len() as u32).to_be_bytes());
    assert_eq!(&bytes[39..], token.as_bytes());

    // Changing any character of signup_token changes the canonical signing input.
    let diff_token = canonical_signup_verify_confirmed_v2_bytes(
        CipherSuiteId::MlDsa87,
        "3f9a0c2e7b1d4e5f8a9b0c1d2e3f4a5c",
    );
    assert_ne!(bytes, diff_token);

    // Changing suite changes the canonical header bytes.
    let diff_suite =
        canonical_signup_verify_confirmed_v2_bytes(CipherSuiteId::HpkeXwingChaCha20Poly1305, token);
    assert_ne!(bytes, diff_suite);

    // Strictly domain-separated from v1 code-based signup verify (even if v1 is called with v2
    // header or empty code).
    let legacy_empty_code = canonical_signup_verify_bytes(2, CipherSuiteId::MlDsa87, token, "");
    assert_ne!(bytes, legacy_empty_code);

    // ML-DSA-87 sign and verify round-trip over the exact canonical bytes.
    let kp = RootIdentity::generate().expect("generate ML-DSA-87 keypair");
    let sig = kp.sign_bytes(&bytes).expect("sign confirmed v2 payload");
    verify_ml_dsa_87(kp.public_key_bytes(), &bytes, &sig)
        .expect("signature over canonical_signup_verify_confirmed_v2_bytes must verify");
    assert!(
        verify_ml_dsa_87(kp.public_key_bytes(), &diff_token, &sig).is_err(),
        "signature must not verify against a different signup_token"
    );
}
