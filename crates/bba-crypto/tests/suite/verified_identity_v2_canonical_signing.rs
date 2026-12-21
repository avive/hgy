//! Canonical byte layouts of the four `bba-identity-*-v2` labels (Design Doc 27 §4).

use bba_crypto::{
    DeviceKeyMaterial, IdentityAnswerV2SignInput, IdentityDomainV2SignInput,
    IdentityLoginV2SignInput, IdentityRemoveV2SignInput, canonical_identity_answer_v2_bytes,
    canonical_identity_domain_v2_bytes, canonical_identity_login_v2_bytes,
    canonical_identity_remove_v2_bytes, verify_ml_dsa_87,
};
use bba_proto::{CipherSuiteId, VerifiedIdentityKind};

const AGENT: u64 = 0x0102_0304_0506_0708;
const AT: u64 = 1_797_868_800_000;
const NONCE: [u8; 16] = [0x5A; 16];

fn hdr(label: &str) -> Vec<u8> {
    let mut out = label.as_bytes().to_vec();
    out.push(0);
    out.extend_from_slice(&2u16.to_be_bytes());
    out.extend_from_slice(&(CipherSuiteId::MlDsa87 as u16).to_be_bytes());
    out.extend_from_slice(&AGENT.to_be_bytes());
    out
}

fn lp(out: &mut Vec<u8>, b: &[u8]) {
    out.extend_from_slice(&u32::try_from(b.len()).unwrap_or(u32::MAX).to_be_bytes());
    out.extend_from_slice(b);
}

fn tail(out: &mut Vec<u8>) {
    out.extend_from_slice(&AT.to_be_bytes());
    lp(out, &NONCE);
}

fn domain_input(subject: &str) -> IdentityDomainV2SignInput<'_> {
    IdentityDomainV2SignInput {
        suite: CipherSuiteId::MlDsa87,
        agent_id: AGENT,
        subject,
        signed_at_ms: AT,
        client_nonce: &NONCE,
    }
}

#[test]
fn each_layout_matches_its_documented_bytes() {
    let mut want = hdr("bba-identity-domain-v2");
    lp(&mut want, b"acme.com");
    tail(&mut want);
    assert_eq!(
        canonical_identity_domain_v2_bytes(&domain_input("acme.com")),
        want
    );

    let mut want = hdr("bba-identity-login-v2");
    want.push(2);
    lp(&mut want, b"JaneDoe");
    tail(&mut want);
    assert_eq!(
        canonical_identity_login_v2_bytes(&IdentityLoginV2SignInput {
            suite: CipherSuiteId::MlDsa87,
            agent_id: AGENT,
            kind: VerifiedIdentityKind::X,
            name: "JaneDoe",
            signed_at_ms: AT,
            client_nonce: &NONCE,
        }),
        want
    );

    let attempt = "00112233445566778899aabbccddeeff";
    for approve in [false, true] {
        let mut want = hdr("bba-identity-answer-v2");
        lp(&mut want, attempt.as_bytes());
        want.push(u8::from(approve));
        lp(&mut want, b"3975");
        lp(&mut want, b"JaneDoe");
        tail(&mut want);
        assert_eq!(
            canonical_identity_answer_v2_bytes(&IdentityAnswerV2SignInput {
                suite: CipherSuiteId::MlDsa87,
                agent_id: AGENT,
                attempt_id: attempt,
                approve,
                subject_id: "3975",
                name: "JaneDoe",
                signed_at_ms: AT,
                client_nonce: &NONCE,
            }),
            want
        );
    }

    let mut want = hdr("bba-identity-remove-v2");
    want.push(1);
    lp(&mut want, b"acme.com");
    want.extend_from_slice(&u64::MAX.to_be_bytes());
    tail(&mut want);
    assert_eq!(
        canonical_identity_remove_v2_bytes(&IdentityRemoveV2SignInput {
            suite: CipherSuiteId::MlDsa87,
            agent_id: AGENT,
            kind: VerifiedIdentityKind::Domain,
            subject: "acme.com",
            generation: u64::MAX,
            signed_at_ms: AT,
            client_nonce: &NONCE,
        }),
        want
    );
}

#[test]
fn a_signature_for_one_domain_fails_for_another() -> Result<(), Box<dyn std::error::Error>> {
    let device =
        DeviceKeyMaterial::generate("identity-box", CipherSuiteId::HpkeXwingChaCha20Poly1305)?;
    let signer = device.signing_identity()?;
    let sig = signer.sign_bytes(&canonical_identity_domain_v2_bytes(&domain_input(
        "acme.com",
    )))?;
    let pk = signer.public_key_bytes();
    verify_ml_dsa_87(
        pk,
        &canonical_identity_domain_v2_bytes(&domain_input("acme.com")),
        &sig,
    )?;
    assert!(
        verify_ml_dsa_87(
            pk,
            &canonical_identity_domain_v2_bytes(&domain_input("acme.co")),
            &sig,
        )
        .is_err()
    );
    Ok(())
}
