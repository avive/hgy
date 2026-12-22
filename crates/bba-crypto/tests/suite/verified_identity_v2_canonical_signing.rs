//! Canonical byte layouts of the six `bba-identity-*-v2` labels (Design Docs 27 §4 and 28 §4).

use bba_crypto::{
    DeviceKeyMaterial, IdentityAnswerV2SignInput, IdentityDomainV2SignInput,
    IdentityLoginV2SignInput, IdentityPostCheckV2SignInput, IdentityPostStartV2SignInput,
    IdentityRemoveV2SignInput, canonical_identity_answer_v2_bytes,
    canonical_identity_domain_v2_bytes, canonical_identity_login_v2_bytes,
    canonical_identity_post_check_v2_bytes, canonical_identity_post_start_v2_bytes,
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
fn posted_code_layouts_match_their_documented_bytes_and_bind_the_post() {
    let mut want = hdr("bba-identity-post-start-v2");
    want.push(5);
    lp(&mut want, b"Jane-Doe");
    tail(&mut want);
    assert_eq!(
        canonical_identity_post_start_v2_bytes(&IdentityPostStartV2SignInput {
            suite: CipherSuiteId::MlDsa87,
            agent_id: AGENT,
            kind: VerifiedIdentityKind::Linkedin,
            name: "Jane-Doe",
            signed_at_ms: AT,
            client_nonce: &NONCE,
        }),
        want
    );

    // An absent post ID is signed as an empty string.
    for post_id in ["2135198701941313552", ""] {
        let mut want = hdr("bba-identity-post-check-v2");
        want.push(2);
        lp(&mut want, b"JaneDoe");
        lp(&mut want, post_id.as_bytes());
        tail(&mut want);
        assert_eq!(
            canonical_identity_post_check_v2_bytes(&IdentityPostCheckV2SignInput {
                suite: CipherSuiteId::MlDsa87,
                agent_id: AGENT,
                kind: VerifiedIdentityKind::X,
                name: "JaneDoe",
                post_id,
                signed_at_ms: AT,
                client_nonce: &NONCE,
            }),
            want
        );
    }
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

#[test]
fn non_ascii_empty_all_kinds_field_sensitivity_and_signatures()
-> Result<(), Box<dyn std::error::Error>> {
    // Non-ASCII and empty strings are signed verbatim as raw UTF-8 bytes before normalization.
    let mut want_utf8 = hdr("bba-identity-domain-v2");
    lp(&mut want_utf8, "bücher.example".as_bytes());
    tail(&mut want_utf8);
    assert_eq!(
        canonical_identity_domain_v2_bytes(&domain_input("bücher.example")),
        want_utf8
    );

    let mut want_empty = hdr("bba-identity-domain-v2");
    lp(&mut want_empty, b"");
    tail(&mut want_empty);
    assert_eq!(
        canonical_identity_domain_v2_bytes(&domain_input("")),
        want_empty
    );

    // Every site kind (2..=7) encodes its exact numeric tag in `bba-identity-login-v2`, including
    // non-ASCII and empty account strings.
    let site_kinds = [
        (VerifiedIdentityKind::X, 2u8),
        (VerifiedIdentityKind::Facebook, 3u8),
        (VerifiedIdentityKind::Instagram, 4u8),
        (VerifiedIdentityKind::Linkedin, 5u8),
        (VerifiedIdentityKind::Linktree, 6u8),
        (VerifiedIdentityKind::FacebookPage, 7u8),
    ];
    for (kind, byte) in site_kinds {
        for name in ["", "José", "JaneDoe"] {
            let mut want = hdr("bba-identity-login-v2");
            want.push(byte);
            lp(&mut want, name.as_bytes());
            tail(&mut want);
            assert_eq!(
                canonical_identity_login_v2_bytes(&IdentityLoginV2SignInput {
                    suite: CipherSuiteId::MlDsa87,
                    agent_id: AGENT,
                    kind,
                    name,
                    signed_at_ms: AT,
                    client_nonce: &NONCE,
                }),
                want
            );
        }
    }

    // Every kind (1..=7), including generation 1 and u64::MAX, empty and non-ASCII subjects.
    for (kind, byte) in [(VerifiedIdentityKind::Domain, 1u8)]
        .into_iter()
        .chain(site_kinds)
    {
        for (subject, generation) in [("", 1u64), ("bücher.example", u64::MAX)] {
            let mut want = hdr("bba-identity-remove-v2");
            want.push(byte);
            lp(&mut want, subject.as_bytes());
            want.extend_from_slice(&generation.to_be_bytes());
            tail(&mut want);
            assert_eq!(
                canonical_identity_remove_v2_bytes(&IdentityRemoveV2SignInput {
                    suite: CipherSuiteId::MlDsa87,
                    agent_id: AGENT,
                    kind,
                    subject,
                    generation,
                    signed_at_ms: AT,
                    client_nonce: &NONCE,
                }),
                want
            );
        }
    }

    // Field-sensitivity: flipping any field on any of the four layouts yields distinct bytes and
    // fails ML-DSA-87 signature verification.
    let device =
        DeviceKeyMaterial::generate("identity-all", CipherSuiteId::HpkeXwingChaCha20Poly1305)?;
    let signer = device.signing_identity()?;
    let pk = signer.public_key_bytes();

    let mut alt_nonce = NONCE;
    alt_nonce[15] ^= 0x01;

    // 1. domain
    let dom_base = canonical_identity_domain_v2_bytes(&domain_input("acme.com"));
    let dom_sig = signer.sign_bytes(&dom_base)?;
    for alt in [
        canonical_identity_domain_v2_bytes(&IdentityDomainV2SignInput {
            agent_id: AGENT + 1,
            ..domain_input("acme.com")
        }),
        canonical_identity_domain_v2_bytes(&domain_input("acme.org")),
        canonical_identity_domain_v2_bytes(&IdentityDomainV2SignInput {
            signed_at_ms: AT + 1,
            ..domain_input("acme.com")
        }),
        canonical_identity_domain_v2_bytes(&IdentityDomainV2SignInput {
            client_nonce: &alt_nonce,
            ..domain_input("acme.com")
        }),
    ] {
        assert_ne!(dom_base, alt);
        assert!(verify_ml_dsa_87(pk, &alt, &dom_sig).is_err());
    }

    // 2. login
    let login_in = IdentityLoginV2SignInput {
        suite: CipherSuiteId::MlDsa87,
        agent_id: AGENT,
        kind: VerifiedIdentityKind::X,
        name: "JaneDoe",
        signed_at_ms: AT,
        client_nonce: &NONCE,
    };
    let login_base = canonical_identity_login_v2_bytes(&login_in);
    let login_sig = signer.sign_bytes(&login_base)?;
    verify_ml_dsa_87(pk, &login_base, &login_sig)?;
    for alt in [
        canonical_identity_login_v2_bytes(&IdentityLoginV2SignInput {
            agent_id: AGENT + 1,
            ..login_in
        }),
        canonical_identity_login_v2_bytes(&IdentityLoginV2SignInput {
            kind: VerifiedIdentityKind::Linktree,
            ..login_in
        }),
        canonical_identity_login_v2_bytes(&IdentityLoginV2SignInput {
            name: "JaneDo",
            ..login_in
        }),
        canonical_identity_login_v2_bytes(&IdentityLoginV2SignInput {
            signed_at_ms: AT + 1,
            ..login_in
        }),
        canonical_identity_login_v2_bytes(&IdentityLoginV2SignInput {
            client_nonce: &alt_nonce,
            ..login_in
        }),
    ] {
        assert_ne!(login_base, alt);
        assert!(verify_ml_dsa_87(pk, &alt, &login_sig).is_err());
    }

    // 3. answer (including empty & non-ASCII edge inputs)
    let ans_in = IdentityAnswerV2SignInput {
        suite: CipherSuiteId::MlDsa87,
        agent_id: AGENT,
        attempt_id: "00112233445566778899aabbccddeeff",
        approve: true,
        subject_id: "3975",
        name: "José",
        signed_at_ms: AT,
        client_nonce: &NONCE,
    };
    let ans_base = canonical_identity_answer_v2_bytes(&ans_in);
    let ans_sig = signer.sign_bytes(&ans_base)?;
    verify_ml_dsa_87(pk, &ans_base, &ans_sig)?;
    for alt in [
        canonical_identity_answer_v2_bytes(&IdentityAnswerV2SignInput {
            agent_id: AGENT + 1,
            ..ans_in
        }),
        canonical_identity_answer_v2_bytes(&IdentityAnswerV2SignInput {
            attempt_id: "",
            ..ans_in
        }),
        canonical_identity_answer_v2_bytes(&IdentityAnswerV2SignInput {
            approve: false,
            ..ans_in
        }),
        canonical_identity_answer_v2_bytes(&IdentityAnswerV2SignInput {
            subject_id: "3976",
            ..ans_in
        }),
        canonical_identity_answer_v2_bytes(&IdentityAnswerV2SignInput {
            name: "JaneDoe",
            ..ans_in
        }),
        canonical_identity_answer_v2_bytes(&IdentityAnswerV2SignInput {
            signed_at_ms: AT + 1,
            ..ans_in
        }),
        canonical_identity_answer_v2_bytes(&IdentityAnswerV2SignInput {
            client_nonce: &alt_nonce,
            ..ans_in
        }),
    ] {
        assert_ne!(ans_base, alt);
        assert!(verify_ml_dsa_87(pk, &alt, &ans_sig).is_err());
    }

    // 4. remove
    let rem_in = IdentityRemoveV2SignInput {
        suite: CipherSuiteId::MlDsa87,
        agent_id: AGENT,
        kind: VerifiedIdentityKind::X,
        subject: "3975",
        generation: 42,
        signed_at_ms: AT,
        client_nonce: &NONCE,
    };
    let rem_base = canonical_identity_remove_v2_bytes(&rem_in);
    let rem_sig = signer.sign_bytes(&rem_base)?;
    verify_ml_dsa_87(pk, &rem_base, &rem_sig)?;
    for alt in [
        canonical_identity_remove_v2_bytes(&IdentityRemoveV2SignInput {
            agent_id: AGENT + 1,
            ..rem_in
        }),
        canonical_identity_remove_v2_bytes(&IdentityRemoveV2SignInput {
            kind: VerifiedIdentityKind::Domain,
            ..rem_in
        }),
        canonical_identity_remove_v2_bytes(&IdentityRemoveV2SignInput {
            subject: "3976",
            ..rem_in
        }),
        canonical_identity_remove_v2_bytes(&IdentityRemoveV2SignInput {
            generation: 43,
            ..rem_in
        }),
        canonical_identity_remove_v2_bytes(&IdentityRemoveV2SignInput {
            signed_at_ms: AT + 1,
            ..rem_in
        }),
        canonical_identity_remove_v2_bytes(&IdentityRemoveV2SignInput {
            client_nonce: &alt_nonce,
            ..rem_in
        }),
    ] {
        assert_ne!(rem_base, alt);
        assert!(verify_ml_dsa_87(pk, &alt, &rem_sig).is_err());
    }

    Ok(())
}
