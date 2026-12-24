//! `sign_request` completes a request body through the body's own mapping, the one the server
//! checks with: it writes the time, a fresh nonce and a signature that verifies over
//! `signing_bytes`. A version 1 body gets the signature only. A body with several signatures gets
//! all of them from one call, and a part without its signature is an error, never a request with
//! fewer parts.

use bba_crypto::{
    BountyContext, GroupTargetContext, ListContext, MultiSignedRequest, RootIdentity,
    SignedRequest, SigningInputProblem, sign_request, sign_request_parts, signed_parts,
    verify_ml_dsa_87,
};
use bba_proto::{
    CipherSuiteId, DeleteNamedListRequestDto, EditBountyDto, IdKind, MlsCommitRequestDto,
    b64_decode, b64_encode, format_typed_id,
};

const TEST_SEED: [u8; 32] = [7u8; 32];

fn verifies(signer: &RootIdentity, bytes: &[u8], signature_b64: &str) -> bool {
    b64_decode(signature_b64).is_ok_and(|signature| {
        verify_ml_dsa_87(signer.public_key_bytes(), bytes, &signature).is_ok()
    })
}

fn commit_with_group_info() -> MlsCommitRequestDto {
    MlsCommitRequestDto {
        protocol_version: 2,
        signature_suite: CipherSuiteId::MlDsa87,
        expected_epoch: 7,
        add_agent_ids: vec![format_typed_id(IdKind::Agent, 11)],
        commit_ciphertext_b64: b64_encode(b"commit"),
        new_group_info_b64: Some(b64_encode(b"group info")),
        new_ratchet_tree_b64: Some(b64_encode(b"ratchet tree")),
        ..MlsCommitRequestDto::default()
    }
}

#[test]
fn a_signed_body_carries_time_nonce_and_a_signature_over_its_own_mapping() {
    let signer = RootIdentity::from_seed(TEST_SEED).expect("test key");
    let ctx = ListContext {
        agent_id: 3,
        list_id: 9,
    };
    let mut body = DeleteNamedListRequestDto::default();
    sign_request(&mut body, &ctx, &signer).expect("sign");

    assert!(body.signed_at_ms > 0, "the time is written");
    assert_eq!(
        b64_decode(&body.client_nonce_b64).expect("nonce").len(),
        16,
        "a 16-byte nonce is written"
    );
    let bytes = body.signing_bytes(&ctx).expect("bytes");
    assert!(verifies(&signer, &bytes, body.signature_b64()));

    // The list in the path is signed: the same body does not verify for another list.
    let other_list = ListContext {
        agent_id: 3,
        list_id: 10,
    };
    let other_bytes = body.signing_bytes(&other_list).expect("bytes");
    assert!(!verifies(&signer, &other_bytes, body.signature_b64()));
}

#[test]
fn a_version_1_body_gets_a_signature_and_no_time_or_nonce() {
    let signer = RootIdentity::from_seed(TEST_SEED).expect("test key");
    let ctx = BountyContext { bounty_id: 5 };
    let mut body = EditBountyDto {
        protocol_version: 1,
        signature_suite: CipherSuiteId::MlDsa87,
        amount_cents: Some(3000),
        acceptance_criteria: None,
        deadline_ms: None,
        signature_b64: String::new(),
    };
    sign_request(&mut body, &ctx, &signer).expect("sign");

    let envelope = body.envelope();
    assert_eq!(envelope.signed_at_ms, None);
    assert_eq!(envelope.client_nonce_b64, None);
    let bytes = body.signing_bytes(&ctx).expect("bytes");
    assert!(verifies(&signer, &bytes, body.signature_b64()));
}

#[test]
fn a_commit_with_a_group_info_gets_both_signatures_from_one_call() {
    let signer = RootIdentity::from_seed(TEST_SEED).expect("test key");
    let ctx = GroupTargetContext { channel_id: 21 };
    let mut body = commit_with_group_info();
    sign_request_parts(&mut body, &ctx, &signer).expect("sign");

    let parts = signed_parts(&body, &ctx).expect("parts");
    let labels: Vec<&str> = parts.iter().map(|p| p.label).collect();
    assert_eq!(labels, ["bba-mls-commit-ext-v2", "bba-mls-group-info-v2"]);
    for part in parts.iter() {
        assert!(
            verifies(&signer, &part.bytes, part.signature_b64),
            "{} verifies",
            part.label
        );
    }
    assert_ne!(
        parts.first.bytes, parts.rest[0].bytes,
        "each signature covers its own bytes"
    );
}

#[test]
fn a_commit_without_a_group_info_has_one_signature() {
    let signer = RootIdentity::from_seed(TEST_SEED).expect("test key");
    let ctx = GroupTargetContext { channel_id: 21 };
    let mut body = MlsCommitRequestDto {
        protocol_version: 2,
        signature_suite: CipherSuiteId::MlDsa87,
        remove_agent_ids: vec![format_typed_id(IdKind::Agent, 12)],
        remove_if_expired_only: true,
        commit_ciphertext_b64: b64_encode(b"commit"),
        ..MlsCommitRequestDto::default()
    };
    sign_request_parts(&mut body, &ctx, &signer).expect("sign");

    let parts = signed_parts(&body, &ctx).expect("parts");
    assert_eq!(parts.count(), 1);
    assert_eq!(parts.first.label, "bba-mls-commit-expiry-cleanup-v2");
    assert_eq!(body.new_group_info_signature_b64, None);
}

#[test]
fn a_group_info_without_its_signature_is_an_error_and_not_a_commit_with_one_part() {
    let signer = RootIdentity::from_seed(TEST_SEED).expect("test key");
    let ctx = GroupTargetContext { channel_id: 21 };
    let mut body = commit_with_group_info();
    sign_request_parts(&mut body, &ctx, &signer).expect("sign");
    body.new_group_info_signature_b64 = None;

    let err = signed_parts(&body, &ctx).expect_err("the second signature is missing");
    assert_eq!(err.problem, SigningInputProblem::SignatureCount);
}

#[test]
fn a_signature_count_that_differs_from_the_parts_is_refused() {
    let mut with_group_info = commit_with_group_info();
    let err = with_group_info
        .set_signatures(vec!["only-one".to_string()])
        .expect_err("two parts need two signatures");
    assert_eq!(err.problem, SigningInputProblem::SignatureCount);

    let mut without_group_info = MlsCommitRequestDto::default();
    let err = without_group_info
        .set_signatures(vec!["one".to_string(), "two".to_string()])
        .expect_err("one part takes one signature");
    assert_eq!(err.problem, SigningInputProblem::SignatureCount);
    assert_eq!(
        without_group_info.author_signature_b64, "",
        "a refused call writes nothing"
    );
}
