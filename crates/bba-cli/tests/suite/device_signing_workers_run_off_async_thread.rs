//! Regression tests proving the `hgy` device ML-DSA-87 key derivation and request signing workers
//! run inside `spawn_blocking` off Tokio worker threads and produce exact public keys and valid
//! signatures matching the synchronous signing paths.

use bba_cli::group_statements::{local_device_proof, local_device_proof_in_worker};
use bba_cli::keystore::LocalKeystoreState;
use bba_cli::{
    derive_pubkey_and_sign_request_in_worker, device_signing_pubkey_in_worker,
    sign_request_in_worker, sign_request_parts_in_worker,
};
use bba_crypto::{
    AccessPayContext, ChallengeContext, ExternalCommitContext, MultiSignedRequest, SignedRequest,
    TargetContext, verify_ml_dsa_87,
};
use bba_proto::{
    AccessAdmissionKind, AccessPlaceKind, AuthSessionRequestDto, CipherSuiteId,
    ExternalCommitRequestDto, GroupPayMode, IdKind, PayAccessRequestDto, SignupVerifyDto,
    VoteDirection, VoteRequestDto, WIRE_PROTOCOL_VERSION_V2, b64_decode, b64_encode,
    format_typed_id,
};
use std::future::Future;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::{Context, Poll, Waker};

async fn run_off_thread_and_yield<F, T>(fut: F, label: &str) -> T
where
    F: Future<Output = T>,
{
    tokio::pin!(fut);
    let noop = Waker::noop();
    let mut cx = Context::from_waker(noop);
    assert!(
        matches!(fut.as_mut().poll(&mut cx), Poll::Pending),
        "{label} must dispatch work to spawn_blocking and yield Poll::Pending on first poll"
    );

    let sibling_ticks = Arc::new(AtomicUsize::new(0));
    let ticks_bg = Arc::clone(&sibling_ticks);
    let (res, ()) = tokio::join!(fut, async move {
        for _ in 0..8 {
            ticks_bg.fetch_add(1, Ordering::SeqCst);
            tokio::task::yield_now().await;
        }
    });
    assert_eq!(sibling_ticks.load(Ordering::SeqCst), 8);
    res
}

#[tokio::test(flavor = "current_thread")]
async fn device_key_derivation_and_signing_workers_run_off_async_thread_with_valid_signatures() {
    let ks = LocalKeystoreState::generate("worker-sign-dev").expect("generate keystore");
    let expected_pk = ks
        .device_signing_pubkey_bytes()
        .expect("derive expected device pubkey");

    let derived_pk = run_off_thread_and_yield(
        device_signing_pubkey_in_worker(&ks),
        "device_signing_pubkey_in_worker",
    )
    .await
    .expect("device_signing_pubkey_in_worker succeeds");
    assert_eq!(derived_pk, expected_pk);

    let agent_id = format_typed_id(IdKind::Agent, 42);
    let device_id = format_typed_id(IdKind::Device, 7);
    let challenge_ctx = ChallengeContext {
        challenge_bytes: [0x5Au8; 32],
    };
    let sess_req = AuthSessionRequestDto {
        challenge_id: "chl_test_1".to_string(),
        agent_id,
        device_id,
        ..Default::default()
    };
    let (auth_pk, signed_sess) = run_off_thread_and_yield(
        derive_pubkey_and_sign_request_in_worker(&ks, sess_req, challenge_ctx),
        "derive_pubkey_and_sign_request_in_worker(AuthSessionRequestDto)",
    )
    .await
    .expect("derive_pubkey_and_sign_request_in_worker succeeds for auth session");
    assert_eq!(auth_pk, expected_pk);
    let sess_bytes = signed_sess
        .signing_bytes(&challenge_ctx)
        .expect("auth session signing bytes");
    let sess_sig = b64_decode(&signed_sess.device_signature_b64).expect("decode auth sig");
    verify_ml_dsa_87(&auth_pk, &sess_bytes, &sess_sig).expect("auth session ML-DSA-87 verifies");

    let verify_dto = SignupVerifyDto {
        protocol_version: WIRE_PROTOCOL_VERSION_V2,
        signature_suite: CipherSuiteId::MlDsa87,
        signup_token: "tok_worker_test".to_string(),
        verification_code: None,
        device_signature_b64: String::new(),
    };
    let (verify_pk, signed_verify) = run_off_thread_and_yield(
        derive_pubkey_and_sign_request_in_worker(&ks, verify_dto, ()),
        "derive_pubkey_and_sign_request_in_worker(SignupVerifyDto)",
    )
    .await
    .expect("derive_pubkey_and_sign_request_in_worker succeeds for signup verify");
    assert_eq!(verify_pk, expected_pk);
    let verify_bytes = signed_verify
        .signing_bytes(&())
        .expect("signup verify signing bytes");
    let verify_sig = b64_decode(&signed_verify.device_signature_b64).expect("decode verify sig");
    verify_ml_dsa_87(&verify_pk, &verify_bytes, &verify_sig)
        .expect("signup verify ML-DSA-87 verifies");

    let target_ctx = TargetContext { target_id: 9001 };
    let vote_req = VoteRequestDto {
        direction: VoteDirection::Upvote,
        ..Default::default()
    };
    let signed_vote = run_off_thread_and_yield(
        sign_request_in_worker(&ks, vote_req, target_ctx),
        "sign_request_in_worker(VoteRequestDto)",
    )
    .await
    .expect("sign_request_in_worker succeeds for vote");
    let vote_bytes = signed_vote
        .signing_bytes(&target_ctx)
        .expect("vote signing bytes");
    let vote_sig = b64_decode(&signed_vote.signature_b64).expect("decode vote sig");
    verify_ml_dsa_87(&expected_pk, &vote_bytes, &vote_sig).expect("vote ML-DSA-87 verifies");

    let pay_terms_ctx = AccessPayContext {
        agent_id: 42,
        kind: AccessPlaceKind::Group.direct_pay_kind(),
        target_id: 55,
        payment_proof: String::new(),
    };
    let signed_terms = run_off_thread_and_yield(
        sign_request_in_worker(&ks, PayAccessRequestDto::default(), pay_terms_ctx.clone()),
        "sign_request_in_worker(PayAccessRequestDto terms)",
    )
    .await
    .expect("sign_request_in_worker succeeds for pay terms");
    let terms_bytes = signed_terms
        .signing_bytes(&pay_terms_ctx)
        .expect("pay terms signing bytes");
    let terms_sig = b64_decode(&signed_terms.signature_b64).expect("decode pay terms sig");
    verify_ml_dsa_87(&expected_pk, &terms_bytes, &terms_sig).expect("pay terms ML-DSA-87 verifies");

    let pay_quote_ctx = AccessPayContext {
        agent_id: 42,
        kind: AccessPlaceKind::Group.direct_pay_kind(),
        target_id: 55,
        payment_proof: "x402-proof-worker-test".to_string(),
    };
    let pay_quote_req = PayAccessRequestDto {
        payment_proof: Some(pay_quote_ctx.payment_proof.clone()),
        expected_pay_mode: Some(GroupPayMode::PaidSubscription),
        expected_period_days: Some(30),
        expected_owner_agent_id: Some(format_typed_id(IdKind::Agent, 99)),
        expected_price_version: Some(2),
        admission: Some(AccessAdmissionKind::First),
        expected_membership_rev: Some("0".to_string()),
        rules_version: 0,
        ..Default::default()
    };
    let signed_pay = run_off_thread_and_yield(
        sign_request_in_worker(&ks, pay_quote_req, pay_quote_ctx.clone()),
        "sign_request_in_worker(PayAccessRequestDto quote)",
    )
    .await
    .expect("sign_request_in_worker succeeds for pay quote");
    let pay_bytes = signed_pay
        .signing_bytes(&pay_quote_ctx)
        .expect("pay quote signing bytes");
    let pay_sig = b64_decode(&signed_pay.signature_b64).expect("decode pay quote sig");
    verify_ml_dsa_87(&expected_pk, &pay_bytes, &pay_sig).expect("pay quote ML-DSA-87 verifies");

    let ext_ctx = ExternalCommitContext {
        channel_id: 55,
        agent_id: 42,
        header_invite_token: None,
        header_payment_proof: None,
    };
    let ext_req = ExternalCommitRequestDto {
        expected_epoch: 3,
        external_commit_b64: b64_encode(b"external-commit-bytes"),
        new_group_info_b64: b64_encode(b"group-info-bytes"),
        new_ratchet_tree_b64: Some(b64_encode(b"ratchet-tree-bytes")),
        ..Default::default()
    };
    let signed_ext = run_off_thread_and_yield(
        sign_request_parts_in_worker(&ks, ext_req, ext_ctx.clone()),
        "sign_request_parts_in_worker(ExternalCommitRequestDto)",
    )
    .await
    .expect("sign_request_parts_in_worker succeeds for external commit");
    let parts = signed_ext
        .signing_bytes_of_parts(&ext_ctx)
        .expect("external commit signing parts");
    let sigs = [
        &signed_ext.signature_b64,
        &signed_ext.commit_signature_b64,
        &signed_ext.new_group_info_signature_b64,
    ];
    assert_eq!(parts.count(), sigs.len());
    for (part, sig_b64) in parts.iter().zip(sigs) {
        let sig_bytes = b64_decode(sig_b64).expect("decode part sig");
        verify_ml_dsa_87(&expected_pk, &part.bytes, &sig_bytes)
            .expect("external commit part ML-DSA-87 verifies");
    }
}

#[tokio::test(flavor = "current_thread")]
async fn local_device_proof_worker_runs_off_async_thread_and_preserves_none() {
    let mut certified = LocalKeystoreState::generate("worker-proof-dev").expect("generate ks");
    certified.agent_id = Some(format_typed_id(IdKind::Agent, 88));
    certified.device_id = Some(format_typed_id(IdKind::Device, 9));
    crate::common::certified_keystore::certify_own_device(&mut certified)
        .expect("certify device keystore");
    let expected = local_device_proof(&certified).expect("sync local_device_proof succeeds");

    let got = run_off_thread_and_yield(
        local_device_proof_in_worker(&certified),
        "local_device_proof_in_worker(certified)",
    )
    .await
    .expect("worker join succeeds");
    assert_eq!(got, Some(expected));

    let mut uncertified = LocalKeystoreState::generate("worker-uncert-dev").expect("generate ks");
    uncertified.agent_id = Some(format_typed_id(IdKind::Agent, 89));
    uncertified.device_id = Some(format_typed_id(IdKind::Device, 10));
    assert_eq!(local_device_proof(&uncertified), None);
    let got_none = local_device_proof_in_worker(&uncertified)
        .await
        .expect("uncertified worker returns Ok(None)");
    assert_eq!(got_none, None);

    // Flip a byte in the stored certificate signature so key derivation and ML-DSA-87
    // verification run in the worker and fail closed to `None`.
    let mut bad_cert = certified.clone();
    let root_pk = bad_cert
        .root_pubkey()
        .expect("certified keystore holds root_pubkey");
    let mut cert = bad_cert
        .device_certificate()
        .expect("certified keystore holds device_certificate")
        .clone();
    let mut sig_bytes = b64_decode(&cert.signature_b64).expect("decode cert signature");
    sig_bytes[0] ^= 0xFF;
    cert.signature_b64 = b64_encode(&sig_bytes);
    bad_cert.keep_certificate(&root_pk, cert);
    assert_eq!(local_device_proof(&bad_cert), None);
    let got_bad = run_off_thread_and_yield(
        local_device_proof_in_worker(&bad_cert),
        "local_device_proof_in_worker(tampered certificate)",
    )
    .await
    .expect("tampered certificate worker returns Ok(None)");
    assert_eq!(got_bad, None);
}
