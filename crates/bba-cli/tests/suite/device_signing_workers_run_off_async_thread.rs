//! Regression tests proving the `hgy` device ML-DSA-87 key derivation and request signing workers
//! run inside `spawn_blocking` off Tokio worker threads and produce exact public keys and valid
//! signatures matching the synchronous signing paths.

use bba_cli::keystore::LocalKeystoreState;
use bba_cli::{
    derive_pubkey_and_sign_request_in_worker, device_signing_pubkey_in_worker,
    sign_request_in_worker, sign_request_parts_in_worker,
};
use bba_crypto::{
    ChallengeContext, ExternalCommitContext, MultiSignedRequest, SignedRequest, TargetContext,
    verify_ml_dsa_87,
};
use bba_proto::{
    AuthSessionRequestDto, CipherSuiteId, ExternalCommitRequestDto, IdKind, SignupVerifyDto,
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
