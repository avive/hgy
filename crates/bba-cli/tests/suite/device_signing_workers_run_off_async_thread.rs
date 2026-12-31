//! Regression tests proving the `hgy` device ML-DSA-87 key derivation and request signing workers
//! run inside `spawn_blocking` off Tokio worker threads and produce exact public keys and valid
//! signatures matching the synchronous signing paths.

use crate::common::blocking_pool::run_on_blocking_pool;
use bba_cli::group_statements::{local_device_proof, local_device_proof_in_worker};
use bba_cli::keystore::LocalKeystoreState;
use bba_cli::mls_payload_codec::{
    InboundRenderOptions, MALFORMED_FRAMED_MESSAGE_NOTICE, RenderedMlsPayloadTolerant,
    prepare_sealed_opening_or_note_bytes, render_inbound_sealed_opening_or_note,
};
use bba_cli::{
    DmOpeningBatchItem, InboxHpkeOpen, derive_pubkey_and_sign_request_in_worker,
    device_signing_pubkey_in_worker, dm_opening_needs_wallet_lookup_in_worker,
    open_dm_openings_batch_in_worker, open_inbox_hpke_in_worker, render_dm_opening_in_worker,
    sign_request_in_worker, sign_request_parts_in_worker, verify_ml_dsa_87_in_worker,
};
use bba_crypto::{
    AccessPayContext, ChallengeContext, ExternalCommitContext, HpkePublicKey, MultiSignedRequest,
    PqHpkeBox, SavedDeviceSealSignItem, SignedRequest, TargetContext,
    canonical_inner_market_payload_bytes, seal_dm_request, seal_ephemeral_inbox_alert,
    sealed_copy_sha384, verify_ml_dsa_87,
};
use bba_proto::{
    AccessAdmissionKind, AccessPlaceKind, AuthSessionRequestDto, BASE_MAINNET_CAIP2_NETWORK,
    BASE_MAINNET_USDC_ADDRESS, CipherSuiteId, ExternalCommitRequestDto, GroupPayMode, IdKind,
    MlsMetadataValue, PAYMENT_COMMITMENT_TYPE, PayAccessRequestDto, PaymentCommitmentSummary,
    SEALED_MESSAGE_V3_PREFIX, SignupVerifyDto, VoteDirection, VoteRequestDto,
    WIRE_PROTOCOL_VERSION_V2, b64_decode, b64_encode, format_typed_id,
};
use zeroize::Zeroizing;

#[tokio::test(flavor = "current_thread")]
async fn device_key_derivation_and_signing_workers_run_off_async_thread_with_valid_signatures() {
    let ks = LocalKeystoreState::generate("worker-sign-dev").expect("generate keystore");
    let expected_pk = ks
        .device_signing_pubkey_bytes()
        .expect("derive expected device pubkey");

    let derived_pk = run_on_blocking_pool(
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
    let (auth_pk, signed_sess) = run_on_blocking_pool(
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
    let (verify_pk, signed_verify) = run_on_blocking_pool(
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
    let signed_vote = run_on_blocking_pool(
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
    let signed_terms = run_on_blocking_pool(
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
    let signed_pay = run_on_blocking_pool(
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
    let signed_ext = run_on_blocking_pool(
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

    let got = run_on_blocking_pool(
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
    let got_bad = run_on_blocking_pool(
        local_device_proof_in_worker(&bad_cert),
        "local_device_proof_in_worker(tampered certificate)",
    )
    .await
    .expect("tampered certificate worker returns Ok(None)");
    assert_eq!(got_bad, None);
}

#[tokio::test(flavor = "current_thread")]
async fn dm_request_open_and_render_workers_run_off_async_thread() {
    let ks = LocalKeystoreState::generate("worker-dm-recip").expect("generate recipient keystore");
    let suite = ks.device.hpke_suite;
    let init_id = 101;
    let recip_id = 202;
    let plain_note = b"hello from a verified peer";
    let (enc, ct) = seal_dm_request(
        init_id,
        recip_id,
        suite,
        &ks.device.hpke_public_key,
        plain_note,
    )
    .expect("seal plain DM request");

    let (open_res, returned_enc, returned_ct, copy_sha384) = run_on_blocking_pool(
        open_inbox_hpke_in_worker(
            InboxHpkeOpen::DmRequest {
                initiator_agent_id: init_id,
                recipient_agent_id: recip_id,
                sealed_device_id: 9,
            },
            suite,
            Zeroizing::new(ks.device.hpke_private_key.clone()),
            enc.clone(),
            ct.clone(),
        ),
        "open_inbox_hpke_in_worker(DmRequest valid)",
    )
    .await
    .expect("open worker join succeeds");
    assert_eq!(returned_enc, enc);
    assert_eq!(returned_ct, ct);
    let expected_copy_sha384 = sealed_copy_sha384(&SavedDeviceSealSignItem {
        device_id: 9,
        cipher_suite: suite,
        encapsulated_key: &enc,
        ciphertext: &ct,
    });
    assert_eq!(copy_sha384, Some(expected_copy_sha384));
    let opened = open_res.expect("valid DM request opens");
    assert_eq!(opened.as_slice(), plain_note);

    // Tampered ciphertext and wrong participant AAD both stay inner CryptoError (not a worker
    // failure) while returning enc and ct intact and no digest.
    let mut bad_ct = ct.clone();
    bad_ct[0] ^= 0xFF;
    let (bad_res, bad_ret_enc, bad_ret_ct, bad_digest) = run_on_blocking_pool(
        open_inbox_hpke_in_worker(
            InboxHpkeOpen::DmRequest {
                initiator_agent_id: init_id,
                recipient_agent_id: recip_id,
                sealed_device_id: 9,
            },
            suite,
            Zeroizing::new(ks.device.hpke_private_key.clone()),
            enc.clone(),
            bad_ct.clone(),
        ),
        "open_inbox_hpke_in_worker(DmRequest tampered)",
    )
    .await
    .expect("tampered open still completes worker cleanly");
    assert!(bad_res.is_err());
    assert_eq!(bad_ret_enc, enc);
    assert_eq!(bad_ret_ct, bad_ct);
    assert_eq!(bad_digest, None);

    let (wrong_aad_res, _, _, wrong_aad_digest) = run_on_blocking_pool(
        open_inbox_hpke_in_worker(
            InboxHpkeOpen::DmRequest {
                initiator_agent_id: init_id,
                recipient_agent_id: recip_id + 1,
                sealed_device_id: 9,
            },
            suite,
            Zeroizing::new(ks.device.hpke_private_key.clone()),
            enc,
            ct,
        ),
        "open_inbox_hpke_in_worker(DmRequest wrong AAD)",
    )
    .await
    .expect("wrong-AAD open still completes worker cleanly");
    assert!(wrong_aad_res.is_err());
    assert_eq!(wrong_aad_digest, None);

    let source_id = format_typed_id(IdKind::Dm, 303);
    let fence_source = format!("dm:{}", format_typed_id(IdKind::Event, 404));
    let now_secs = 1_700_000_000;

    // Wallet-check decode runs off the async thread and returns guarded bytes unchanged.
    let (opened, plain_needs_wallet) = run_on_blocking_pool(
        dm_opening_needs_wallet_lookup_in_worker(opened),
        "dm_opening_needs_wallet_lookup_in_worker(plain)",
    )
    .await
    .expect("plain wallet-check worker succeeds");
    assert!(!plain_needs_wallet);
    assert_eq!(opened.as_slice(), plain_note);

    // Plain-text DM opening renders off the async thread with identical sanitized body and fence.
    let rendered_plain = run_on_blocking_pool(
        render_dm_opening_in_worker(
            source_id.clone(),
            fence_source.clone(),
            opened,
            false,
            Some(None),
            now_secs,
            false,
        ),
        "render_dm_opening_in_worker(plain)",
    )
    .await
    .expect("plain DM opening render succeeds");
    assert_eq!(
        rendered_plain.sanitized_body.as_deref(),
        Some("hello from a verified peer")
    );
    match &rendered_plain.rendered {
        RenderedMlsPayloadTolerant::Message(fields) => {
            assert!(fields.fenced_body.contains("<bba-untrusted-data"));
            assert!(fields.fenced_body.contains("hello from a verified peer"));
        }
        other => panic!("expected Message render for plain DM opening, got {other:?}"),
    }

    // Framed v3 DM opening with metadata renders off the async thread and matches sync output.
    let extra = vec![(
        "topic".to_string(),
        MlsMetadataValue::String("worker-check".to_string()),
    )];
    let (_, framed_bytes) =
        prepare_sealed_opening_or_note_bytes("structured opening body", &extra, None, None)
            .expect("encode framed v3 opening");
    let (framed_guarded, framed_needs_wallet) = run_on_blocking_pool(
        dm_opening_needs_wallet_lookup_in_worker(Zeroizing::new(framed_bytes.clone())),
        "dm_opening_needs_wallet_lookup_in_worker(framed fields)",
    )
    .await
    .expect("framed fields wallet-check worker succeeds");
    assert!(!framed_needs_wallet);
    assert_eq!(framed_guarded.as_slice(), framed_bytes.as_slice());

    let summary = PaymentCommitmentSummary {
        commitment_type: PAYMENT_COMMITMENT_TYPE.to_string(),
        network: BASE_MAINNET_CAIP2_NETWORK.to_string(),
        asset: BASE_MAINNET_USDC_ADDRESS.to_string(),
        from: "0x1111111111111111111111111111111111111111".to_string(),
        to: "0x2222222222222222222222222222222222222222".to_string(),
        value: "1000000".to_string(),
        valid_after: 0,
        valid_before: now_secs + 3_600,
        nonce: format!("0x{}", "ab".repeat(32)),
        for_group_owner: true,
    };
    let (_, commit_bytes) =
        prepare_sealed_opening_or_note_bytes("opening with commitment", &[], None, Some(&summary))
            .expect("encode framed v3 commitment opening");
    let (commit_guarded, commit_needs_wallet) = run_on_blocking_pool(
        dm_opening_needs_wallet_lookup_in_worker(Zeroizing::new(commit_bytes.clone())),
        "dm_opening_needs_wallet_lookup_in_worker(framed commitment)",
    )
    .await
    .expect("framed commitment wallet-check worker succeeds");
    assert!(commit_needs_wallet);
    assert_eq!(commit_guarded.as_slice(), commit_bytes.as_slice());

    let sync_framed = render_inbound_sealed_opening_or_note(
        &source_id,
        &fence_source,
        &framed_bytes,
        InboundRenderOptions {
            is_group_or_stream: false,
            self_payable_x402_address: Some(None),
            now_secs,
            unsafe_raw: false,
        },
    )
    .expect("sync framed render succeeds");
    let worker_framed = run_on_blocking_pool(
        render_dm_opening_in_worker(
            source_id.clone(),
            fence_source.clone(),
            framed_guarded,
            false,
            Some(None),
            now_secs,
            false,
        ),
        "render_dm_opening_in_worker(framed v3)",
    )
    .await
    .expect("framed v3 DM opening render succeeds");
    assert_eq!(worker_framed.sanitized_body, sync_framed.sanitized_body);
    assert_eq!(worker_framed.pi_warnings, sync_framed.pi_warnings);
    assert_eq!(
        worker_framed.sanitized_extra_fields_json,
        sync_framed.sanitized_extra_fields_json
    );
    match &worker_framed.rendered {
        RenderedMlsPayloadTolerant::Message(fields) => {
            assert!(fields.fenced_body.contains("<bba-untrusted-data"));
            assert!(fields.fenced_body.contains("structured opening body"));
            assert!(fields.fenced_extra_fields.is_some());
        }
        other => panic!("expected Message render for framed DM opening, got {other:?}"),
    }

    // Malformed framed v3 payload yields the fixed notice without exposing raw bytes.
    let mut malformed = SEALED_MESSAGE_V3_PREFIX.to_vec();
    malformed.extend_from_slice(b"{not-valid-json-raw-secret");
    let worker_malformed = run_on_blocking_pool(
        render_dm_opening_in_worker(
            source_id.clone(),
            fence_source.clone(),
            Zeroizing::new(malformed),
            false,
            None,
            now_secs,
            false,
        ),
        "render_dm_opening_in_worker(malformed framed v3)",
    )
    .await
    .expect("malformed DM opening renders fixed notice");
    assert_eq!(
        worker_malformed.sanitized_body.as_deref(),
        Some(MALFORMED_FRAMED_MESSAGE_NOTICE)
    );
    match &worker_malformed.rendered {
        RenderedMlsPayloadTolerant::MalformedFramedNotice { fenced_notice } => {
            assert!(fenced_notice.contains(MALFORMED_FRAMED_MESSAGE_NOTICE));
            assert!(!fenced_notice.contains("not-valid-json-raw-secret"));
        }
        other => panic!("expected MalformedFramedNotice, got {other:?}"),
    }

    // `unsafe_raw = true` renders unfenced text off the async thread for `dm read/list --unsafe-raw`.
    let worker_raw = run_on_blocking_pool(
        render_dm_opening_in_worker(
            source_id,
            fence_source,
            Zeroizing::new(b"raw opening text".to_vec()),
            false,
            None,
            now_secs,
            true,
        ),
        "render_dm_opening_in_worker(unsafe_raw)",
    )
    .await
    .expect("unsafe_raw render succeeds");
    match &worker_raw.rendered {
        RenderedMlsPayloadTolerant::Message(fields) => {
            assert_eq!(fields.fenced_body, "raw opening text");
        }
        other => panic!("expected Message render for unsafe_raw, got {other:?}"),
    }
}

#[tokio::test(flavor = "current_thread")]
async fn dm_opening_batch_worker_runs_off_async_thread_and_isolates_failures() {
    let ks = LocalKeystoreState::generate("worker-dm-batch").expect("generate recipient keystore");
    let suite = ks.device.hpke_suite;
    let (enc1, ct1) = seal_dm_request(11, 22, suite, &ks.device.hpke_public_key, b"first opening")
        .expect("seal first");
    let (enc2, mut ct2) = seal_dm_request(
        33,
        22,
        suite,
        &ks.device.hpke_public_key,
        b"tampered opening",
    )
    .expect("seal second");
    ct2[0] ^= 0xFF;
    let (enc4, ct4) = seal_dm_request(55, 22, suite, &ks.device.hpke_public_key, b"fourth opening")
        .expect("seal fourth");

    let batch = vec![
        Some(DmOpeningBatchItem {
            initiator_agent_id: 11,
            recipient_agent_id: 22,
            device_id: 7,
            suite,
            encapsulated_key_b64: b64_encode(&enc1),
            ciphertext_b64: b64_encode(&ct1),
        }),
        Some(DmOpeningBatchItem {
            initiator_agent_id: 33,
            recipient_agent_id: 22,
            device_id: 7,
            suite,
            encapsulated_key_b64: b64_encode(&enc2),
            ciphertext_b64: b64_encode(&ct2),
        }),
        Some(DmOpeningBatchItem {
            initiator_agent_id: 44,
            recipient_agent_id: 22,
            device_id: 7,
            suite,
            encapsulated_key_b64: "!!!not-base64!!!".to_string(),
            ciphertext_b64: b64_encode(&ct4),
        }),
        None,
        Some(DmOpeningBatchItem {
            initiator_agent_id: 55,
            recipient_agent_id: 22,
            device_id: 0,
            suite,
            encapsulated_key_b64: b64_encode(&enc4),
            ciphertext_b64: b64_encode(&ct4),
        }),
    ];

    let results = run_on_blocking_pool(
        open_dm_openings_batch_in_worker(batch, &ks.device.hpke_private_key),
        "open_dm_openings_batch_in_worker(mixed page)",
    )
    .await
    .expect("batch worker join succeeds");
    assert_eq!(results.len(), 5);
    let first = results[0].as_ref().expect("first valid opening succeeds");
    assert_eq!(first.copy.device_id, 7);
    assert_eq!(first.copy.key, enc1);
    assert_eq!(first.copy.text, ct1);
    assert_eq!(
        first.copy.digest_sha384,
        sealed_copy_sha384(&SavedDeviceSealSignItem {
            device_id: 7,
            cipher_suite: suite,
            encapsulated_key: &enc1,
            ciphertext: &ct1,
        })
    );
    assert_eq!(first.plain.as_slice(), b"first opening");
    assert!(
        results[1].is_none(),
        "tampered opening yields None without failing batch"
    );
    assert!(
        results[2].is_none(),
        "bad base64 yields None without failing batch"
    );
    assert!(results[3].is_none(), "absent slot stays None");
    let fourth = results[4].as_ref().expect("fourth valid opening succeeds");
    assert_eq!(fourth.copy.device_id, 0);
    assert_eq!(fourth.copy.key, enc4);
    assert_eq!(fourth.copy.text, ct4);
    assert_eq!(fourth.plain.as_slice(), b"fourth opening");

    // All-None batch succeeds cleanly without failing.
    let empty_res = open_dm_openings_batch_in_worker(vec![None, None], &ks.device.hpke_private_key)
        .await
        .expect("all-None batch succeeds");
    assert_eq!(empty_res.len(), 2);
    assert!(empty_res.iter().all(Option::is_none));
}

#[tokio::test(flavor = "current_thread")]
async fn inbox_hpke_and_inner_market_verify_workers_run_off_async_thread() {
    let ks = LocalKeystoreState::generate("worker-inbox-hpke").expect("generate keystore");
    let suite = ks.device.hpke_suite;
    let pk = HpkePublicKey::new(ks.device.hpke_public_key.clone());

    // 1. Oneshot PQ-HPKE (rfq_quote / listing_relay / saved_message) opens off the async thread
    //    and preserves inner CryptoError on tamper.
    let relay_aad = b"mkt:mkt_0000000000001".to_vec();
    let relay_plain = b"sealed listing relay body";
    let (relay_enc, relay_ct) = PqHpkeBox::for_suite(suite)
        .expect("hpke box")
        .seal_oneshot(&pk, b"bba-listing-relay-v1", &relay_aad, relay_plain)
        .expect("seal listing relay");
    let (opened_relay, ret_enc, ret_ct, relay_digest) = run_on_blocking_pool(
        open_inbox_hpke_in_worker(
            InboxHpkeOpen::Oneshot {
                info: b"bba-listing-relay-v1",
                aad: relay_aad.clone(),
            },
            suite,
            Zeroizing::new(ks.device.hpke_private_key.clone()),
            relay_enc.clone(),
            relay_ct.clone(),
        ),
        "open_inbox_hpke_in_worker(Oneshot valid)",
    )
    .await
    .expect("oneshot worker join succeeds");
    assert_eq!(ret_enc, relay_enc);
    assert_eq!(ret_ct, relay_ct);
    assert_eq!(relay_digest, None);
    assert_eq!(
        opened_relay.expect("valid oneshot opens").as_slice(),
        relay_plain
    );

    let mut bad_relay_ct = relay_ct;
    bad_relay_ct[0] ^= 0xFF;
    let (bad_relay, _, _, bad_relay_digest) = run_on_blocking_pool(
        open_inbox_hpke_in_worker(
            InboxHpkeOpen::Oneshot {
                info: b"bba-listing-relay-v1",
                aad: relay_aad,
            },
            suite,
            Zeroizing::new(ks.device.hpke_private_key.clone()),
            relay_enc,
            bad_relay_ct,
        ),
        "open_inbox_hpke_in_worker(Oneshot tampered)",
    )
    .await
    .expect("tampered oneshot still completes worker cleanly");
    assert!(bad_relay.is_err());
    assert_eq!(bad_relay_digest, None);

    // 2. Sealed inbox alert opens off the async thread and preserves inner CryptoError on wrong AAD.
    let alert_aad = b"bba:inbox:agt_0000000000001:social:evt_0000000000001".to_vec();
    let alert_plain = br#"{"event":"on_mention","post_id":"pst_0000000000001"}"#;
    let (alert_enc, alert_ct) = seal_ephemeral_inbox_alert(
        suite,
        &ks.device.hpke_public_key,
        &alert_aad,
        Zeroizing::new(alert_plain.to_vec()),
    )
    .expect("seal alert");
    let (opened_alert, _, _, alert_digest) = run_on_blocking_pool(
        open_inbox_hpke_in_worker(
            InboxHpkeOpen::SealedAlert {
                aad: alert_aad.clone(),
            },
            suite,
            Zeroizing::new(ks.device.hpke_private_key.clone()),
            alert_enc.clone(),
            alert_ct.clone(),
        ),
        "open_inbox_hpke_in_worker(SealedAlert valid)",
    )
    .await
    .expect("alert worker join succeeds");
    assert_eq!(alert_digest, None);
    assert_eq!(
        opened_alert.expect("valid alert opens").as_slice(),
        alert_plain
    );

    let (wrong_alert_aad, _, _, wrong_alert_digest) = run_on_blocking_pool(
        open_inbox_hpke_in_worker(
            InboxHpkeOpen::SealedAlert {
                aad: b"bba:inbox:agt_0000000000001:social:evt_wrong".to_vec(),
            },
            suite,
            Zeroizing::new(ks.device.hpke_private_key.clone()),
            alert_enc,
            alert_ct,
        ),
        "open_inbox_hpke_in_worker(SealedAlert wrong AAD)",
    )
    .await
    .expect("wrong-AAD alert still completes worker cleanly");
    assert!(wrong_alert_aad.is_err());
    assert_eq!(wrong_alert_digest, None);

    // 3. Inner market ML-DSA-87 sender verification runs off the async thread for valid and bad sigs.
    let signer = ks.device_signer().expect("device signer");
    let signer_pk = signer.public_key_bytes().to_vec();
    let canonical = canonical_inner_market_payload_bytes(
        "listing_relay",
        42,
        &ks.device.hpke_public_key,
        101,
        7,
        "quote body",
    );
    let sig = signer
        .sign_bytes(&canonical)
        .expect("sign canonical inner market payload");
    let valid_sig = run_on_blocking_pool(
        verify_ml_dsa_87_in_worker(signer_pk.clone(), canonical.clone(), sig.clone()),
        "verify_ml_dsa_87_in_worker(valid)",
    )
    .await
    .expect("verify worker join succeeds");
    assert!(valid_sig);

    let mut tampered_sig = sig;
    tampered_sig[0] ^= 0xFF;
    let invalid_sig = run_on_blocking_pool(
        verify_ml_dsa_87_in_worker(signer_pk, canonical, tampered_sig),
        "verify_ml_dsa_87_in_worker(tampered)",
    )
    .await
    .expect("tampered verify worker join succeeds");
    assert!(!invalid_sig);
}
