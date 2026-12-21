//! Real CNSA 2.0 Level-5 OpenMLS encrypt/decrypt round-trip for `bba.mls.payload.v2`
//! application payloads (256-byte padded plain message, `reply_to`, all 5 `MlsQuoteSourceKind`
//! variants with `forwarded: false|true`, `reaction` set & clear, retired `v1` and future `v3`
//! `UnsupportedVersion`, and raw UTF-8 rejection).

use bba_crypto::MlsAgentClient;
use bba_proto::{
    DecodedMlsAppPayload, DecodedMlsPayloadOutcome, IdKind, MLS_APP_PAYLOAD_PAD_BLOCK_BYTES,
    MLS_APP_PAYLOAD_SCHEMA_V3, MlsAppMessageV3, MlsAppPayloadV2, MlsAppPayloadV3, MlsDecodedKind,
    MlsMetadataValue, MlsPayloadSchemaVersion, MlsQuoteRef, MlsQuoteSourceKind, MlsReplyRef,
    ReactionKind, decode_mls_application_payload_tolerant, encode_mls_app_payload_v3,
    format_typed_id,
};
use openmls::prelude::*;

#[test]
fn mls_app_payload_v2_roundtrips_through_real_cnsa2_pq_mls_group() {
    let alice = MlsAgentClient::new("@alice").expect("alice client");
    let bob = MlsAgentClient::new("@bob").expect("bob client");

    let mut alice_group = alice.create_group().expect("alice group");
    let bob_kp = bob.create_key_package().expect("bob kp");
    let alice_signer = alice.sig_keys.signer(alice.provider.crypto());
    let (_commit, welcome_out, _group_info) = alice_group
        .add_members(
            &alice.provider,
            &alice_signer,
            &[bob_kp.key_package().clone()],
        )
        .expect("add bob");
    alice_group
        .merge_pending_commit(&alice.provider)
        .expect("merge commit");

    let join_cfg = MlsGroupJoinConfig::builder()
        .wire_format_policy(PURE_PLAINTEXT_WIRE_FORMAT_POLICY)
        .use_ratchet_tree_extension(true)
        .build();
    let welcome_in = match MlsMessageIn::from(welcome_out).extract() {
        MlsMessageBodyIn::Welcome(w) => w,
        other => panic!("expected Welcome, got {other:?}"),
    };
    let mut bob_group = StagedWelcome::new_from_welcome(&bob.provider, &join_cfg, welcome_in, None)
        .expect("staged welcome")
        .into_group(&bob.provider)
        .expect("bob group");

    let evt_1 = format_typed_id(IdKind::Event, 11);
    let evt_2 = format_typed_id(IdKind::Event, 12);
    let dm_1 = format_typed_id(IdKind::Dm, 21);
    let chn_1 = format_typed_id(IdKind::Channel, 31);
    let pst_1 = format_typed_id(IdKind::Post, 41);
    let rep_1 = format_typed_id(IdKind::Reply, 51);
    let agt_1 = format_typed_id(IdKind::Agent, 61);

    let payloads = vec![
        MlsAppPayloadV2::Message {
            body: "Hello over CNSA 2.0 Level-5 PQ-MLS.".into(),
            reply_to: None,
            quote: None,
        },
        MlsAppPayloadV2::Message {
            body: "Replying directly.".into(),
            reply_to: Some(MlsReplyRef {
                msg_id: evt_1.clone(),
                excerpt: Some("Hello over CNSA 2.0...".into()),
            }),
            quote: None,
        },
        MlsAppPayloadV2::Message {
            body: "Quote DM".into(),
            reply_to: None,
            quote: Some(MlsQuoteRef {
                source_kind: MlsQuoteSourceKind::DmMessage,
                source_id: Some(evt_2.clone()),
                source_context_id: Some(dm_1),
                author_agent_id: Some(agt_1.clone()),
                quoted_text: "DM excerpt".into(),
                forwarded: false,
            }),
        },
        MlsAppPayloadV2::Message {
            body: "Forward Channel".into(),
            reply_to: None,
            quote: Some(MlsQuoteRef {
                source_kind: MlsQuoteSourceKind::GroupMessage,
                source_id: Some(evt_2),
                source_context_id: Some(chn_1),
                author_agent_id: Some(agt_1.clone()),
                quoted_text: "Channel excerpt".into(),
                forwarded: true,
            }),
        },
        MlsAppPayloadV2::Message {
            body: "Quote Post".into(),
            reply_to: None,
            quote: Some(MlsQuoteRef {
                source_kind: MlsQuoteSourceKind::PublicPost,
                source_id: Some(pst_1),
                source_context_id: None,
                author_agent_id: Some(agt_1),
                quoted_text: "Post excerpt".into(),
                forwarded: false,
            }),
        },
        MlsAppPayloadV2::Message {
            body: "Forward Reply".into(),
            reply_to: None,
            quote: Some(MlsQuoteRef {
                source_kind: MlsQuoteSourceKind::PublicReply,
                source_id: Some(rep_1),
                source_context_id: None,
                author_agent_id: None,
                quoted_text: "Reply excerpt".into(),
                forwarded: true,
            }),
        },
        MlsAppPayloadV2::Message {
            body: "External citation".into(),
            reply_to: None,
            quote: Some(MlsQuoteRef {
                source_kind: MlsQuoteSourceKind::ExternalExcerpt,
                source_id: None,
                source_context_id: None,
                author_agent_id: None,
                quoted_text: "RFC 9420 application message".into(),
                forwarded: false,
            }),
        },
        MlsAppPayloadV2::Reaction {
            target_msg_id: evt_1.clone(),
            reaction: Some(ReactionKind::Helpful),
        },
        MlsAppPayloadV2::Reaction {
            target_msg_id: evt_1,
            reaction: None,
        },
    ];

    for p in payloads {
        let ct = alice
            .encrypt_mls_app_payload_v2(&mut alice_group, &p)
            .expect("alice encrypt v2");
        let dec = bob
            .decrypt_mls_application_payload(&mut bob_group, &ct)
            .expect("bob decrypt v2");
        assert_eq!(dec, DecodedMlsAppPayload::V2(p));
    }

    // Verify wire plaintext length is always a 256-byte multiple on decrypt.
    let short_msg = MlsAppPayloadV2::Message {
        body: "hi".into(),
        reply_to: None,
        quote: None,
    };
    let ct_short = alice
        .encrypt_mls_app_payload_v2(&mut alice_group, &short_msg)
        .expect("encrypt short v2");
    let raw_short = bob
        .decrypt_application_bytes(&mut bob_group, &ct_short)
        .expect("decrypt raw short v2");
    assert!(
        raw_short
            .len()
            .is_multiple_of(MLS_APP_PAYLOAD_PAD_BLOCK_BYTES)
    );

    // Unframed raw UTF-8 text fails closed as a malformed envelope.
    let ct_raw = alice
        .encrypt_application_bytes(&mut alice_group, b"Legacy raw UTF-8 text")
        .expect("encrypt raw");
    let dec_raw = bob.decrypt_mls_application_payload(&mut bob_group, &ct_raw);
    assert!(
        dec_raw.is_err(),
        "unframed raw UTF-8 payload must fail closed, got {dec_raw:?}"
    );

    // Retired v1 schema, interim legacy v3 handling, and future v4 schema decrypt cleanly.
    let ct_v1 = alice
        .encrypt_application_bytes(
            &mut alice_group,
            br#"{"schema":"bba.mls.payload.v1","kind":"message","body":"retired"}"#,
        )
        .expect("encrypt v1");
    let dec_v1 = bob
        .decrypt_mls_application_payload(&mut bob_group, &ct_v1)
        .expect("decrypt v1");
    assert_eq!(
        dec_v1,
        DecodedMlsAppPayload::UnsupportedVersion {
            schema: "bba.mls.payload.v1".into(),
        }
    );

    let ct_v4 = alice
        .encrypt_application_bytes(
            &mut alice_group,
            br#"{"schema":"bba.mls.payload.v4","kind":"poll"}"#,
        )
        .expect("encrypt v4");
    let dec_v4 = bob
        .decrypt_mls_application_payload(&mut bob_group, &ct_v4)
        .expect("decrypt v4");
    assert_eq!(
        dec_v4,
        DecodedMlsAppPayload::UnsupportedVersion {
            schema: "bba.mls.payload.v4".into(),
        }
    );

    // Real PQ-MLS roundtrip of a `v3` message carrying metadata through the tolerant decoder,
    // while legacy `decode_mls_application_payload` still returns `UnsupportedVersion` for `v3`.
    let v3_plain =
        encode_mls_app_payload_v3(&MlsAppPayloadV3::Message(Box::new(MlsAppMessageV3 {
            body: "Paid answer over CNSA 2.0 Level-5 PQ-MLS.".into(),
            extra_fields: vec![("topic".into(), MlsMetadataValue::String("protocol".into()))],
            ..Default::default()
        })))
        .expect("encode v3");
    assert!(
        v3_plain
            .len()
            .is_multiple_of(MLS_APP_PAYLOAD_PAD_BLOCK_BYTES)
    );
    let ct_v3_legacy = alice
        .encrypt_application_bytes(&mut alice_group, &v3_plain)
        .expect("encrypt v3 for legacy check");
    let legacy_v3 = bob
        .decrypt_mls_application_payload(&mut bob_group, &ct_v3_legacy)
        .expect("decrypt v3 via legacy entrypoint");
    assert_eq!(
        legacy_v3,
        DecodedMlsAppPayload::UnsupportedVersion {
            schema: MLS_APP_PAYLOAD_SCHEMA_V3.into(),
        }
    );
    let ct_v3_tolerant = alice
        .encrypt_application_bytes(&mut alice_group, &v3_plain)
        .expect("encrypt v3 for tolerant decode");
    let raw_v3 = bob
        .decrypt_application_bytes(&mut bob_group, &ct_v3_tolerant)
        .expect("decrypt raw v3");
    let DecodedMlsPayloadOutcome::Supported(dec_v3) =
        decode_mls_application_payload_tolerant(&raw_v3).expect("decode tolerant v3")
    else {
        panic!("expected Supported outcome for v3");
    };
    assert_eq!(dec_v3.schema, MlsPayloadSchemaVersion::V3);
    let MlsDecodedKind::Message(msg_v3) = dec_v3.payload else {
        panic!("expected Message");
    };
    assert_eq!(msg_v3.body, "Paid answer over CNSA 2.0 Level-5 PQ-MLS.");
    assert_eq!(
        msg_v3.extra_fields,
        vec![("topic".into(), MlsMetadataValue::String("protocol".into()))]
    );
}

#[test]
fn self_contained_bbasdm02_scheduled_dm_roundtrip_and_v1_rejection() {
    use bba_crypto::{
        ExpectedMlsDeviceIdentity, RootIdentity, SCHEDULED_DM_EXPORTER_HEADER_BYTES,
        SCHEDULED_DM_EXPORTER_MAGIC_V2, ScheduledDmCryptoContext, aes256_gcm_seal,
        canonical_scheduled_dm_inner_v1_bytes, is_scheduled_dm_exporter_wire,
        parse_scheduled_dm_exporter_header,
    };

    let alice_id = 101u64;
    let alice_dev = 1001u64;
    let bob_id = 202u64;
    let bob_dev = 2002u64;
    let dm_id = 303u64;
    let channel_id = 404u64;
    let deliver_at_ms = 1_750_000_000_000u64;

    let alice_signer = RootIdentity::generate().expect("alice signer");
    let bob_signer = RootIdentity::generate().expect("bob signer");
    let impostor_signer = RootIdentity::generate().expect("impostor signer");

    let alice = MlsAgentClient::new_bound(alice_id, alice_dev, &alice_signer).expect("alice");
    let mut bob = MlsAgentClient::new_bound(bob_id, bob_dev, &bob_signer).expect("bob");

    let mut alice_group = alice.create_group().expect("alice group");
    let bob_kp = bob.create_key_package_bytes(false).expect("bob kp");
    let expected_bob = ExpectedMlsDeviceIdentity {
        agent_id: bob_id,
        device_id: bob_dev,
        device_signing_pubkey: bob_signer.public_key_bytes().to_vec(),
    };
    let staged = alice
        .stage_add_members_from_key_package_bytes(&mut alice_group, &[(&bob_kp, &expected_bob)])
        .expect("stage add bob");
    alice
        .merge_pending_commit(&mut alice_group)
        .expect("merge add bob");

    let resolve_pk = |aid: u64, did: u64| -> Option<Vec<u8>> {
        if aid == alice_id && did == alice_dev {
            Some(alice_signer.public_key_bytes().to_vec())
        } else if aid == bob_id && did == bob_dev {
            Some(bob_signer.public_key_bytes().to_vec())
        } else {
            None
        }
    };
    let bob_group = bob
        .join_from_welcome_bytes(
            &staged.welcome_bytes,
            Some(&staged.ratchet_tree_bytes),
            resolve_pk,
        )
        .expect("bob join")
        .into_group()
        .expect("bob group");

    let ctx = ScheduledDmCryptoContext {
        channel_id,
        dm_id,
        sender_agent_id: alice_id,
        deliver_at_ms,
    };
    let wire = alice
        .seal_scheduled_dm_bytes(
            &alice_group,
            ctx,
            alice_dev,
            &alice_signer,
            b"Burn-on-read scheduled DM recovered offline from inbox copy",
        )
        .expect("seal BBASDM02");
    assert!(wire.starts_with(SCHEDULED_DM_EXPORTER_MAGIC_V2));
    let hdr = parse_scheduled_dm_exporter_header(&wire).expect("parse BBASDM02 header");
    assert_eq!(hdr.sender_agent_id, alice_id);
    assert_eq!(hdr.sender_device_id, alice_dev);
    assert_eq!(hdr.dm_id, dm_id);
    assert_eq!(hdr.mls_epoch, bob_group.epoch().as_u64());
    assert_eq!(hdr.deliver_at_ms, deliver_at_ms);

    // Bob decrypts AND verifies sender leaf + inner ML-DSA-87 signature using ONLY `channel_id`
    // and `wire` (the exact fields available on a burned `SealedInboxItemDto`).
    let dec = bob
        .open_scheduled_dm_self_contained_bytes(&bob_group, channel_id, &wire, resolve_pk)
        .expect("self-contained BBASDM02 inbox open must succeed");
    assert_eq!(
        dec.plaintext,
        b"Burn-on-read scheduled DM recovered offline from inbox copy"
    );
    assert_eq!(dec.sender_device, Some((alice_id, alice_dev)));

    // Wrong channel_id fails AEAD authentication.
    assert!(
        bob.open_scheduled_dm_self_contained_bytes(&bob_group, channel_id + 1, &wire, resolve_pk)
            .is_err(),
        "wrong channel_id must fail AEAD open"
    );

    // Forged inner ML-DSA-87 signature (signed by wrong key despite valid MLS-Exporter secret)
    // fails inner signature verification even when sender is in the group!
    let forged = alice
        .seal_scheduled_dm_bytes(
            &alice_group,
            ctx,
            alice_dev,
            &impostor_signer,
            b"Forged inner signature",
        )
        .expect("seal forged");
    assert!(
        bob.open_scheduled_dm_self_contained_bytes(&bob_group, channel_id, &forged, resolve_pk)
            .is_err(),
        "forged inner ML-DSA-87 signature must fail verification"
    );

    // Tampered ciphertext byte fails AEAD authentication.
    let mut tampered = wire.clone();
    tampered[SCHEDULED_DM_EXPORTER_HEADER_BYTES + 2] ^= 0xFF;
    assert!(
        bob.open_scheduled_dm_self_contained_bytes(&bob_group, channel_id, &tampered, resolve_pk)
            .is_err(),
        "tampered ciphertext must fail AEAD open"
    );

    // Authenticated DM history open also succeeds for `BBASDM02` with a valid outer signature
    // and rejects a forged outer signature.
    let outer_sign_bytes = b"synthetic-outer-bba-dm-schedule-v2-bytes";
    let outer_sig = alice_signer
        .sign_bytes(outer_sign_bytes)
        .expect("sign outer");
    let bad_outer_sig = impostor_signer
        .sign_bytes(outer_sign_bytes)
        .expect("sign bad outer");
    assert!(
        bob.open_scheduled_dm_bytes(
            &bob_group,
            ctx,
            &wire,
            outer_sign_bytes,
            &bad_outer_sig,
            resolve_pk,
        )
        .is_err(),
        "BBASDM02 must reject invalid outer signature"
    );
    let dec_hist = bob
        .open_scheduled_dm_bytes(
            &bob_group,
            ctx,
            &wire,
            outer_sign_bytes,
            &outer_sig,
            resolve_pk,
        )
        .expect("authenticated history open must decrypt BBASDM02");
    assert_eq!(
        dec_hist.plaintext,
        b"Burn-on-read scheduled DM recovered offline from inbox copy"
    );
    assert_eq!(dec_hist.sender_device, Some((alice_id, alice_dev)));

    // Retired `BBASDM01` envelopes (both 60-byte and 28-byte) MUST be rejected everywhere.
    let mls_epoch = alice_group.epoch().as_u64();
    let mut export_ctx = [0u8; 32];
    export_ctx[0..8].copy_from_slice(&channel_id.to_be_bytes());
    export_ctx[8..16].copy_from_slice(&dm_id.to_be_bytes());
    export_ctx[16..24].copy_from_slice(&mls_epoch.to_be_bytes());
    export_ctx[24..32].copy_from_slice(&deliver_at_ms.to_be_bytes());
    let exported = alice
        .export_mls_secret(&alice_group, "bba-scheduled-dm-v1", &export_ctx, 32)
        .expect("export secret");
    let mut key = [0u8; 32];
    key.copy_from_slice(&exported);
    let legacy_aad = format!(
        "bba:scheduled-dm-v1:{channel_id}:{dm_id}:{mls_epoch}:{alice_id}:{alice_dev}:{deliver_at_ms}"
    );
    let pred_body = b"Retired 60-byte BBASDM01 scheduled DM";
    let pred_inner_sign_bytes = canonical_scheduled_dm_inner_v1_bytes(
        channel_id,
        dm_id,
        mls_epoch,
        alice_id,
        alice_dev,
        deliver_at_ms,
        pred_body,
    );
    let pred_inner_sig = alice_signer
        .sign_bytes(&pred_inner_sign_bytes)
        .expect("sign retired inner");
    let mut pred_inner_plain = Vec::with_capacity(4 + pred_inner_sig.len() + pred_body.len());
    pred_inner_plain.extend_from_slice(
        &u32::try_from(pred_inner_sig.len())
            .expect("sig len fits u32")
            .to_be_bytes(),
    );
    pred_inner_plain.extend_from_slice(&pred_inner_sig);
    pred_inner_plain.extend_from_slice(pred_body);
    let (pred_nonce, pred_ct) =
        aes256_gcm_seal(&key, legacy_aad.as_bytes(), &pred_inner_plain).expect("seal 60B BBASDM01");
    let mut pred_wire = Vec::with_capacity(SCHEDULED_DM_EXPORTER_HEADER_BYTES + pred_ct.len());
    pred_wire.extend_from_slice(b"BBASDM01");
    pred_wire.extend_from_slice(&alice_id.to_be_bytes());
    pred_wire.extend_from_slice(&alice_dev.to_be_bytes());
    pred_wire.extend_from_slice(&dm_id.to_be_bytes());
    pred_wire.extend_from_slice(&mls_epoch.to_be_bytes());
    pred_wire.extend_from_slice(&deliver_at_ms.to_be_bytes());
    pred_wire.extend_from_slice(&pred_nonce);
    pred_wire.extend_from_slice(&pred_ct);

    assert!(!is_scheduled_dm_exporter_wire(&pred_wire));
    assert!(parse_scheduled_dm_exporter_header(&pred_wire).is_err());
    assert!(
        bob.open_scheduled_dm_self_contained_bytes(&bob_group, channel_id, &pred_wire, resolve_pk)
            .is_err()
    );
    assert!(
        bob.open_scheduled_dm_bytes(
            &bob_group,
            ctx,
            &pred_wire,
            outer_sign_bytes,
            &outer_sig,
            resolve_pk,
        )
        .is_err()
    );

    let (legacy_nonce, legacy_ct) =
        aes256_gcm_seal(&key, legacy_aad.as_bytes(), b"Retired 28-byte BBASDM01")
            .expect("seal legacy BBASDM01");
    let mut legacy_wire = Vec::with_capacity(28 + legacy_ct.len());
    legacy_wire.extend_from_slice(b"BBASDM01");
    legacy_wire.extend_from_slice(&alice_dev.to_be_bytes());
    legacy_wire.extend_from_slice(&legacy_nonce);
    legacy_wire.extend_from_slice(&legacy_ct);
    assert!(!is_scheduled_dm_exporter_wire(&legacy_wire));
    assert!(parse_scheduled_dm_exporter_header(&legacy_wire).is_err());
    assert!(
        bob.open_scheduled_dm_self_contained_bytes(
            &bob_group,
            channel_id,
            &legacy_wire,
            resolve_pk
        )
        .is_err()
    );
    assert!(
        bob.open_scheduled_dm_bytes(
            &bob_group,
            ctx,
            &legacy_wire,
            outer_sign_bytes,
            &outer_sig,
            resolve_pk,
        )
        .is_err()
    );
}
