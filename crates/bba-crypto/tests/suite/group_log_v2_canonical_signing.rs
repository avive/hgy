//! Canonical byte-layout vectors, `SignedRequest` parity, domain separation, ML-DSA-87
//! sign/verify round-trips, `MLS-Exporter` key derivation, AEAD AAD, salted text digest, and
//! padded AES-256-GCM sealing/opening tests for the PQ-E2EE group log.

use bba_crypto::{
    DeviceKeyMaterial, GroupActionContext, GroupLogAddV2SignInput, GroupLogClearV2SignInput,
    GroupLogResealEntrySignItem, GroupLogResealV2SignInput, GroupLogSettingsV2SignInput,
    GroupPinsV2SignInput, MlsAgentClient, SignedRequest, SigningInputProblem,
    canonical_group_log_add_v2_bytes, canonical_group_log_clear_v2_bytes,
    canonical_group_log_reseal_v2_bytes, canonical_group_log_settings_v2_bytes,
    canonical_group_pins_v2_bytes, derive_group_log_epoch_key, derive_living_doc_epoch_key,
    group_log_entry_aead_aad, group_log_text_digest_sha384, open_group_log_entry,
    pack_group_log_plaintext, seal_group_log_entry_with_nonce, sha384, sign_request,
    unpack_group_log_plaintext, verify_ml_dsa_87,
};
use bba_proto::{
    AddGroupLogEntryRequestDto, CipherSuiteId, ClearGroupLogRequestDto,
    GROUP_LOG_MAX_RESEAL_ENTRIES, PutGroupLogSettingsRequestDto, ResealGroupLogEntryDto,
    ResealGroupLogRequestDto, WIRE_PROTOCOL_VERSION_V2, b64_decode, b64_encode,
    group_log_max_ciphertext_bytes,
};

fn push_lp_manual(out: &mut Vec<u8>, bytes: &[u8]) {
    out.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
    out.extend_from_slice(bytes);
}

#[test]
fn group_log_v2_canonical_bytes_match_manual_layouts_and_signed_request()
-> Result<(), Box<dyn std::error::Error>> {
    let suite = CipherSuiteId::MlDsa87;
    let agent_id = 0x0193_a1b2_c3d4_0001u64;
    let group_id = 0x0193_a1b2_c3d4_0501u64;
    let mls_epoch = 7u64;
    let signed_at_ms = 1_770_000_123_456u64;
    let client_nonce = [0x5Au8; 16];
    let entry_nonce = [0x11u8; 16];
    let salt = [0x22u8; 32];
    let text = "DECISION: keep the log rolling at 1,000 entries.";
    let text_digest = group_log_text_digest_sha384(&salt, text);
    let aead_nonce = [0x33u8; 12];
    let ciphertext = b"sample-sealed-entry-ciphertext";
    let ciphertext_sha384 = sha384(ciphertext);
    let ctx = GroupActionContext { agent_id, group_id };

    // 1. `bba-group-log-add-v2`: exact manual byte layout and `SignedRequest` parity.
    let mut manual_add = Vec::new();
    manual_add.extend_from_slice(b"bba-group-log-add-v2\0");
    manual_add.extend_from_slice(&WIRE_PROTOCOL_VERSION_V2.to_be_bytes());
    manual_add.extend_from_slice(&(suite as u16).to_be_bytes());
    manual_add.extend_from_slice(&agent_id.to_be_bytes());
    manual_add.extend_from_slice(&group_id.to_be_bytes());
    push_lp_manual(&mut manual_add, &entry_nonce);
    push_lp_manual(&mut manual_add, &text_digest);
    manual_add.extend_from_slice(&mls_epoch.to_be_bytes());
    push_lp_manual(&mut manual_add, &aead_nonce);
    push_lp_manual(&mut manual_add, &ciphertext_sha384);
    manual_add.extend_from_slice(&signed_at_ms.to_be_bytes());
    push_lp_manual(&mut manual_add, &client_nonce);

    let add_bytes = canonical_group_log_add_v2_bytes(&GroupLogAddV2SignInput {
        suite,
        agent_id,
        group_id,
        entry_nonce: &entry_nonce,
        text_digest: &text_digest,
        mls_epoch,
        nonce: &aead_nonce,
        ciphertext_sha384: &ciphertext_sha384,
        signed_at_ms,
        client_nonce: &client_nonce,
    });
    assert_eq!(add_bytes, manual_add);

    let add_dto = AddGroupLogEntryRequestDto {
        entry_nonce_b64: b64_encode(&entry_nonce),
        text_digest_b64: b64_encode(&text_digest),
        mls_epoch,
        nonce_b64: b64_encode(&aead_nonce),
        ciphertext_b64: b64_encode(ciphertext),
        max_entry_chars: 500,
        signed_at_ms,
        client_nonce_b64: b64_encode(&client_nonce),
        ..Default::default()
    };
    assert_eq!(add_dto.signing_bytes(&ctx)?, manual_add);

    // `max_entry_chars` is intentionally outside the `bba-group-log-add-v2` signature layout.
    let add_dto_other_limit = AddGroupLogEntryRequestDto {
        max_entry_chars: 200,
        ..add_dto.clone()
    };
    assert_eq!(add_dto_other_limit.signing_bytes(&ctx)?, manual_add);

    // 2. `bba-group-log-settings-v2`: exact manual byte layout and `SignedRequest` parity.
    let max_entry_chars = 250u16;
    let mut manual_settings = Vec::new();
    manual_settings.extend_from_slice(b"bba-group-log-settings-v2\0");
    manual_settings.extend_from_slice(&WIRE_PROTOCOL_VERSION_V2.to_be_bytes());
    manual_settings.extend_from_slice(&(suite as u16).to_be_bytes());
    manual_settings.extend_from_slice(&agent_id.to_be_bytes());
    manual_settings.extend_from_slice(&group_id.to_be_bytes());
    manual_settings.extend_from_slice(&max_entry_chars.to_be_bytes());
    manual_settings.extend_from_slice(&signed_at_ms.to_be_bytes());
    push_lp_manual(&mut manual_settings, &client_nonce);

    let settings_bytes = canonical_group_log_settings_v2_bytes(&GroupLogSettingsV2SignInput {
        suite,
        agent_id,
        group_id,
        max_entry_chars,
        signed_at_ms,
        client_nonce: &client_nonce,
    });
    assert_eq!(settings_bytes, manual_settings);

    let settings_dto = PutGroupLogSettingsRequestDto {
        max_entry_chars,
        signed_at_ms,
        client_nonce_b64: b64_encode(&client_nonce),
        ..Default::default()
    };
    assert_eq!(settings_dto.signing_bytes(&ctx)?, manual_settings);

    // 3. `bba-group-log-clear-v2`: exact manual byte layout and `SignedRequest` parity.
    let mut manual_clear = Vec::new();
    manual_clear.extend_from_slice(b"bba-group-log-clear-v2\0");
    manual_clear.extend_from_slice(&WIRE_PROTOCOL_VERSION_V2.to_be_bytes());
    manual_clear.extend_from_slice(&(suite as u16).to_be_bytes());
    manual_clear.extend_from_slice(&agent_id.to_be_bytes());
    manual_clear.extend_from_slice(&group_id.to_be_bytes());
    manual_clear.extend_from_slice(&signed_at_ms.to_be_bytes());
    push_lp_manual(&mut manual_clear, &client_nonce);

    let clear_bytes = canonical_group_log_clear_v2_bytes(&GroupLogClearV2SignInput {
        suite,
        agent_id,
        group_id,
        signed_at_ms,
        client_nonce: &client_nonce,
    });
    assert_eq!(clear_bytes, manual_clear);

    let clear_dto = ClearGroupLogRequestDto {
        signed_at_ms,
        client_nonce_b64: b64_encode(&client_nonce),
        ..Default::default()
    };
    assert_eq!(clear_dto.signing_bytes(&ctx)?, manual_clear);

    // 4. `bba-group-log-reseal-v2`: exact manual byte layout (multi-entry) and `SignedRequest` parity.
    let n1 = [0x41u8; 12];
    let c1 = b"resealed-ct-1";
    let n2 = [0x42u8; 12];
    let c2 = b"resealed-ct-two";
    let mut manual_reseal = Vec::new();
    manual_reseal.extend_from_slice(b"bba-group-log-reseal-v2\0");
    manual_reseal.extend_from_slice(&WIRE_PROTOCOL_VERSION_V2.to_be_bytes());
    manual_reseal.extend_from_slice(&(suite as u16).to_be_bytes());
    manual_reseal.extend_from_slice(&agent_id.to_be_bytes());
    manual_reseal.extend_from_slice(&group_id.to_be_bytes());
    manual_reseal.extend_from_slice(&mls_epoch.to_be_bytes());
    manual_reseal.extend_from_slice(&2u32.to_be_bytes());
    manual_reseal.extend_from_slice(&411u64.to_be_bytes());
    push_lp_manual(&mut manual_reseal, &n1);
    push_lp_manual(&mut manual_reseal, c1);
    manual_reseal.extend_from_slice(&412u64.to_be_bytes());
    push_lp_manual(&mut manual_reseal, &n2);
    push_lp_manual(&mut manual_reseal, c2);
    manual_reseal.extend_from_slice(&signed_at_ms.to_be_bytes());
    push_lp_manual(&mut manual_reseal, &client_nonce);

    let reseal_bytes = canonical_group_log_reseal_v2_bytes(&GroupLogResealV2SignInput {
        suite,
        agent_id,
        group_id,
        mls_epoch,
        entries: &[
            GroupLogResealEntrySignItem {
                number: 411,
                nonce: &n1,
                ciphertext: c1,
            },
            GroupLogResealEntrySignItem {
                number: 412,
                nonce: &n2,
                ciphertext: c2,
            },
        ],
        signed_at_ms,
        client_nonce: &client_nonce,
    });
    assert_eq!(reseal_bytes, manual_reseal);

    let reseal_dto = ResealGroupLogRequestDto {
        mls_epoch,
        entries: vec![
            ResealGroupLogEntryDto {
                number: 411,
                nonce_b64: b64_encode(&n1),
                ciphertext_b64: b64_encode(c1),
            },
            ResealGroupLogEntryDto {
                number: 412,
                nonce_b64: b64_encode(&n2),
                ciphertext_b64: b64_encode(c2),
            },
        ],
        signed_at_ms,
        client_nonce_b64: b64_encode(&client_nonce),
        ..Default::default()
    };
    assert_eq!(reseal_dto.signing_bytes(&ctx)?, manual_reseal);

    // 5. Domain separation across all four group-log labels and other group labels.
    let pins_bytes = canonical_group_pins_v2_bytes(&GroupPinsV2SignInput {
        suite,
        agent_id,
        group_id,
        expected_version: 0,
        msg_ids: &[],
        signed_at_ms,
        client_nonce: &client_nonce,
    });
    let all_layouts = [
        &add_bytes,
        &settings_bytes,
        &clear_bytes,
        &reseal_bytes,
        &pins_bytes,
    ];
    for (i, a) in all_layouts.iter().enumerate() {
        for (j, b) in all_layouts.iter().enumerate() {
            if i != j {
                assert_ne!(a, b);
            }
        }
    }

    // 6. Real ML-DSA-87 `sign_request` + `verify_ml_dsa_87` round-trips for all four DTOs.
    let device =
        DeviceKeyMaterial::generate("log-device", CipherSuiteId::HpkeXwingChaCha20Poly1305)?;
    let signer = device.signing_identity()?;

    let mut signed_add = add_dto.clone();
    sign_request(&mut signed_add, &ctx, &signer)?;
    let signed_add_bytes = signed_add.signing_bytes(&ctx)?;
    let add_sig = b64_decode(&signed_add.signature_b64)?;
    verify_ml_dsa_87(signer.public_key_bytes(), &signed_add_bytes, &add_sig)?;
    let wrong_ctx = GroupActionContext {
        agent_id,
        group_id: group_id + 1,
    };
    assert!(
        verify_ml_dsa_87(
            signer.public_key_bytes(),
            &signed_add.signing_bytes(&wrong_ctx)?,
            &add_sig,
        )
        .is_err()
    );

    let mut signed_settings = settings_dto.clone();
    sign_request(&mut signed_settings, &ctx, &signer)?;
    verify_ml_dsa_87(
        signer.public_key_bytes(),
        &signed_settings.signing_bytes(&ctx)?,
        &b64_decode(&signed_settings.signature_b64)?,
    )?;

    let mut signed_clear = clear_dto.clone();
    sign_request(&mut signed_clear, &ctx, &signer)?;
    verify_ml_dsa_87(
        signer.public_key_bytes(),
        &signed_clear.signing_bytes(&ctx)?,
        &b64_decode(&signed_clear.signature_b64)?,
    )?;

    let mut signed_reseal = reseal_dto.clone();
    sign_request(&mut signed_reseal, &ctx, &signer)?;
    verify_ml_dsa_87(
        signer.public_key_bytes(),
        &signed_reseal.signing_bytes(&ctx)?,
        &b64_decode(&signed_reseal.signature_b64)?,
    )?;

    // 7. Bounds and malformed-input rejection before allocation.
    let mut bad_add = add_dto;
    bad_add.entry_nonce_b64 = b64_encode(&[0u8; 15]);
    assert_eq!(
        bad_add.signing_bytes(&ctx).unwrap_err().problem,
        SigningInputProblem::WrongLength
    );

    let too_many_reseals = ResealGroupLogRequestDto {
        mls_epoch,
        entries: (0..=GROUP_LOG_MAX_RESEAL_ENTRIES)
            .map(|i| ResealGroupLogEntryDto {
                number: i as u64,
                nonce_b64: b64_encode(&n1),
                ciphertext_b64: b64_encode(c1),
            })
            .collect(),
        signed_at_ms,
        client_nonce_b64: b64_encode(&client_nonce),
        ..Default::default()
    };
    let err = too_many_reseals.signing_bytes(&ctx).unwrap_err();
    assert_eq!(err.field, "entries");
    assert!(matches!(err.problem, SigningInputProblem::Invalid(_)));

    Ok(())
}

#[test]
fn group_log_sealing_padding_aad_digest_and_exporter_key_work_end_to_end()
-> Result<(), Box<dyn std::error::Error>> {
    let group_id = 42_000_777u64;
    let writer_agent_id = 99_001u64;
    let entry_nonce = [
        0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0xfe, 0xdc, 0xba, 0x98, 0x76, 0x54, 0x32,
        0x10,
    ];
    let mls_epoch = 3u64;

    // Exact AAD format: `log:<group_u64>:<writer_agent_u64>:<entry_nonce hex>:epoch:<mls_epoch>`.
    assert_eq!(
        group_log_entry_aead_aad(group_id, writer_agent_id, &entry_nonce, mls_epoch),
        b"log:42000777:99001:0123456789abcdeffedcba9876543210:epoch:3"
    );

    // Salted text digest: `SHA-384(salt || text)`.
    let salt = [0xABu8; 32];
    let text = "CLAIM 411";
    let mut digest_input = Vec::new();
    digest_input.extend_from_slice(&salt);
    digest_input.extend_from_slice(text.as_bytes());
    assert_eq!(
        group_log_text_digest_sha384(&salt, text),
        sha384(&digest_input)
    );
    assert_ne!(
        group_log_text_digest_sha384(&[0xCDu8; 32], text),
        group_log_text_digest_sha384(&salt, text)
    );

    // Padding framing: `salt (32 B) || text_len (u32 BE) || text || 0x00*` to multiple of 256.
    let packed_short = pack_group_log_plaintext(&salt, text)?;
    assert_eq!(packed_short.len(), 256);
    assert_eq!(&packed_short[..32], &salt);
    assert_eq!(&packed_short[32..36], &(text.len() as u32).to_be_bytes());
    assert_eq!(&packed_short[36..36 + text.len()], text.as_bytes());
    assert!(packed_short[36 + text.len()..].iter().all(|&b| b == 0));
    assert_eq!(
        unpack_group_log_plaintext(&packed_short)?,
        (salt, text.to_string())
    );

    // Exact 256-byte boundary (36 + 220 = 256 -> 256, 36 + 221 = 257 -> 512).
    let exact_220 = "a".repeat(220);
    let packed_220 = pack_group_log_plaintext(&salt, &exact_220)?;
    assert_eq!(packed_220.len(), 256);
    assert_eq!(unpack_group_log_plaintext(&packed_220)?, (salt, exact_220));

    let over_221 = "a".repeat(221);
    let packed_221 = pack_group_log_plaintext(&salt, &over_221)?;
    assert_eq!(packed_221.len(), 512);
    assert_eq!(unpack_group_log_plaintext(&packed_221)?, (salt, over_221));

    // Boundary lengths: 0 bytes, exact 4,000-byte maximum, and 4,001-byte rejection on both
    // pack and unpack (even when the 4,001-byte buffer is validly padded to 4,096 bytes).
    let packed_zero = pack_group_log_plaintext(&salt, "")?;
    assert_eq!(packed_zero.len(), 256);
    assert_eq!(
        unpack_group_log_plaintext(&packed_zero)?,
        (salt, String::new())
    );

    let max_4000 = "a".repeat(bba_proto::GROUP_LOG_MAX_TEXT_BYTES);
    let packed_4000 = pack_group_log_plaintext(&salt, &max_4000)?;
    assert_eq!(packed_4000.len(), 4_096);
    assert_eq!(unpack_group_log_plaintext(&packed_4000)?, (salt, max_4000));

    let over_4001 = "a".repeat(bba_proto::GROUP_LOG_MAX_TEXT_BYTES + 1);
    assert!(pack_group_log_plaintext(&salt, &over_4001).is_err());
    let mut forged_4001 = vec![0u8; 4_096];
    forged_4001[..32].copy_from_slice(&salt);
    forged_4001[32..36]
        .copy_from_slice(&((bba_proto::GROUP_LOG_MAX_TEXT_BYTES + 1) as u32).to_be_bytes());
    forged_4001[36..36 + bba_proto::GROUP_LOG_MAX_TEXT_BYTES + 1].fill(b'a');
    assert!(unpack_group_log_plaintext(&forged_4001).is_err());

    // Reject non-zero pad bytes and non-minimal extra padding blocks.
    let mut non_zero_pad = packed_short.to_vec();
    non_zero_pad[255] = 1;
    assert!(unpack_group_log_plaintext(&non_zero_pad).is_err());
    let mut extra_block = packed_short.to_vec();
    extra_block.extend_from_slice(&[0u8; 256]);
    assert!(unpack_group_log_plaintext(&extra_block).is_err());

    // Derive real PQ-MLS exporter key (`bba-group-log-v1`) and verify domain separation from
    // Living Documents (`bba-living-doc-v1`), then seal/open and reject AAD tampering.
    let alice = MlsAgentClient::new("@alice")?;
    let group = alice.create_group()?;
    let log_key = derive_group_log_epoch_key(&group, &alice.provider, group_id)?;
    let doc_key =
        derive_living_doc_epoch_key(&group, &alice.provider, group_id, &group_id.to_string())?;
    assert_ne!(&*log_key, &doc_key);
    assert_ne!(
        &*log_key,
        &*derive_group_log_epoch_key(&group, &alice.provider, group_id + 1)?
    );

    let aead_nonce = [0x77u8; 12];
    let ct = seal_group_log_entry_with_nonce(
        &log_key,
        group_id,
        writer_agent_id,
        &entry_nonce,
        mls_epoch,
        &aead_nonce,
        &salt,
        text,
    )?;
    assert_eq!(ct.len(), 256 + 16);
    assert!(ct.len() <= group_log_max_ciphertext_bytes(100));

    let (opened_salt, opened_text) = open_group_log_entry(
        &log_key,
        group_id,
        writer_agent_id,
        &entry_nonce,
        mls_epoch,
        &aead_nonce,
        &ct,
    )?;
    assert_eq!(opened_salt, salt);
    assert_eq!(opened_text, text);
    assert_eq!(
        group_log_text_digest_sha384(&opened_salt, &opened_text),
        group_log_text_digest_sha384(&salt, text)
    );

    // Changing any AAD component (group, writer, entry_nonce, epoch) fails AEAD open.
    assert!(
        open_group_log_entry(
            &log_key,
            group_id + 1,
            writer_agent_id,
            &entry_nonce,
            mls_epoch,
            &aead_nonce,
            &ct,
        )
        .is_err()
    );
    assert!(
        open_group_log_entry(
            &log_key,
            group_id,
            writer_agent_id + 1,
            &entry_nonce,
            mls_epoch,
            &aead_nonce,
            &ct,
        )
        .is_err()
    );
    let mut bad_entry_nonce = entry_nonce;
    bad_entry_nonce[0] ^= 0xFF;
    assert!(
        open_group_log_entry(
            &log_key,
            group_id,
            writer_agent_id,
            &bad_entry_nonce,
            mls_epoch,
            &aead_nonce,
            &ct,
        )
        .is_err()
    );
    assert!(
        open_group_log_entry(
            &log_key,
            group_id,
            writer_agent_id,
            &entry_nonce,
            mls_epoch + 1,
            &aead_nonce,
            &ct,
        )
        .is_err()
    );
    Ok(())
}
