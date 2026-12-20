//! Golden canonical byte vectors for `canonical_device_state_gen_v2_bytes`
//! (`PUT /v1/devices/me/state-generation`, label `bba-device-state-gen-v2`) and AEAD container
//! framing / tamper / passphrase checks for `seal_state_bundle` and `open_state_bundle` (`HGSTBN01`).

use bba_crypto::{
    CryptoError, DeviceStateGenV2SignInput, MAX_STATE_BUNDLE_HEADER_BYTES, STATE_BUNDLE_AAD_PREFIX,
    STATE_BUNDLE_MAGIC, canonical_device_state_gen_v2_bytes, open_state_bundle, seal_state_bundle,
    state_bundle_header_aad,
};
use bba_proto::{CipherSuiteId, ClaimDeviceStateGenerationRequestDto, ErrorDetailsDto};

#[test]
fn device_state_gen_v2_exact_canonical_layout_and_field_sensitivity() {
    let nonce = [
        0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee,
        0xff,
    ];
    for expected_generation in [0u64, 42u64, u64::MAX - 1] {
        let bytes = canonical_device_state_gen_v2_bytes(&DeviceStateGenV2SignInput {
            suite: CipherSuiteId::MlDsa87,
            agent_id: 0x0102_0304_0506_0708,
            device_id: 0x1112_1314_1516_1718,
            expected_generation,
            signed_at_ms: 1_797_750_000_000,
            client_nonce: &nonce,
        });

        // Exact 80-byte layout:
        // "bba-device-state-gen-v2" (23 B) || 0x00 (1 B) || version_u16_be (2 B)
        // || suite_u16_be (2 B) || agent_id_be8 (8 B) || device_id_be8 (8 B)
        // || expected_generation_be8 (8 B) || signed_at_ms_be8 (8 B)
        // || nonce_len_u32_be (4 B) || client_nonce (16 B)
        assert_eq!(bytes.len(), 80);
        assert_eq!(&bytes[0..23], b"bba-device-state-gen-v2");
        assert_eq!(bytes[23], 0x00);
        assert_eq!(&bytes[24..26], &2u16.to_be_bytes());
        assert_eq!(
            &bytes[26..28],
            &(CipherSuiteId::MlDsa87 as u16).to_be_bytes()
        );
        assert_eq!(&bytes[28..36], &0x0102_0304_0506_0708u64.to_be_bytes());
        assert_eq!(&bytes[36..44], &0x1112_1314_1516_1718u64.to_be_bytes());
        assert_eq!(&bytes[44..52], &expected_generation.to_be_bytes());
        assert_eq!(&bytes[52..60], &1_797_750_000_000u64.to_be_bytes());
        assert_eq!(&bytes[60..64], &16u32.to_be_bytes());
        assert_eq!(&bytes[64..80], &nonce);
    }

    let base = canonical_device_state_gen_v2_bytes(&DeviceStateGenV2SignInput {
        suite: CipherSuiteId::MlDsa87,
        agent_id: 100,
        device_id: 200,
        expected_generation: 4,
        signed_at_ms: 1_797_750_000_000,
        client_nonce: &nonce,
    });
    assert_ne!(
        base,
        canonical_device_state_gen_v2_bytes(&DeviceStateGenV2SignInput {
            suite: CipherSuiteId::MlDsa87,
            agent_id: 101,
            device_id: 200,
            expected_generation: 4,
            signed_at_ms: 1_797_750_000_000,
            client_nonce: &nonce,
        })
    );
    assert_ne!(
        base,
        canonical_device_state_gen_v2_bytes(&DeviceStateGenV2SignInput {
            suite: CipherSuiteId::MlDsa87,
            agent_id: 100,
            device_id: 201,
            expected_generation: 4,
            signed_at_ms: 1_797_750_000_000,
            client_nonce: &nonce,
        })
    );
    assert_ne!(
        base,
        canonical_device_state_gen_v2_bytes(&DeviceStateGenV2SignInput {
            suite: CipherSuiteId::MlDsa87,
            agent_id: 100,
            device_id: 200,
            expected_generation: 5,
            signed_at_ms: 1_797_750_000_000,
            client_nonce: &nonce,
        })
    );
    assert_ne!(
        base,
        canonical_device_state_gen_v2_bytes(&DeviceStateGenV2SignInput {
            suite: CipherSuiteId::MlDsa87,
            agent_id: 100,
            device_id: 200,
            expected_generation: 4,
            signed_at_ms: 1_797_750_000_001,
            client_nonce: &nonce,
        })
    );
    let mut nonce2 = nonce;
    nonce2[15] ^= 0x01;
    assert_ne!(
        base,
        canonical_device_state_gen_v2_bytes(&DeviceStateGenV2SignInput {
            suite: CipherSuiteId::MlDsa87,
            agent_id: 100,
            device_id: 200,
            expected_generation: 4,
            signed_at_ms: 1_797_750_000_000,
            client_nonce: &nonce2,
        })
    );
}

#[test]
fn published_mldsa87_state_generation_dto_and_frontier_error_details_decode() {
    let raw = r#"{
        "protocol_version": 2,
        "expected_generation": 4,
        "signature_suite": "MlDsa87",
        "signed_at_ms": 1797750000000,
        "client_nonce_b64": "AAAAAAAAAAAAAAAAAAAAAA==",
        "signature_b64": "AAAA"
    }"#;
    let dto: ClaimDeviceStateGenerationRequestDto =
        serde_json::from_str(raw).expect("sample PUT request JSON must deserialize");
    assert_eq!(dto.protocol_version, 2);
    assert_eq!(dto.expected_generation, 4);
    assert_eq!(dto.signature_suite, CipherSuiteId::MlDsa87);

    let details = ErrorDetailsDto::stale_group_message_frontier(42);
    assert_eq!(details.object.as_deref(), Some("group_message_frontier"));
    assert_eq!(details.current_version, None);
    let current_id = details.current_id.as_deref().expect("typed evt_ id");
    assert!(current_id.starts_with("evt_"));
}

#[test]
fn state_bundle_aead_roundtrip_header_aad_binding_and_refusals() {
    let pass = b"correct horse battery staple";
    let header = b"\x01\x06\x00";
    let payload = b"secret state bundle payload bytes";

    let sealed = seal_state_bundle(pass, header, payload).expect("seal state bundle");
    // Exact HGSTBN01 container layout:
    // magic (8 B) || header_len u32 BE (4 B) || header_bytes (3 B) || salt (16 B) || nonce (12 B)
    // || AES-256-GCM(ciphertext || 16 B tag)
    assert_eq!(
        sealed.len(),
        8 + 4 + header.len() + 16 + 12 + payload.len() + 16
    );
    assert_eq!(&sealed[..8], STATE_BUNDLE_MAGIC);
    assert_eq!(&sealed[8..12], &(header.len() as u32).to_be_bytes());
    assert_eq!(&sealed[12..12 + header.len()], header);

    // Exact AAD byte fixture matching `docs/crypto-and-auth-spec.md`:
    // b"bba-state-bundle-v1\0" (20 B) || header_len u32 BE (4 B) || header_bytes (3 B)
    let aad = state_bundle_header_aad(header).expect("state bundle header AAD");
    let mut expected_aad = Vec::new();
    expected_aad.extend_from_slice(b"bba-state-bundle-v1\0");
    expected_aad.extend_from_slice(&[0x00, 0x00, 0x00, 0x03]);
    expected_aad.extend_from_slice(b"\x01\x06\x00");
    assert_eq!(STATE_BUNDLE_AAD_PREFIX, b"bba-state-bundle-v1\0");
    assert_eq!(aad, expected_aad);
    assert_eq!(aad.len(), 27);

    let (got_header, got_payload) = open_state_bundle(pass, &sealed).expect("open state bundle");
    assert_eq!(got_header, header);
    assert_eq!(got_payload.as_slice(), payload);

    // Wrong passphrase fails AEAD authentication.
    assert!(matches!(
        open_state_bundle(b"wrong passphrase", &sealed),
        Err(CryptoError::AeadOpen)
    ));

    // Tampering any byte of the public header breaks AAD verification.
    let mut bad_header = sealed.clone();
    bad_header[12] ^= 0x01;
    assert!(matches!(
        open_state_bundle(pass, &bad_header),
        Err(CryptoError::AeadOpen)
    ));

    // Tampering ciphertext breaks AEAD verification.
    let mut bad_ct = sealed.clone();
    let last = bad_ct.len() - 1;
    bad_ct[last] ^= 0x80;
    assert!(matches!(
        open_state_bundle(pass, &bad_ct),
        Err(CryptoError::AeadOpen)
    ));

    // Bad magic, empty/oversized header, and truncation fail closed before KDF.
    let mut bad_magic = sealed.clone();
    bad_magic[0] = b'X';
    assert!(matches!(
        open_state_bundle(pass, &bad_magic),
        Err(CryptoError::InvalidStateBundle(_))
    ));
    assert!(matches!(
        seal_state_bundle(pass, b"", payload),
        Err(CryptoError::InvalidStateBundle(_))
    ));
    let oversized = vec![0xaa; MAX_STATE_BUNDLE_HEADER_BYTES + 1];
    assert!(matches!(
        seal_state_bundle(pass, &oversized, payload),
        Err(CryptoError::InvalidStateBundle(_))
    ));
    assert!(matches!(
        open_state_bundle(pass, &sealed[..20]),
        Err(CryptoError::InvalidStateBundle(_))
    ));
}
