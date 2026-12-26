//! Synced settings slots as the server stores them: sealed to devices of the agent, and signed by
//! the one that wrote them. `hgy` uses no others.

#![allow(clippy::expect_used, reason = "test fixture setup")]

use bba_cli::keystore::LocalKeystoreState;
use bba_crypto::{
    MultiDevicePersonalStateEnvelopeV1, PersonalStateContext, PersonalStateDeviceKey,
    seal_multi_device_personal_state, sign_request,
};
use bba_proto::{
    IdKind, PersonalStateViewDto, PersonalStateWriterDto, PutEncryptedPersonalStateDto, b64_decode,
    b64_encode, parse_typed_id,
};

/// The slot after the device of `ks` wrote `plain` to it, sealed to that device alone.
pub fn sealed_slot(
    ks: &LocalKeystoreState,
    (agent_id, device_id): (&str, &str),
    slot: &str,
    version: u64,
    plain: &[u8],
) -> PersonalStateViewDto {
    let own = PersonalStateDeviceKey {
        device_id,
        cipher_suite: ks.device.hpke_suite,
        hpke_pubkey: &ks.device.hpke_public_key,
    };
    slot_sealed_to(&[own], ks, (agent_id, device_id), slot, version, plain)
}

/// [`sealed_slot`], sealed to the devices `to`.
pub fn slot_sealed_to(
    to: &[PersonalStateDeviceKey<'_>],
    ks: &LocalKeystoreState,
    (agent_id, device_id): (&str, &str),
    slot: &str,
    version: u64,
    plain: &[u8],
) -> PersonalStateViewDto {
    let sealed = seal_multi_device_personal_state(agent_id, slot, version, device_id, to, plain)
        .expect("seal a settings slot");
    let mut write = PutEncryptedPersonalStateDto {
        cipher_suite: sealed.cipher_suite,
        encapsulated_key_b64: b64_encode(&sealed.encapsulated_key),
        ciphertext_b64: b64_encode(&sealed.ciphertext),
        expected_version: Some(version - 1),
        ..Default::default()
    };
    let context = PersonalStateContext {
        agent_id: parse_typed_id(IdKind::Agent, agent_id).expect("an agent ID"),
        slot: slot.to_string(),
    };
    let signer = ks.device_signer().expect("the device's key");
    sign_request(&mut write, &context, &signer).expect("sign a settings slot");
    slot_written_by(device_id, &write, version)
}

/// The slot after the server took `write` from the only device that it is sealed to.
pub fn stored_slot(write: &PutEncryptedPersonalStateDto, version: u64) -> PersonalStateViewDto {
    let sealed = b64_decode(&write.ciphertext_b64).expect("base64");
    let sealed: MultiDevicePersonalStateEnvelopeV1 =
        serde_json::from_slice(&sealed).expect("a sealed slot");
    let to = &sealed.wrapped_keys;
    assert_eq!(to.len(), 1, "name the writer with `slot_written_by`");
    slot_written_by(&to[0].device_id, write, version)
}

/// The slot after the server took `write` from `device_id`.
pub fn slot_written_by(
    device_id: &str,
    write: &PutEncryptedPersonalStateDto,
    version: u64,
) -> PersonalStateViewDto {
    PersonalStateViewDto {
        protocol_version: write.protocol_version,
        signature_suite: write.signature_suite,
        cipher_suite: write.cipher_suite,
        encapsulated_key_b64: write.encapsulated_key_b64.clone(),
        ciphertext_b64: write.ciphertext_b64.clone(),
        version,
        expected_version: version,
        writer: Some(PersonalStateWriterDto {
            device_id: device_id.to_string(),
            signed_at_ms: write.signed_at_ms.expect("a signed write"),
            client_nonce_b64: write.client_nonce_b64.clone().expect("a signed write"),
            signature_b64: write.signature_b64.clone(),
        }),
    }
}
