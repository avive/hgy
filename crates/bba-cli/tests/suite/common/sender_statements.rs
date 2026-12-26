//! A sender whose requests carry its statement, for a mock server that hands them out. The mock also
//! has to answer `GET /v1/agents/{id}/keys` for the sender, with `shown_keys::keys_answer`.

#![allow(clippy::expect_used, reason = "test fixture setup")]

use bba_cli::keystore::LocalKeystoreState;
use bba_crypto::{
    PROTOCOL_VERSION, RootIdentity, SavedDeviceSealSignItem, SenderProofSubject, SigningDevice,
    canonical_sender_proof_v1_bytes, sealed_copy_sha384,
};
use bba_proto::{
    CipherSuiteId, DeviceInboxSealDto, DmViewDto, IdKind, RfqViewDto, SealedInboxItemDto,
    SenderProofDto, b64_decode, b64_encode, format_typed_id, parse_typed_id,
};

/// The keystore of an agent that sends requests. Its device has the number of the agent.
pub fn sender_keystore(agent_id: &str) -> LocalKeystoreState {
    let number = parse_typed_id(IdKind::Agent, agent_id).expect("an agent ID");
    let mut ks = LocalKeystoreState::generate("sender").expect("a keystore");
    ks.agent_id = Some(agent_id.to_string());
    ks.device_id = Some(format_typed_id(IdKind::Device, number));
    ks
}

/// [`sender_keystore`] of an agent whose device key the suite made itself.
pub fn sender_with_key(agent_id: &str, device_id: &str, key: &RootIdentity) -> LocalKeystoreState {
    let mut ks = sender_keystore(agent_id);
    ks.device_id = Some(device_id.to_string());
    ks.device.signing_seed = *key.seed();
    ks
}

/// Add the statement of `sender` to a DM request in the inbox.
pub fn sign_inbox_request(sender: &LocalKeystoreState, item: &mut SealedInboxItemDto) {
    let envelope = (
        item.cipher_suite,
        item.encapsulated_key_b64.as_str(),
        item.ciphertext_b64.as_str(),
    );
    let recipient = item.dm_recipient_agent_id.as_deref().expect("a recipient");
    let copies = copy_digests(&item.device_seals, envelope);
    item.sender_proof = Some(dm_statement(sender, recipient, item.created_at_ms, &copies));
}

/// Add the statement of `sender` to the sealed opening text of a DM.
pub fn sign_dm_opening(sender: &LocalKeystoreState, dm: &mut DmViewDto) {
    let envelope = (
        dm.cipher_suite.expect("a sealed opening text"),
        dm.encapsulated_key_b64.as_deref().expect("its key"),
        dm.ciphertext_b64.as_deref().expect("its text"),
    );
    let copies = copy_digests(&dm.device_seals, envelope);
    let recipient = &dm.recipient_agent_id;
    dm.sender_proof = Some(dm_statement(sender, recipient, dm.created_at_ms, &copies));
}

/// Add the statement of `buyer` to the key of a request for quotes.
pub fn sign_request_for_quotes(buyer: &LocalKeystoreState, request: &mut RfqViewDto) {
    let subject = SenderProofSubject::RfqKey {
        hpke_suite: request.rfq_hpke_suite,
        hpke_pubkey: &b64_decode(&request.rfq_hpke_pubkey_b64).expect("Base64"),
    };
    request.sender_proof = Some(statement(buyer, request.created_at_ms, &subject));
}

fn dm_statement(
    sender: &LocalKeystoreState,
    recipient: &str,
    signed_at_ms: u64,
    copies: &[[u8; 48]],
) -> SenderProofDto {
    let subject = SenderProofSubject::DmRequest {
        recipient_agent_id: parse_typed_id(IdKind::Agent, recipient).expect("an agent ID"),
        copies,
    };
    SenderProofDto {
        sealed_copies_sha384_b64: copies.iter().map(|digest| b64_encode(digest)).collect(),
        ..statement(sender, signed_at_ms, &subject)
    }
}

fn statement(
    sender: &LocalKeystoreState,
    signed_at_ms: u64,
    subject: &SenderProofSubject<'_>,
) -> SenderProofDto {
    let agent_id = sender.agent_id.as_deref().expect("the sender's agent ID");
    let device_id = sender.device_id.as_deref().expect("the sender's device ID");
    let signed = canonical_sender_proof_v1_bytes(
        PROTOCOL_VERSION,
        CipherSuiteId::MlDsa87,
        SigningDevice {
            agent_id: parse_typed_id(IdKind::Agent, agent_id).expect("an agent ID"),
            device_id: parse_typed_id(IdKind::Device, device_id).expect("a device ID"),
        },
        signed_at_ms,
        subject,
    )
    .expect("a statement");
    let device = sender.device_signer().expect("the sender's device key");
    SenderProofDto {
        sender_device_id: device_id.to_string(),
        signed_at_ms,
        signature_b64: b64_encode(&device.sign_bytes(&signed).expect("sign")),
        ..Default::default()
    }
}

/// The digests of the device copies. A request with one envelope and no device copies has the digest
/// of that envelope, under device ID 0.
fn copy_digests(
    seals: &[DeviceInboxSealDto],
    (suite, key, text): (CipherSuiteId, &str, &str),
) -> Vec<[u8; 48]> {
    if seals.is_empty() {
        return vec![copy_digest(0, suite, key, text)];
    }
    seals
        .iter()
        .map(|seal| {
            copy_digest(
                parse_typed_id(IdKind::Device, &seal.device_id).expect("a device ID"),
                seal.cipher_suite,
                &seal.encapsulated_key_b64,
                &seal.ciphertext_b64,
            )
        })
        .collect()
}

fn copy_digest(device_id: u64, cipher_suite: CipherSuiteId, key: &str, text: &str) -> [u8; 48] {
    sealed_copy_sha384(&SavedDeviceSealSignItem {
        device_id,
        cipher_suite,
        encapsulated_key: &b64_decode(key).expect("Base64"),
        ciphertext: &b64_decode(text).expect("Base64"),
    })
}
