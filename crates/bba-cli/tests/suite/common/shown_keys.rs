//! Agents with real Root keys and device keys, and the server's answers about them, for the suites
//! that drive the key check itself.

#![allow(clippy::expect_used, reason = "test fixture setup")]

use bba_cli::key_check::judge::{
    JudgedAgent, KeysAnswer, LeafVerdict, OwnDevice, RootChanged, ShownDevice, judge,
};
use bba_cli::keystore::LocalKeystoreState;
use bba_cli::mls_state::{
    DeviceState, KeyHash, MlsGroupStore, MlsStateError, RememberedAgent, RememberedDevice,
    RememberedKeysFileV1, RememberedKeysStore,
};
use bba_crypto::{
    DeviceKeyHashes, DeviceKeyMaterial, PROTOCOL_VERSION, RootIdentity,
    canonical_device_revoke_bytes,
};
use bba_proto::{
    AgentDeviceKeysDto, CipherSuiteId, DeviceCertificateViewDto, IdKind, PublicDeviceKeyDto,
    RootRevokeDeviceRequestDto, b64_encode, format_typed_id,
};
use std::collections::BTreeMap;

pub const DAY_MS: u64 = 86_400_000;
const OWN: OwnDevice = OwnDevice {
    agent_id: 1,
    device_id: 1,
};

/// `GET /v1/agents/{id}/keys` for the agent of `ks`, with its one device.
pub fn keys_answer(ks: &LocalKeystoreState) -> AgentDeviceKeysDto {
    let device = ks.device_signer().expect("device key");
    let root = ks.root_identity().expect("Root key");
    AgentDeviceKeysDto {
        agent_id: ks.agent_id.clone().expect("agent_id"),
        root_pubkey_b64: b64_encode(&ks.root_pubkey().expect("Root key")),
        active_devices: vec![PublicDeviceKeyDto {
            device_id: ks.device_id.clone().expect("device_id"),
            signing_pubkey_b64: b64_encode(device.public_key_bytes()),
            hpke_suite: ks.device.hpke_suite,
            hpke_pubkey_b64: b64_encode(&ks.device.hpke_public_key),
            certificate: Some(certificate_by(
                &root,
                device.public_key_bytes(),
                (ks.device.hpke_suite, &ks.device.hpke_public_key),
            )),
        }],
        revoked_devices: Vec::new(),
    }
}

/// The certificate of a device with these public keys, as the server hands it out.
pub fn certificate_by(
    root: &RootIdentity,
    signing_pubkey: &[u8],
    (hpke_suite, hpke_pubkey): (CipherSuiteId, &[u8]),
) -> DeviceCertificateViewDto {
    let keys = DeviceKeyHashes::of_keys(signing_pubkey, hpke_suite, hpke_pubkey);
    DeviceCertificateViewDto {
        protocol_version: PROTOCOL_VERSION,
        signature_suite: CipherSuiteId::MlDsa87,
        signature_b64: b64_encode(&root.certify_device_keys(&keys).expect("certify")),
        hpke_suite: keys.hpke_suite,
        hpke_pubkey_sha384: keys
            .hpke_pubkey_sha384
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect(),
    }
}

pub struct TestAgent {
    pub id: u64,
    pub root: RootIdentity,
}

impl TestAgent {
    pub fn new(id: u64) -> Self {
        Self {
            id,
            root: RootIdentity::generate().expect("Root key"),
        }
    }

    /// The certificate of `device`, as the server hands it out.
    pub fn certify(&self, device: &TestDevice) -> DeviceCertificateViewDto {
        certificate_by(
            &self.root,
            &device.signing_pubkey,
            (device.keys.hpke_suite, &device.keys.hpke_public_key),
        )
    }

    /// The Root key's revocation of the device ID.
    pub fn revoke(&self, device_id: u64, at_ms: u64) -> RootRevokeDeviceRequestDto {
        let signed = canonical_device_revoke_bytes(
            PROTOCOL_VERSION,
            CipherSuiteId::MlDsa87,
            self.id,
            device_id,
            at_ms,
        );
        RootRevokeDeviceRequestDto {
            protocol_version: PROTOCOL_VERSION,
            signature_suite: CipherSuiteId::MlDsa87,
            revoked_at_ms: at_ms,
            root_signature_b64: b64_encode(&self.root.sign_bytes(&signed).expect("sign")),
        }
    }

    /// `GET /v1/agents/{id}/keys`.
    pub fn full_list(&self, devices: Vec<ShownDevice>) -> KeysAnswer {
        KeysAnswer {
            agent_id: self.id,
            root_pubkey: Some(self.root.public_key_bytes().to_vec()),
            full_list: true,
            devices,
        }
    }

    /// This agent's entries among the member keys of a group.
    pub fn in_a_group(&self, devices: Vec<ShownDevice>) -> KeysAnswer {
        let devices = devices
            .into_iter()
            .map(|device| ShownDevice {
                hpke: None,
                ..device
            })
            .collect();
        KeysAnswer {
            full_list: false,
            ..self.full_list(devices)
        }
    }
}

pub struct TestDevice {
    pub keys: DeviceKeyMaterial,
    pub signing_pubkey: Vec<u8>,
}

impl TestDevice {
    pub fn new() -> Self {
        let keys = DeviceKeyMaterial::generate("device", CipherSuiteId::HpkeXwingChaCha20Poly1305)
            .expect("device keys");
        let signing_pubkey = keys
            .signing_identity()
            .expect("signing key")
            .public_key_bytes()
            .to_vec();
        Self {
            keys,
            signing_pubkey,
        }
    }

    /// The device as an active one without a certificate, under this ID.
    pub fn active(&self, device_id: u64) -> ShownDevice {
        ShownDevice {
            device_id,
            signing_pubkey: self.signing_pubkey.clone(),
            hpke: Some((self.keys.hpke_suite, self.keys.hpke_public_key.clone())),
            ..Default::default()
        }
    }

    pub fn certified(&self, device_id: u64, agent: &TestAgent) -> ShownDevice {
        ShownDevice {
            certificate: Some(agent.certify(self)),
            ..self.active(device_id)
        }
    }

    /// The device as a revoked one. Without `revocation` it is the server's word.
    pub fn revoked(
        &self,
        device_id: u64,
        at_ms: u64,
        revocation: Option<RootRevokeDeviceRequestDto>,
    ) -> ShownDevice {
        ShownDevice {
            hpke: None,
            revoked_at_ms: Some(at_ms),
            revocation,
            ..self.active(device_id)
        }
    }
}

/// Write the file of remembered keys of a device that has seen the certificates of these devices of
/// other agents: agent, device and signing key.
pub fn write_met_devices(
    store: &RememberedKeysStore,
    met: &[(u64, u64, &[u8])],
) -> Result<(), MlsStateError> {
    let mut file = store.empty_file();
    for (agent_id, device_id, signing_pubkey) in met {
        let device = RememberedDevice {
            signing_sha384: Some(KeyHash::of(signing_pubkey)),
            hpke_sha384: None,
            state: DeviceState::Certified,
        };
        let agent = file.agents.entry(*agent_id).or_insert(RememberedAgent {
            identity_hash: None,
            seen_here: true,
            code_shown: false,
            since_day: 20_000,
            seen_day: 20_000,
            list_read_at_ms: None,
            devices: BTreeMap::new(),
            confirmed: None,
            learned_from: None,
            root_conflict_from_shared: None,
        });
        agent.devices.insert(*device_id, device);
    }
    store.write(&file, &store.lock()?)
}

/// The memory of one device that has met nobody yet.
pub struct Memory {
    pub file: RememberedKeysFileV1,
    now_ms: u64,
}

impl Memory {
    pub fn new() -> Self {
        let store = MlsGroupStore::new(
            std::path::Path::new("mls-state.enc"),
            &format_typed_id(IdKind::Agent, OWN.agent_id),
            &format_typed_id(IdKind::Device, OWN.device_id),
            "https://hyperground.net",
            [7; 32],
        )
        .expect("group store");
        Self {
            file: store.remembered_keys().empty_file(),
            now_ms: 20_000 * DAY_MS,
        }
    }

    /// Judge the answer a day after the one before.
    pub fn see(&mut self, answer: &KeysAnswer) -> Result<JudgedAgent, RootChanged> {
        self.now_ms += DAY_MS;
        judge(&mut self.file, OWN, answer, self.now_ms).0
    }

    /// The verdict on one device of the answer.
    pub fn verdict(&mut self, answer: &KeysAnswer, device_id: u64) -> LeafVerdict {
        self.see(answer).expect("the Root key is the same").devices[&device_id]
    }
}
