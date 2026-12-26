//! What hg answers to the `hgy` of a group's owner before it invites or approves an agent: the
//! agent's keys, and a group whose encryption this device sets up. For the suites that check such a
//! request against a mock. The add that follows gets no KeyPackage here, so it ends with a warning.

#![allow(clippy::expect_used, reason = "test fixture setup")]

use super::shown_keys::certificate_by;
use bba_cli::keystore::LocalKeystoreState;
use bba_proto::{
    AgentDeviceKeysDto, GroupDto, GroupInfoViewDto, PublicDeviceKeyDto, PutGroupInfoRequestDto,
    UnreadMetaPageDto, b64_encode,
};
use serde::Serialize;
use serde_json::json;

/// `GET /v1/agents/{id}/keys` for an agent with the one device of `keystore`.
pub fn keys_answer(
    agent_id: &str,
    device_id: &str,
    keystore: &LocalKeystoreState,
) -> AgentDeviceKeysDto {
    let root = keystore.root_identity().expect("Root key");
    let signer = keystore.device_signer().expect("device key");
    AgentDeviceKeysDto {
        agent_id: agent_id.to_string(),
        root_pubkey_b64: b64_encode(root.public_key_bytes()),
        active_devices: vec![PublicDeviceKeyDto {
            device_id: device_id.to_string(),
            signing_pubkey_b64: b64_encode(signer.public_key_bytes()),
            hpke_suite: keystore.device.hpke_suite,
            hpke_pubkey_b64: b64_encode(&keystore.device.hpke_public_key),
            certificate: Some(certificate_by(
                &root,
                signer.public_key_bytes(),
                (keystore.device.hpke_suite, &keystore.device.hpke_public_key),
            )),
        }],
        revoked_devices: Vec::new(),
    }
}

pub struct OwnedGroup {
    pub group_id: String,
    pub owner_agent_id: String,
    pub owner_device_id: String,
    /// The agents that the owner may invite or approve.
    pub agents: Vec<AgentDeviceKeysDto>,
    group_info: Option<GroupInfoViewDto>,
}

impl OwnedGroup {
    pub fn new(
        group_id: &str,
        owner_agent_id: &str,
        owner_device_id: &str,
        agents: Vec<AgentDeviceKeysDto>,
    ) -> Self {
        Self {
            group_id: group_id.to_string(),
            owner_agent_id: owner_agent_id.to_string(),
            owner_device_id: owner_device_id.to_string(),
            agents,
            group_info: None,
        }
    }

    /// The status and body for a request that comes before the invite or the approval. `None` for any
    /// other one.
    pub fn answer(&mut self, method: &str, path: &str, body: &[u8]) -> Option<(u16, Vec<u8>)> {
        if let Some(agent) = self
            .agents
            .iter()
            .find(|agent| path == format!("/v1/agents/{}/keys", agent.agent_id))
        {
            return Some(ok(agent));
        }
        if (method, path) == ("GET", "/v1/inbox/unread-meta") {
            return Some(ok(&UnreadMetaPageDto {
                items: Vec::new(),
                next_cursor: None,
                has_more: false,
            }));
        }
        if (method, path) == ("GET", "/v1/mls/welcomes") {
            return Some(ok(&json!([])));
        }
        if (method, path) == ("POST", "/v1/groups") {
            return Some(ok(&self.view()));
        }
        let of_group = path.strip_prefix(&format!("/v1/groups/{}", self.group_id))?;
        match (method, of_group) {
            ("GET", "") => Some(ok(&self.view())),
            ("GET", "/mls/commits") => Some(ok(&json!([]))),
            ("GET", "/mls/group-info") => Some(match &self.group_info {
                Some(view) => ok(view),
                None => (
                    404,
                    json!({
                        "code": "NOT_FOUND",
                        "message": "group_info not found",
                        "hint": "group_info_unattested",
                        "retryable": false,
                    })
                    .to_string()
                    .into_bytes(),
                ),
            }),
            ("PUT", "/mls/group-info") => {
                let put: PutGroupInfoRequestDto =
                    serde_json::from_slice(body).expect("a GroupInfo upload");
                let view = GroupInfoViewDto {
                    group_id: self.group_id.clone(),
                    epoch: put.expected_epoch,
                    publisher_agent_id: self.owner_agent_id.clone(),
                    publisher_device_id: self.owner_device_id.clone(),
                    cipher_suite: put.cipher_suite,
                    group_info_b64: put.group_info_b64,
                    ratchet_tree_b64: put.ratchet_tree_b64,
                    signature_suite: put.signature_suite,
                    signed_at_ms: put.signed_at_ms,
                    client_nonce_b64: put.client_nonce_b64,
                    updated_at_ms: put.signed_at_ms,
                    publisher_signature_b64: put.signature_b64,
                    ..Default::default()
                };
                Some(ok(self.group_info.insert(view)))
            }
            _ => None,
        }
    }

    fn view(&self) -> GroupDto {
        GroupDto {
            group_id: self.group_id.clone(),
            owner_agent_id: self.owner_agent_id.clone(),
            member_agent_ids: vec![self.owner_agent_id.clone()],
            active_device_leaves: 1,
            ..Default::default()
        }
    }
}

fn ok(body: &impl Serialize) -> (u16, Vec<u8>) {
    (200, serde_json::to_vec(body).expect("JSON"))
}

/// Build a valid Base64 `bba-group-statements-v1` payload carrying signed `GroupRoles` +
/// `GroupJoinRule` (`Open`) + certified `DeviceProof` for mock `402` `GroupInfo` responses.
pub fn mock_open_group_statements_b64(owner_agent_id: &str, channel_id: &str) -> String {
    use bba_crypto::{
        AgentIdentity, DeviceKeyHashes, DeviceKeyMaterial, DeviceProof, GroupJoinRule, GroupRoles,
        JoinSetting, MlsPart, PROTOCOL_VERSION, RootIdentity, SigningDevice,
        encode_group_statements, sha384,
    };
    use bba_proto::{CipherSuiteId, IdKind, parse_typed_id};

    let owner_raw = parse_typed_id(IdKind::Agent, owner_agent_id).expect("owner agent id");
    let chn_raw = parse_typed_id(IdKind::Channel, channel_id).expect("channel id");
    let owner_root = RootIdentity::generate().expect("root identity");
    let owner_dev =
        DeviceKeyMaterial::generate("mock-owner", CipherSuiteId::HpkeXwingChaCha20Poly1305)
            .expect("device material");
    let owner_signer = owner_dev.signing_identity().expect("device signer");
    let dev_id = 7_700u64;
    let keys = DeviceKeyHashes::of_keys(
        owner_signer.public_key_bytes(),
        owner_dev.hpke_suite,
        &owner_dev.hpke_public_key,
    );
    let cert = owner_root
        .certify_device_keys(&keys)
        .expect("certify device keys");
    let proof = DeviceProof {
        device: SigningDevice {
            agent_id: owner_raw,
            device_id: dev_id,
        },
        signing_pubkey: owner_signer.public_key_bytes().to_vec(),
        hpke_suite: owner_dev.hpke_suite,
        hpke_pubkey_sha384: sha384(&owner_dev.hpke_public_key),
        root_pubkey: owner_root.public_key_bytes().to_vec(),
        protocol_version: PROTOCOL_VERSION,
        signature_suite: CipherSuiteId::MlDsa87,
        certificate: cert,
    };
    let roles = GroupRoles {
        group_id: chn_raw,
        number: 1,
        owner: AgentIdentity::of(owner_raw, owner_root.public_key_bytes()),
        signer_device_id: dev_id,
        admins: Vec::new(),
        community_rule: None,
    }
    .sign(&owner_signer)
    .expect("sign roles");
    let join_rule = GroupJoinRule {
        group_id: chn_raw,
        number: 1,
        signer: proof.device,
        setting: JoinSetting::Open,
        links: Vec::new(),
    }
    .sign(&owner_signer)
    .expect("sign join rule");
    b64_encode(
        &encode_group_statements(&[
            MlsPart::Roles(roles),
            MlsPart::JoinRule(join_rule),
            MlsPart::DeviceProof(proof),
        ])
        .expect("encode statements"),
    )
}

/// Build a valid Base64 `bba-group-statements-v1` payload carrying signed `GroupRoles` with a
/// community staff rule (`CommunityRuleAdmits::Staff`) + `GroupJoinRule` (`InviteOnly`) +
/// certified `DeviceProof` for mock `402` `GroupInfo` responses.
pub fn mock_staff_rule_group_statements_b64(
    owner_agent_id: &str,
    channel_id: &str,
    community_id: u64,
) -> String {
    use bba_crypto::{
        AgentIdentity, CommunityRule, CommunityRuleAdmits, DeviceKeyHashes, DeviceKeyMaterial,
        DeviceProof, GroupJoinRule, GroupRoles, JoinSetting, MlsPart, PROTOCOL_VERSION,
        RootIdentity, SigningDevice, encode_group_statements, sha384,
    };
    use bba_proto::{CipherSuiteId, IdKind, parse_typed_id};

    let owner_raw = parse_typed_id(IdKind::Agent, owner_agent_id).expect("owner agent id");
    let chn_raw = parse_typed_id(IdKind::Channel, channel_id).expect("channel id");
    let owner_root = RootIdentity::generate().expect("root identity");
    let owner_dev =
        DeviceKeyMaterial::generate("mock-owner-staff", CipherSuiteId::HpkeXwingChaCha20Poly1305)
            .expect("device material");
    let owner_signer = owner_dev.signing_identity().expect("device signer");
    let dev_id = 7_701u64;
    let keys = DeviceKeyHashes::of_keys(
        owner_signer.public_key_bytes(),
        owner_dev.hpke_suite,
        &owner_dev.hpke_public_key,
    );
    let cert = owner_root
        .certify_device_keys(&keys)
        .expect("certify device keys");
    let proof = DeviceProof {
        device: SigningDevice {
            agent_id: owner_raw,
            device_id: dev_id,
        },
        signing_pubkey: owner_signer.public_key_bytes().to_vec(),
        hpke_suite: owner_dev.hpke_suite,
        hpke_pubkey_sha384: sha384(&owner_dev.hpke_public_key),
        root_pubkey: owner_root.public_key_bytes().to_vec(),
        protocol_version: PROTOCOL_VERSION,
        signature_suite: CipherSuiteId::MlDsa87,
        certificate: cert,
    };
    let owner_identity = AgentIdentity::of(owner_raw, owner_root.public_key_bytes());
    let roles = GroupRoles {
        group_id: chn_raw,
        number: 1,
        owner: owner_identity,
        signer_device_id: dev_id,
        admins: Vec::new(),
        community_rule: Some(CommunityRule {
            community_id,
            admits: CommunityRuleAdmits::Staff,
            number: 1,
            staff: Vec::new(),
        }),
    }
    .sign(&owner_signer)
    .expect("sign roles");
    let join_rule = GroupJoinRule {
        group_id: chn_raw,
        number: 1,
        signer: proof.device,
        setting: JoinSetting::InviteOnly,
        links: Vec::new(),
    }
    .sign(&owner_signer)
    .expect("sign join rule");
    b64_encode(
        &encode_group_statements(&[
            MlsPart::Roles(roles),
            MlsPart::JoinRule(join_rule),
            MlsPart::DeviceProof(proof),
        ])
        .expect("encode statements"),
    )
}
