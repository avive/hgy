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
