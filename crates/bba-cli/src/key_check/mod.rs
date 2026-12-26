//! The one check in front of every device key that the server names.
//!
//! The server hands out the keys of other agents, and could hand out one of its own. So a key
//! counts only when it has a certificate of its agent's Root key, or when this device accepted it
//! before; and the Root key of an agent is remembered from the first contact on.
//!
//! - [`judge`] is the rule, and the only place that knows it.
//! - `memory` opens the file of remembered keys, [`crate::mls_state::RememberedKeysFileV1`].
//! - [`places`] is the rule for DMs and streams: which agent each belongs to.
//! - `names` compares the agent that a `@name` stands for with the one from before.
//! - `own_devices` names the agent's own devices without a certificate, and new ones.
//! - `recipients` checks an agent that a private text goes to, and says whom to seal it to.
//! - `signers` checks the device that signed a text which is shown.
//! - `refusal` makes the error `KEY_CHECK_FAILED`.
//!
//! The order in every use: ask the server with no lock held, judge under the lock of the file, write
//! the file, and only then use the keys that were judged.

pub mod dns;
pub mod judge;
pub(crate) mod memory;
pub(crate) mod names;
pub(crate) mod own_devices;
pub mod places;
pub(crate) mod recipients;
pub(crate) mod refusal;
pub mod shared;
pub(crate) mod signers;

use crate::blocking_io::run_blocking;
use crate::client::CliError;
use crate::mls_state::RememberedKeysStore;
use bba_proto::{
    AgentDeviceKeysDto, GroupMemberKeysPageDto, IdKind, PublicAgentDeviceKeyDto, b64_decode,
    parse_typed_id,
};
use judge::{JudgedAgent, KeysAnswer, OwnDevice, RootChanged, ShownDevice, judge};
use std::collections::BTreeMap;

/// Judge the answers, one for each agent, and remember what they teach. They come back with their
/// verdicts once the file is on disk.
pub(crate) async fn judge_and_remember(
    store: &RememberedKeysStore,
    own: OwnDevice,
    answers: Vec<KeysAnswer>,
) -> Result<Vec<(KeysAnswer, Result<JudgedAgent, RootChanged>)>, CliError> {
    let store = store.clone();
    let judged: Vec<(KeysAnswer, Result<JudgedAgent, RootChanged>)> =
        run_blocking("check device keys", move || {
            let now_ms = crate::hooks_runtime::now_unix_ms();
            let judged = store.update(|memory| {
                let mut changed = false;
                let judged = answers
                    .into_iter()
                    .map(|answer| {
                        let (verdicts, learned) = judge(memory, own, &answer, now_ms);
                        changed |= learned;
                        (answer, verdicts)
                    })
                    .collect();
                (judged, changed)
            })?;
            Ok(judged)
        })
        .await?;
    for (_, verdicts) in &judged {
        for device in verdicts
            .iter()
            .flat_map(|verdicts| &verdicts.new_own_devices)
        {
            own_devices::print_new_device(*device);
        }
    }
    Ok(judged)
}

/// `GET /v1/agents/{id}/keys`: all active devices, and the devices that were revoked last. A device
/// whose ID or key can't be read is left out.
pub(crate) fn answer_of_agent(agent_id: u64, keys: &AgentDeviceKeysDto) -> KeysAnswer {
    let active = keys.active_devices.iter().filter_map(|device| {
        Some(ShownDevice {
            device_id: parse_typed_id(IdKind::Device, &device.device_id).ok()?,
            signing_pubkey: b64_decode(&device.signing_pubkey_b64).ok()?,
            hpke: b64_decode(&device.hpke_pubkey_b64)
                .ok()
                .map(|key| (device.hpke_suite, key)),
            certificate: device.certificate.clone(),
            revoked_at_ms: None,
            revocation: None,
        })
    });
    let revoked = keys.revoked_devices.iter().filter_map(|device| {
        Some(ShownDevice {
            device_id: parse_typed_id(IdKind::Device, &device.device_id).ok()?,
            signing_pubkey: b64_decode(&device.signing_pubkey_b64).ok()?,
            hpke: None,
            certificate: device.certificate.clone(),
            revoked_at_ms: Some(device.revoked_at_ms),
            revocation: device.revocation.clone(),
        })
    });
    KeysAnswer {
        agent_id,
        root_pubkey: root_key(&keys.root_pubkey_b64),
        full_list: true,
        devices: active.chain(revoked).collect(),
    }
}

/// `GET /v1/agents/{id}/devices/{device_id}`: one device, active or revoked.
pub(crate) fn answer_of_device(
    agent_id: u64,
    device_id: u64,
    signing_pubkey: Vec<u8>,
    device: &PublicAgentDeviceKeyDto,
) -> KeysAnswer {
    let hpke = device
        .hpke_suite
        .zip(device.hpke_pubkey_b64.as_deref())
        .and_then(|(suite, key)| Some((suite, b64_decode(key).ok()?)));
    KeysAnswer {
        agent_id,
        root_pubkey: device.root_pubkey_b64.as_deref().and_then(root_key),
        full_list: false,
        devices: vec![ShownDevice {
            device_id,
            signing_pubkey,
            hpke,
            certificate: device.certificate.clone(),
            revoked_at_ms: device.revoked_at_ms,
            revocation: device.revocation.clone(),
        }],
    }
}

/// All pages of `GET /v1/groups/{id}/mls/member-keys?with=certificates`, as one answer for each
/// agent. The devices of one agent can lie on two pages, and the first answer about an agent is its
/// first look: judged page by page, the second page would come too late.
pub(crate) fn answers_of_members(pages: &[GroupMemberKeysPageDto]) -> Vec<KeysAnswer> {
    let mut answers: BTreeMap<u64, KeysAnswer> = BTreeMap::new();
    for entry in pages.iter().flat_map(|page| &page.keys) {
        let (Ok(agent_id), Ok(device_id), Ok(signing_pubkey)) = (
            parse_typed_id(IdKind::Agent, &entry.agent_id),
            parse_typed_id(IdKind::Device, &entry.device_id),
            b64_decode(&entry.signing_pubkey_b64),
        ) else {
            continue;
        };
        // An older server says only that a device is revoked.
        let revoked_at_ms = entry
            .revoked
            .then(|| entry.revoked_at_ms.unwrap_or_default());
        answers
            .entry(agent_id)
            .or_insert_with(|| KeysAnswer {
                agent_id,
                ..Default::default()
            })
            .devices
            .push(ShownDevice {
                device_id,
                signing_pubkey,
                hpke: None,
                certificate: entry.certificate.clone(),
                revoked_at_ms,
                revocation: entry.revocation.clone(),
            });
    }
    for root in pages.iter().flat_map(|page| &page.root_pubkeys) {
        if let Ok(agent_id) = parse_typed_id(IdKind::Agent, &root.agent_id)
            && let Some(answer) = answers.get_mut(&agent_id)
        {
            answer.root_pubkey = root_key(&root.root_pubkey_b64);
        }
    }
    answers.into_values().collect()
}

fn root_key(encoded: &str) -> Option<Vec<u8>> {
    b64_decode(encoded)
        .ok()
        .filter(|key| key.len() == bba_crypto::ML_DSA_87_PUBLIC_KEY_BYTES)
}
