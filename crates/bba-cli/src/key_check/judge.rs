//! The rule: which device keys of an agent this device accepts.
//!
//! [`judge`] compares one answer of the server with what this device remembers, and changes the
//! memory. A device key is accepted when it has a valid certificate of the agent's Root key, now or
//! at an earlier look.
//!
//! Three rules keep a revocation in force:
//!
//! - The keys of an entry never change, also not with a valid certificate.
//! - A key belongs to the first device ID under which this device met it. Under another ID of the
//!   same agent it is refused. The Root key signs the ID of a revoked device and never its key, so
//!   otherwise the server could show a true revocation with the key of another device.
//! - All of this counts within one agent only. A certificate names no agent, so an agent could
//!   certify the public key of somebody else's device and then revoke it.

use crate::mls_state::{
    ConfirmedHow, ConfirmedKey, DeviceState, KeyHash, LeftOutReason, RememberedAgent,
    RememberedDevice, RememberedKeysFileV1,
};
use bba_crypto::{
    DeviceKeyHashes, canonical_device_revoke_bytes, verify_device_certificate, verify_ml_dsa_87,
};
use bba_proto::{CipherSuiteId, DeviceCertificateViewDto, RootRevokeDeviceRequestDto, b64_decode};
use std::collections::{BTreeMap, BTreeSet};

/// The most agents that are remembered.
pub const MAX_REMEMBERED_AGENTS: usize = 10_000;
/// The most devices that are remembered of one agent.
pub const MAX_REMEMBERED_DEVICES: usize = 48;

pub(super) const DAY_MS: u64 = 86_400_000;

/// The agent and the device whose memory this is.
#[derive(Debug, Clone, Copy)]
pub struct OwnDevice {
    pub agent_id: u64,
    pub device_id: u64,
}

/// What one or more answers of the server say about one agent's devices.
#[derive(Debug, Clone, Default)]
pub struct KeysAnswer {
    pub agent_id: u64,
    /// `None` when the answer names no Root key: for a deleted account.
    pub root_pubkey: Option<Vec<u8>>,
    /// The answer lists all active devices of the agent.
    pub full_list: bool,
    pub devices: Vec<ShownDevice>,
}

#[derive(Debug, Clone, Default)]
pub struct ShownDevice {
    pub device_id: u64,
    pub signing_pubkey: Vec<u8>,
    /// Only for an active device, and never in a group's member keys.
    pub hpke: Option<(CipherSuiteId, Vec<u8>)>,
    pub certificate: Option<DeviceCertificateViewDto>,
    /// The server's time. `None` for an active device.
    pub revoked_at_ms: Option<u64>,
    pub revocation: Option<RootRevokeDeviceRequestDto>,
}

/// How an accepted device was accepted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AcceptedAs {
    /// It is this device itself: its keys come from its keystore.
    Own,
    Certified,
}

/// What this device makes of one device key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LeafVerdict {
    Accepted(AcceptedAs),
    Refused(LeftOutReason),
    Revoked {
        at_ms: u64,
        /// The Root key signed the revocation. Otherwise it is the server's word.
        signed: bool,
        /// A text that the device signed before `at_ms` counts.
        counts_before: bool,
    },
    /// The server shows another Root key for the agent than the remembered one.
    RootChanged(RootChanged),
}

impl LeafVerdict {
    /// The key is the one that this device remembers for the device: accepted, or revoked.
    #[must_use]
    pub const fn counts(&self) -> bool {
        matches!(self, Self::Accepted(_) | Self::Revoked { .. })
    }
}

/// The verdicts on the devices of one answer, by device ID. This device's own isn't among them: its
/// keys come from its keystore.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JudgedAgent {
    /// The agent's Root key has been confirmed out of band.
    pub confirmed: bool,
    pub devices: BTreeMap<u64, LeafVerdict>,
    /// The accepted devices whose HPKE key in this answer is the remembered one. A device that was
    /// met only in a group's member list isn't among them.
    pub seal_to: BTreeSet<u64>,
    /// Certified devices of this device's own agent that its last full list didn't have.
    pub new_own_devices: Vec<u64>,
}

/// The server shows another Root key than the one that this device remembers. Nothing of the
/// answer is remembered.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RootChanged {
    pub agent_id: u64,
    /// Since when the other one is remembered, in days from 1 January 1970. `None` for this
    /// device's own agent, whose Root key is in the keystore.
    pub since_day: Option<u32>,
}

/// The day of a time, counted from 1 January 1970, UTC.
#[must_use]
pub fn day_of(now_ms: u64) -> u32 {
    u32::try_from(now_ms / DAY_MS).unwrap_or(u32::MAX)
}

/// Judge `answer`, and remember what it teaches. The flag says whether the memory changed.
pub fn judge(
    memory: &mut RememberedKeysFileV1,
    own: OwnDevice,
    answer: &KeysAnswer,
    now_ms: u64,
) -> (Result<JudgedAgent, RootChanged>, bool) {
    let is_own = answer.agent_id == own.agent_id;
    let own_root = memory.own.root_pubkey.as_deref().filter(|_| is_own);
    let remembered = memory.agents.get(&answer.agent_id);
    let identity = |root: &[u8]| KeyHash::of_identity(answer.agent_id, root);
    let shown = answer.root_pubkey.as_deref().map(identity);
    let expected = own_root
        .map(identity)
        .or_else(|| remembered.and_then(|agent| agent.identity_hash));
    if let (Some(expected), Some(shown)) = (expected, shown)
        && expected != shown
    {
        let since_day = remembered
            .filter(|_| own_root.is_none())
            .map(|agent| agent.since_day);
        return (
            Err(RootChanged {
                agent_id: answer.agent_id,
                since_day,
            }),
            false,
        );
    }

    let today = day_of(now_ms);
    let mut agent = remembered.cloned().unwrap_or_else(|| met_on(today));
    if is_own {
        // Honor verified own-device revocations retained in `memory.shared.own_revocations` even
        // when `own.agent_id` could not be admitted into `memory.agents` at the agent cap.
        for (&dev_id, rev) in &memory.shared.own_revocations {
            let _ = mark_own_device_revoked(&mut agent, dev_id, rev.revoked_at_ms);
        }
    }
    agent.identity_hash = agent.identity_hash.or(shown);
    agent.seen_here |= shown.is_some();
    let mut look = Look {
        agent_id: answer.agent_id,
        root: own_root.or(answer.root_pubkey.as_deref()),
        now_ms,
        agent: &mut agent,
        revoked_here: Vec::new(),
    };
    let others = || {
        answer
            .devices
            .iter()
            .filter(|device| !(is_own && device.device_id == own.device_id))
    };
    let mut devices = BTreeMap::new();
    for device in others() {
        if let Some(revoked_at_ms) = device.revoked_at_ms {
            devices.insert(device.device_id, look.revoked(device, revoked_at_ms));
        }
    }
    for device in others().filter(|device| device.revoked_at_ms.is_none()) {
        // A device that the answer shows as revoked and as active is revoked.
        devices
            .entry(device.device_id)
            .or_insert_with(|| look.active(device));
    }

    let seal_to = others()
        .filter(|device| {
            let remembered = agent.devices.get(&device.device_id);
            let shown = device.hpke.as_ref().map(|(_, key)| KeyHash::of(key));
            matches!(
                devices.get(&device.device_id),
                Some(LeafVerdict::Accepted(_))
            ) && shown.is_some()
                && remembered.and_then(|entry| entry.hpke_sha384) == shown
        })
        .map(|device| device.device_id)
        .collect();

    let new_own_devices = devices
        .iter()
        .filter(|(id, verdict)| {
            is_own
                && **verdict == LeafVerdict::Accepted(AcceptedAs::Certified)
                && remembered.is_some_and(|agent| {
                    agent.list_read_at_ms.is_some() && !agent.devices.contains_key(id)
                })
        })
        .map(|(id, _)| *id)
        .collect();

    if answer.full_list {
        agent.list_read_at_ms = Some(now_ms);
    }
    agent.seen_day = today;
    limit_devices(&mut agent);
    // The leaves of a deleted account name no Root key.
    let teaches = agent.identity_hash.is_some() || !agent.devices.is_empty();
    let mut changed = teaches && remembered != Some(&agent);
    let confirmed = agent.confirmed.is_some();
    if changed {
        let admit = memory.agents.contains_key(&answer.agent_id)
            || memory.agents.len() < MAX_REMEMBERED_AGENTS
            || evict_one_unprotected_agent(memory, own, Some(answer.agent_id));
        if admit {
            memory.agents.insert(answer.agent_id, agent);
            limit_agents(memory, own, answer.agent_id);
        } else {
            changed = false;
        }
    }
    let judged = JudgedAgent {
        confirmed,
        devices,
        seal_to,
        new_own_devices,
    };
    (Ok(judged), changed)
}

/// The verdict that this device remembers for a device, without an answer of the server. It is about
/// the keys of the entry: a caller compares them with the key that it has.
#[must_use]
pub fn remembered_verdict(device: &RememberedDevice) -> LeafVerdict {
    match device.state {
        DeviceState::Certified => LeafVerdict::Accepted(AcceptedAs::Certified),
        DeviceState::Refused { reason, .. } => LeafVerdict::Refused(reason),
        DeviceState::Revoked {
            signed_at_ms,
            was_accepted,
        } => LeafVerdict::Revoked {
            at_ms: signed_at_ms,
            signed: true,
            counts_before: was_accepted,
        },
    }
}

/// Mark an agent's Root key as confirmed out of band, and set `seen_here`. From this point on the
/// agent is never forgotten above [`MAX_REMEMBERED_AGENTS`].
pub fn confirm_agent(
    memory: &mut RememberedKeysFileV1,
    own: OwnDevice,
    agent_id: u64,
    identity_hash: KeyHash,
    how: ConfirmedHow,
    now_ms: u64,
) -> bool {
    let today = day_of(now_ms);
    let before = memory.agents.get(&agent_id).cloned();
    let mut agent = before.clone().unwrap_or_else(|| met_on(today));
    agent.identity_hash = Some(identity_hash);
    agent.seen_here = true;
    agent.seen_day = today;
    let keep_day = agent
        .confirmed
        .as_ref()
        .filter(|existing| existing.how == how)
        .map(|existing| existing.day);
    agent.confirmed = Some(ConfirmedKey {
        how,
        day: keep_day.unwrap_or(today),
    });
    limit_devices(&mut agent);
    let changed = before.as_ref() != Some(&agent);
    if changed {
        memory.agents.insert(agent_id, agent);
        limit_agents(memory, own, agent_id);
    }
    changed
}

fn met_on(today: u32) -> RememberedAgent {
    RememberedAgent {
        identity_hash: None,
        seen_here: false,
        code_shown: false,
        since_day: today,
        seen_day: today,
        list_read_at_ms: None,
        devices: BTreeMap::new(),
        confirmed: None,
        learned_from: None,
        root_conflict_from_shared: None,
    }
}

/// What a certificate says about the keys of a shown device.
enum Certificate {
    /// There is none, or the answer names no Root key to check it with.
    None,
    /// It is the Root key's signature over the device's keys. The HPKE key has this hash.
    Valid(KeyHash),
    Invalid,
}

/// One answer about one agent, while it is judged.
struct Look<'a> {
    agent_id: u64,
    root: Option<&'a [u8]>,
    now_ms: u64,
    agent: &'a mut RememberedAgent,
    /// The signing keys that this answer shows as revoked.
    revoked_here: Vec<KeyHash>,
}

impl Look<'_> {
    fn revoked(&mut self, device: &ShownDevice, revoked_at_ms: u64) -> LeafVerdict {
        let signing = KeyHash::of(&device.signing_pubkey);
        self.revoked_here.push(signing);
        let entry = self.agent.devices.get(&device.device_id);
        let own_key = entry.and_then(|entry| entry.signing_sha384);
        let state = entry.map(|entry| entry.state);
        let was_accepted = matches!(
            state,
            Some(
                DeviceState::Certified
                    | DeviceState::Revoked {
                        was_accepted: true,
                        ..
                    }
            )
        );
        let signed_at_ms = match state {
            Some(DeviceState::Revoked { signed_at_ms, .. }) => Some(signed_at_ms),
            _ => self.signed_revocation(device),
        };
        let other_key = match self.other_device_with(device.device_id, signing) {
            Some((holder, _)) => Some(LeftOutReason::KeyOfDevice(holder)),
            None => own_key
                .is_some_and(|own_key| own_key != signing)
                .then_some(LeftOutReason::OtherKey),
        };
        // A certificate stays valid after the revocation. So it also counts for a device that this
        // one meets only now, or that it had refused before.
        let certified = if was_accepted || other_key.is_some() {
            None
        } else {
            match self.certificate(device) {
                Certificate::Valid(hpke) => Some(hpke),
                Certificate::Invalid | Certificate::None => None,
            }
        };
        let was_accepted = was_accepted || certified.is_some();
        if let Some(signed_at_ms) = signed_at_ms {
            let state = DeviceState::Revoked {
                signed_at_ms,
                was_accepted,
            };
            let entry = self
                .agent
                .devices
                .entry(device.device_id)
                .or_insert(RememberedDevice {
                    signing_sha384: None,
                    hpke_sha384: None,
                    state,
                });
            if other_key.is_none() {
                entry.signing_sha384 = Some(signing);
            }
            entry.hpke_sha384 = entry.hpke_sha384.or(certified);
            entry.state = state;
        }
        if let Some(reason) = other_key {
            return LeafVerdict::Refused(reason);
        }
        LeafVerdict::Revoked {
            at_ms: signed_at_ms.unwrap_or(revoked_at_ms),
            signed: signed_at_ms.is_some(),
            counts_before: was_accepted,
        }
    }

    fn active(&mut self, device: &ShownDevice) -> LeafVerdict {
        let signing = KeyHash::of(&device.signing_pubkey);
        let hpke = device.hpke.as_ref().map(|(_, key)| KeyHash::of(key));
        match self.agent.devices.get(&device.device_id) {
            Some(entry) if matches!(entry.state, DeviceState::Revoked { .. }) => {
                return LeafVerdict::Refused(LeftOutReason::Revoked);
            }
            Some(entry) if entry.state == DeviceState::Certified => {
                let is_same = entry.signing_sha384 == Some(signing)
                    && hpke.is_none_or(|shown| entry.hpke_sha384 == Some(shown));
                return if is_same {
                    LeafVerdict::Accepted(AcceptedAs::Certified)
                } else {
                    LeafVerdict::Refused(LeftOutReason::OtherKey)
                };
            }
            _ => {}
        }
        let (entry, verdict) = match self.certified_now(device, signing, hpke) {
            Ok(certified) => (
                RememberedDevice {
                    signing_sha384: Some(signing),
                    hpke_sha384: Some(certified),
                    state: DeviceState::Certified,
                },
                LeafVerdict::Accepted(AcceptedAs::Certified),
            ),
            Err(reason) => (
                RememberedDevice {
                    signing_sha384: None,
                    hpke_sha384: None,
                    state: DeviceState::Refused {
                        reason,
                        asked_at_ms: self.now_ms,
                    },
                },
                LeafVerdict::Refused(reason),
            ),
        };
        self.agent.devices.insert(device.device_id, entry);
        verdict
    }

    /// The hash of the HPKE key of a device that this device never accepted, when its certificate
    /// counts now.
    fn certified_now(
        &self,
        device: &ShownDevice,
        signing: KeyHash,
        hpke: Option<KeyHash>,
    ) -> Result<KeyHash, LeftOutReason> {
        // The server gives an active key back as the same device, so no honest device has one key
        // under two IDs. A second ID that were accepted here would stay accepted after the Root key
        // revoked the first one.
        match self.other_device_with(device.device_id, signing) {
            Some((_, DeviceState::Revoked { .. })) => return Err(LeftOutReason::Revoked),
            Some((holder, _)) => return Err(LeftOutReason::KeyOfDevice(holder)),
            None => {}
        }
        if self.revoked_here.contains(&signing) || hpke.is_some_and(|key| self.is_revoked_hpke(key))
        {
            return Err(LeftOutReason::Revoked);
        }
        match self.certificate(device) {
            Certificate::Valid(certified) => Ok(certified),
            Certificate::Invalid => Err(LeftOutReason::BadCertificate),
            Certificate::None => Err(LeftOutReason::NoCertificate),
        }
    }

    /// Another device of this agent that has this signing key, with its state.
    fn other_device_with(&self, device_id: u64, signing: KeyHash) -> Option<(u64, DeviceState)> {
        self.agent
            .devices
            .iter()
            .find(|(id, entry)| **id != device_id && entry.signing_sha384 == Some(signing))
            .map(|(id, entry)| (*id, entry.state))
    }

    fn is_revoked_hpke(&self, hpke: KeyHash) -> bool {
        self.agent.devices.values().any(|entry| {
            matches!(entry.state, DeviceState::Revoked { .. }) && entry.hpke_sha384 == Some(hpke)
        })
    }

    fn certificate(&self, device: &ShownDevice) -> Certificate {
        let (Some(root), Some(shown)) = (self.root, device.certificate.as_ref()) else {
            return Certificate::None;
        };
        // A revoked device and a member's key come without the HPKE key. Its hash is then the one
        // that the certificate names, and the signature covers it.
        let (hpke_suite, hpke_hash) = match &device.hpke {
            Some((suite, key)) => (*suite, Some(KeyHash::of(key))),
            None => (shown.hpke_suite, parse_hash(&shown.hpke_pubkey_sha384)),
        };
        let (Some(hpke_hash), Ok(signature)) = (hpke_hash, b64_decode(&shown.signature_b64)) else {
            return Certificate::Invalid;
        };
        let keys = DeviceKeyHashes {
            signing_pubkey_sha384: KeyHash::of(&device.signing_pubkey).0,
            hpke_suite,
            hpke_pubkey_sha384: hpke_hash.0,
        };
        match verify_device_certificate(
            root,
            &keys,
            shown.protocol_version,
            shown.signature_suite,
            &signature,
        ) {
            Ok(()) => Certificate::Valid(hpke_hash),
            Err(_) => Certificate::Invalid,
        }
    }

    /// The time in the revocation that the Root key signed. `None` without a valid signature: then
    /// the revocation is the server's word, and isn't remembered.
    fn signed_revocation(&self, device: &ShownDevice) -> Option<u64> {
        let root = self.root?;
        let shown = device.revocation.as_ref()?;
        if shown.protocol_version != bba_crypto::PROTOCOL_VERSION
            || shown.signature_suite != CipherSuiteId::MlDsa87
        {
            return None;
        }
        let signature = b64_decode(&shown.root_signature_b64).ok()?;
        let signed = canonical_device_revoke_bytes(
            shown.protocol_version,
            shown.signature_suite,
            self.agent_id,
            device.device_id,
            shown.revoked_at_ms,
        );
        verify_ml_dsa_87(root, &signed, &signature).ok()?;
        Some(shown.revoked_at_ms)
    }
}

/// The SHA-384 that a certificate names, in lowercase hex.
fn parse_hash(hex: &str) -> Option<KeyHash> {
    crate::cmd_item::staging::hex_decode_exact::<48>(hex, "hpke_pubkey_sha384")
        .ok()
        .map(KeyHash)
}

/// Mark `dev_id` on `own_agent` as Root-signed `DeviceState::Revoked`, preserving any known key
/// hashes and `was_accepted = true`. Returns `(entry_changed, newly_revoked)`.
pub(crate) fn mark_own_device_revoked(
    own_agent: &mut RememberedAgent,
    dev_id: u64,
    revoked_at_ms: u64,
) -> (bool, bool) {
    match own_agent.devices.get_mut(&dev_id) {
        Some(existing) => match existing.state {
            DeviceState::Revoked {
                signed_at_ms,
                was_accepted,
            } => {
                if revoked_at_ms < signed_at_ms {
                    existing.state = DeviceState::Revoked {
                        signed_at_ms: revoked_at_ms,
                        was_accepted,
                    };
                    (true, false)
                } else {
                    (false, false)
                }
            }
            DeviceState::Certified => {
                existing.state = DeviceState::Revoked {
                    signed_at_ms: revoked_at_ms,
                    was_accepted: true,
                };
                (true, true)
            }
            DeviceState::Refused { .. } => {
                existing.state = DeviceState::Revoked {
                    signed_at_ms: revoked_at_ms,
                    was_accepted: false,
                };
                (true, true)
            }
        },
        None => {
            own_agent.devices.insert(
                dev_id,
                RememberedDevice {
                    signing_sha384: None,
                    hpke_sha384: None,
                    state: DeviceState::Revoked {
                        signed_at_ms: revoked_at_ms,
                        was_accepted: false,
                    },
                },
            );
            (true, true)
        }
    }
}

/// Forget devices of one agent above the limit. Refused ones go first. Then certified ones, whose
/// certificate the next answer shows again, and revoked ones last.
pub(crate) fn limit_devices(agent: &mut RememberedAgent) {
    while agent.devices.len() > MAX_REMEMBERED_DEVICES {
        let oldest = agent
            .devices
            .iter()
            .min_by_key(|(id, device)| {
                let rank = match device.state {
                    DeviceState::Refused { .. } => 0,
                    DeviceState::Certified => 1,
                    DeviceState::Revoked { .. } => 2,
                };
                (rank, **id)
            })
            .map(|(id, _)| *id);
        let Some(oldest) = oldest else { return };
        agent.devices.remove(&oldest);
    }
}

/// Forget agents above the limit, the longest unseen first. A forgotten agent is a first contact
/// again. The agent of a DM or a stream, one with a remembered name, or a confirmed agent is never
/// forgotten.
pub(crate) fn limit_agents(memory: &mut RememberedKeysFileV1, own: OwnDevice, just_judged: u64) {
    while memory.agents.len() > MAX_REMEMBERED_AGENTS {
        if !evict_one_unprotected_agent(memory, own, Some(just_judged)) {
            return;
        }
    }
}

/// Evict the single longest-unseen unprotected agent from `memory.agents`. Returns `false` when
/// every entry is protected (`own`, `keep_agent`, confirmed, DM/stream peer, or named).
pub(crate) fn evict_one_unprotected_agent(
    memory: &mut RememberedKeysFileV1,
    own: OwnDevice,
    keep_agent: Option<u64>,
) -> bool {
    let longest_unseen = memory
        .agents
        .iter()
        .filter(|(id, agent)| {
            **id != own.agent_id && Some(**id) != keep_agent && agent.confirmed.is_none()
        })
        .filter(|(id, _)| !super::places::keeps(memory, **id))
        .filter(|(id, _)| !super::names::keeps(memory, **id))
        .min_by_key(|(id, agent)| (agent.seen_day, **id))
        .map(|(id, _)| *id);
    let Some(longest_unseen) = longest_unseen else {
        return false;
    };
    memory.agents.remove(&longest_unseen);
    true
}
