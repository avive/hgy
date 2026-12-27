//! Who wrote a private message, and whether this device accepts the device that wrote it.
//!
//! MLS proves which leaf of a group wrote a message. Whose leaf that is rests on the certificate of the
//! device. So every text of a group, a DM or a followers-only stream is shown with what this device
//! makes of its sender's device. A text of a device that isn't accepted is still shown, and marked.
//!
//! The verdicts come from the file of remembered keys and from the answers that the command already
//! has. Only a read of a group asks the server, once, about members that this device has no answer
//! for ([`MlsSession::check_senders`]). Otherwise a lost file would leave them unchecked for good.

use crate::blocking_io::run_blocking;
use crate::client::CliError;
use crate::ctx::Ctx;
use crate::key_check::judge::LeafVerdict;
use crate::mls_payload_codec::RenderedMlsPayloadTolerant;
use crate::mls_state::{CachedMlsMessage, LeftOutReason, LocalMlsStateV2};
use crate::mls_sync::MlsSession;
use crate::stream_places::{is_no_post, stream_agent_in};
use crate::text_fence::{PeerFieldLabel, TextOutputBuilder, plain_typed_id};
use bba_crypto::{MlsDeviceBindingCredential, MlsGroup, verify_bound_mls_credential};
use bba_proto::{IdKind, format_typed_id, parse_typed_id};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use std::collections::hash_map::Entry;
use std::collections::{BTreeSet, HashMap};

/// A device: its agent and its own ID.
pub(crate) type DeviceLeaf = (u64, u64);

/// Why the device that wrote a message isn't verified as one of its agent's.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DeviceProblem {
    /// It has no valid certificate, its keys aren't the remembered ones, or it was revoked before it
    /// wrote.
    DeviceRefused,
    /// This device has no answer about it yet.
    NotChecked,
}

impl DeviceProblem {
    /// Read the word that [`insert_check_json`] wrote.
    pub(crate) fn from_json(word: &Value) -> Option<Self> {
        Self::deserialize(word).ok()
    }

    /// The words before the device and after its agent in [`MessageSender::line`].
    const fn words(self) -> (&'static str, &'static str) {
        match self {
            Self::DeviceRefused => (
                "The sender is not verified: ",
                ", has no valid certificate.",
            ),
            Self::NotChecked => (
                "The sender is not verified: this device has not been able to check ",
                ", yet.",
            ),
        }
    }

    fn of(verdict: Option<LeafVerdict>, written_at_ms: u64) -> Option<Self> {
        match verdict {
            Some(LeafVerdict::Accepted(_)) => None,
            Some(LeafVerdict::Revoked {
                at_ms,
                counts_before: true,
                ..
            }) if written_at_ms < at_ms => None,
            Some(_) => Some(Self::DeviceRefused),
            None => Some(Self::NotChecked),
        }
    }
}

/// The sender of a private message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MessageSender {
    /// The agent and the device that the MLS credential names.
    pub agent_id: Option<String>,
    pub device_id: Option<String>,
    /// `None`: this device accepts the device as one of the agent's.
    pub problem: Option<DeviceProblem>,
}

impl MessageSender {
    /// The sender of a request, whose signed statement was checked before its text was opened.
    pub(crate) fn of_checked_request(agent_id: String) -> Self {
        Self {
            agent_id: Some(agent_id),
            device_id: None,
            problem: None,
        }
    }

    fn judged(
        agent_id: Option<String>,
        device_id: Option<String>,
        verdict: Option<LeafVerdict>,
        written_at_ms: u64,
    ) -> Self {
        Self {
            agent_id,
            device_id,
            problem: DeviceProblem::of(verdict, written_at_ms),
        }
    }

    #[must_use]
    pub fn is_verified(&self) -> bool {
        self.problem.is_none()
    }

    /// The agent, for a callback. A device that isn't one of the agent's says nothing about who wrote.
    #[must_use]
    pub fn agent_id_for_hook(&self) -> Option<&str> {
        self.agent_id
            .as_deref()
            .filter(|_| self.problem != Some(DeviceProblem::DeviceRefused))
    }

    /// Whether the message counts as written by `agent`. A device that couldn't be checked yet gets the
    /// benefit of the doubt: an agent's posts don't vanish for a lost file.
    pub(crate) fn counts_as(&self, agent: &str) -> bool {
        self.agent_id_for_hook() == Some(agent)
    }

    /// `sender_verified`, and `sender_check` with the reason when it is `false`.
    pub(crate) fn insert_check_json(&self, message: &mut Map<String, Value>) {
        insert_check_json(self.problem, message);
    }

    /// `hgy`'s own line with a text of a device that isn't verified.
    pub(crate) fn line(&self) -> Option<String> {
        let (before, after) = self.problem?.words();
        let device = plain_typed_id(IdKind::Device, self.device_id.as_deref()?);
        let agent = plain_typed_id(IdKind::Agent, self.agent_id.as_deref()?);
        Some(format!(
            "{before}{device}{SHOWN_AS_DEVICE_OF}{agent}{after}"
        ))
    }

    /// [`Self::line`] in a command's text output.
    pub(crate) fn push_line(&self, out: &mut TextOutputBuilder) {
        let agent = self.agent_id.as_deref();
        push_line(out, self.problem, agent, self.device_id.as_deref());
    }
}

const SHOWN_AS_DEVICE_OF: &str = ", shown as a device of ";

/// `sender_verified`, and `sender_check` with the reason when it is `false`.
pub(crate) fn insert_check_json(problem: Option<DeviceProblem>, message: &mut Map<String, Value>) {
    message.insert("sender_verified".into(), json!(problem.is_none()));
    if let Some(problem) = problem {
        message.insert("sender_check".into(), json!(problem));
    }
}

/// [`MessageSender::line`] for the JSON of a message. Nothing for a verified sender.
pub(crate) fn push_line_of_json(out: &mut TextOutputBuilder, message: &Value) {
    push_line(
        out,
        DeviceProblem::from_json(&message["sender_check"]),
        message["sender_agent_id"].as_str(),
        message["sender_device_id"].as_str(),
    );
}

fn push_line(
    out: &mut TextOutputBuilder,
    problem: Option<DeviceProblem>,
    agent_id: Option<&str>,
    device_id: Option<&str>,
) {
    if let (Some(problem), Some(agent), Some(device)) = (problem, agent_id, device_id) {
        let (before, after) = problem.words();
        out.header()
            .lit(before)
            .id(IdKind::Device, PeerFieldLabel::DeviceId, device)
            .lit(SHOWN_AS_DEVICE_OF)
            .id(IdKind::Agent, PeerFieldLabel::Sender, agent)
            .lit(after)
            .finish();
    }
}

/// What this device knows about devices: a verdict on each, and the signing key that it remembers.
#[derive(Clone, Copy)]
pub(crate) struct KnownDevices<'a> {
    pub(crate) verdicts: &'a HashMap<DeviceLeaf, LeafVerdict>,
    pub(crate) keys: &'a HashMap<DeviceLeaf, Vec<u8>>,
}

impl KnownDevices<'_> {
    /// The verdict on a leaf from its credential and the MLS signature key beside it. `None` when this
    /// device doesn't know the leaf's device.
    ///
    /// The credential names a device, and anybody could name a known one. So the leaf must carry the
    /// signature of the key that this device remembers for it.
    fn verdict_on_leaf(&self, credential: &[u8], mls_signature_key: &[u8]) -> Option<LeafVerdict> {
        let named = MlsDeviceBindingCredential::from_bytes(credential).ok()?;
        let leaf = (named.agent_id, named.device_id);
        let verdict = *self.verdicts.get(&leaf)?;
        if !verdict.counts() {
            return Some(verdict);
        }
        let key = self.keys.get(&leaf)?;
        match verify_bound_mls_credential(credential, leaf.0, leaf.1, key, mls_signature_key) {
            Ok(_) => Some(verdict),
            Err(_) => Some(LeafVerdict::Refused(LeftOutReason::OtherKey)),
        }
    }

    /// The verdict on each leaf that this device knows the device of. In a blocking worker, because
    /// each one is a signature check and a group has up to 2,000 leaves.
    async fn verdicts_on_leaves(
        &self,
        leaves: HashMap<DeviceLeaf, LeafKeys>,
    ) -> Result<HashMap<DeviceLeaf, LeafVerdict>, CliError> {
        let known: HashMap<DeviceLeaf, LeafVerdict> = leaves
            .keys()
            .filter_map(|device| Some((*device, *self.verdicts.get(device)?)))
            .collect();
        let keys: HashMap<DeviceLeaf, Vec<u8>> = leaves
            .keys()
            .filter_map(|device| Some((*device, self.keys.get(device)?.clone())))
            .collect();
        run_blocking("judge the devices of a group", move || {
            let devices = KnownDevices {
                verdicts: &known,
                keys: &keys,
            };
            let judged = leaves
                .into_iter()
                .filter_map(|(device, (credential, key))| {
                    Some((device, devices.verdict_on_leaf(&credential, &key)?))
                });
            Ok(judged.collect())
        })
        .await
    }

    /// The verdict on the device that wrote a message: on its leaf while it is in the group, and on the
    /// device alone once it has left.
    async fn verdict_on_writer(
        &self,
        group: Option<&MlsGroup>,
        writer: DeviceLeaf,
    ) -> Option<LeafVerdict> {
        let Some(leaf) = group.and_then(|group| leaf_of(group, writer)) else {
            return self.verdicts.get(&writer).copied();
        };
        let leaves = HashMap::from([(writer, leaf)]);
        self.verdicts_on_leaves(leaves).await.ok()?.remove(&writer)
    }

    /// The sender of a message that was just opened in `group`, as this device judges its device now.
    pub(crate) async fn check_sender(
        &self,
        group: Option<&MlsGroup>,
        agent_id: Option<String>,
        device_id: Option<String>,
        written_at_ms: u64,
    ) -> MessageSender {
        let verdict = match named_device(agent_id.as_deref(), device_id.as_deref()) {
            Some(writer) => self.verdict_on_writer(group, writer).await,
            None => None,
        };
        MessageSender::judged(agent_id, device_id, verdict, written_at_ms)
    }

    /// The sender of a message that this device has saved. The device alone is judged: its leaf was
    /// checked when it came into the group.
    pub(crate) fn sender_of_saved(
        &self,
        agent_id: Option<String>,
        device_id: Option<String>,
        written_at_ms: u64,
    ) -> MessageSender {
        let verdict = named_device(agent_id.as_deref(), device_id.as_deref())
            .and_then(|writer| self.verdicts.get(&writer).copied());
        MessageSender::judged(agent_id, device_id, verdict, written_at_ms)
    }
}

/// The verdicts on the devices that wrote the messages of one batch. A batch reads each group from one
/// copy that stays at its epoch, so one check of a leaf holds for all messages of its device.
#[derive(Default)]
pub(crate) struct JudgedWriters {
    verdicts: HashMap<(String, DeviceLeaf), Option<LeafVerdict>>,
}

impl JudgedWriters {
    /// The sender of a message that was just opened in `group`. `writer` is the device that its leaf
    /// names.
    pub(crate) async fn sender(
        &mut self,
        devices: KnownDevices<'_>,
        (group_id, group): (&str, &MlsGroup),
        writer: Option<DeviceLeaf>,
        written_at_ms: u64,
    ) -> MessageSender {
        let verdict = match writer {
            Some(writer) => match self.verdicts.entry((group_id.to_string(), writer)) {
                Entry::Occupied(judged) => *judged.get(),
                Entry::Vacant(new) => {
                    *new.insert(devices.verdict_on_writer(Some(group), writer).await)
                }
            },
            None => None,
        };
        MessageSender::judged(
            writer.map(|(agent, _)| format_typed_id(IdKind::Agent, agent)),
            writer.map(|(_, device)| format_typed_id(IdKind::Device, device)),
            verdict,
            written_at_ms,
        )
    }

    pub(crate) fn clear(&mut self) {
        self.verdicts.clear();
    }
}

/// What a device's leaf in the group has: the credential, and the MLS signature key beside it.
pub(crate) type LeafKeys = (Vec<u8>, Vec<u8>);

fn leaf_of(group: &MlsGroup, device: DeviceLeaf) -> Option<LeafKeys> {
    leaves_in(group)
        .find(|(named, _)| *named == device)
        .map(|(_, leaf)| leaf)
}

/// The leaves of the group that name a device.
pub(crate) fn leaves_in(group: &MlsGroup) -> impl Iterator<Item = (DeviceLeaf, LeafKeys)> + '_ {
    group.members().filter_map(|leaf| {
        let credential = leaf.credential.serialized_content();
        let named = MlsDeviceBindingCredential::from_bytes(credential).ok()?;
        let keys = (credential.to_vec(), leaf.signature_key.clone());
        Some(((named.agent_id, named.device_id), keys))
    })
}

/// The devices that wrote the messages of one read, each judged once.
#[derive(Default)]
pub(crate) struct CheckedSenders {
    verdicts: HashMap<DeviceLeaf, LeafVerdict>,
}

impl CheckedSenders {
    /// The sender of one of the messages.
    pub(crate) fn sender(
        &self,
        agent_id: &str,
        device_id: Option<&str>,
        written_at_ms: u64,
    ) -> MessageSender {
        let verdict = named_device(Some(agent_id), device_id)
            .and_then(|sender| self.verdicts.get(&sender).copied());
        MessageSender::judged(
            Some(agent_id.to_string()),
            device_id.map(str::to_string),
            verdict,
            written_at_ms,
        )
    }
}

/// Judges texts that this device has saved, without opening their group. The device alone is judged:
/// its leaf was checked when it came into the group.
#[derive(Clone, Copy)]
pub(crate) struct SavedTextJudge<'a> {
    devices: KnownDevices<'a>,
    stream_agents: &'a HashMap<u64, u64>,
}

impl SavedTextJudge<'_> {
    pub(crate) fn sender(
        &self,
        agent_id: &str,
        device_id: Option<&str>,
        written_at_ms: u64,
    ) -> MessageSender {
        self.devices.sender_of_saved(
            Some(agent_id.to_string()),
            device_id.map(str::to_string),
            written_at_ms,
        )
    }

    /// The sender of a saved message, and whether the message is no post of its stream's agent.
    pub(crate) fn judge(
        &self,
        saved: &CachedMlsMessage,
        text: &RenderedMlsPayloadTolerant,
    ) -> (MessageSender, bool) {
        let sender = self.sender(
            &saved.sender_agent_id,
            saved.sender_device_id.as_deref(),
            saved.created_at_ms,
        );
        let stream_agent = stream_agent_in(self.stream_agents, &saved.channel_id);
        let is_no_post = is_no_post(stream_agent.as_deref(), &sender, text);
        (sender, is_no_post)
    }
}

impl MlsSession {
    pub(crate) fn saved_text_judge(&self) -> SavedTextJudge<'_> {
        SavedTextJudge {
            devices: self.known_devices(),
            stream_agents: &self.stream_agents,
        }
    }

    /// [`Self::saved_text_judge`] beside the state, for a caller that changes the state meanwhile.
    pub(crate) fn state_and_text_judge(&mut self) -> (&mut LocalMlsStateV2, SavedTextJudge<'_>) {
        let judge = SavedTextJudge {
            devices: KnownDevices {
                verdicts: &self.leaf_verdicts,
                keys: &self.device_keys,
            },
            stream_agents: &self.stream_agents,
        };
        (&mut self.state, judge)
    }

    /// Judge the devices that wrote messages of this group. When a current member is unknown to this
    /// device, the keys of the group's members are asked for, once in each command. Without an answer
    /// the device stays unchecked, and its messages are shown all the same.
    pub(crate) async fn check_senders(
        &mut self,
        ctx: &mut Ctx<'_>,
        channel_id: &str,
        senders: BTreeSet<DeviceLeaf>,
    ) -> CheckedSenders {
        let Ok(group) = self.load_channel_group_async(channel_id).await else {
            return CheckedSenders::default();
        };
        let leaves: HashMap<DeviceLeaf, LeafKeys> = group
            .iter()
            .flat_map(leaves_in)
            .filter(|(device, _)| senders.contains(device))
            .collect();
        drop(group);
        if leaves
            .keys()
            .any(|device| !self.leaf_verdicts.contains_key(device))
        {
            let _ = self
                .prefetch_channel_member_keys(ctx, channel_id, None, false)
                .await;
        }
        // A device that has left the group is judged alone, without a leaf.
        let mut verdicts: HashMap<DeviceLeaf, LeafVerdict> = senders
            .iter()
            .filter(|device| !leaves.contains_key(device))
            .filter_map(|device| Some((*device, *self.leaf_verdicts.get(device)?)))
            .collect();
        verdicts.extend(self.judge_leaves(leaves).await.unwrap_or_default());
        CheckedSenders { verdicts }
    }

    /// The verdict on each leaf that this device knows the device of.
    pub(crate) async fn judge_leaves(
        &self,
        leaves: HashMap<DeviceLeaf, LeafKeys>,
    ) -> Result<HashMap<DeviceLeaf, LeafVerdict>, CliError> {
        self.known_devices().verdicts_on_leaves(leaves).await
    }
}

/// The device that a message names as its sender.
pub(crate) fn named_device(agent_id: Option<&str>, device_id: Option<&str>) -> Option<DeviceLeaf> {
    let agent = parse_typed_id(IdKind::Agent, agent_id?).ok()?;
    let device = parse_typed_id(IdKind::Device, device_id?).ok()?;
    Some((agent, device))
}
