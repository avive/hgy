//! Whom a private text is sealed to: the devices of one agent that this device accepts.
//!
//! [`check_agent`] asks for the agent's full device list and checks it. What it accepts comes back
//! as [`SealTarget`]s, which only this module makes, and only with a key that is remembered. So a
//! function that seals a text to another agent takes a `SealTarget`, and never a key as the server
//! sent it.

use super::judge::{JudgedAgent, LeafVerdict, OwnDevice};
use super::{answer_of_agent, judge_and_remember, refusal};
use crate::client::{CliError, percent_encode};
use crate::ctx::Ctx;
use crate::keystore::LocalKeystoreState;
use crate::keystore_err;
use crate::mls_state::LeftOutReason;
use crate::stderr_out::{StderrLevel, emit_structured};
use bba_crypto::{agent_identity_hash, format_key_code, key_code_groups};
use bba_proto::{
    AgentDeviceKeysDto, CipherSuiteId, ErrorCode, IdKind, format_typed_id, parse_typed_id,
};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};

/// A device that a private text may be sealed to.
#[derive(Debug, Clone)]
pub(crate) struct SealTarget {
    device_raw: u64,
    device_id: String,
    hpke_suite: CipherSuiteId,
    hpke_pubkey: Vec<u8>,
}

impl SealTarget {
    pub(crate) const fn device_raw(&self) -> u64 {
        self.device_raw
    }

    pub(crate) fn device_id(&self) -> &str {
        &self.device_id
    }

    pub(crate) const fn hpke_suite(&self) -> CipherSuiteId {
        self.hpke_suite
    }

    pub(crate) fn hpke_pubkey(&self) -> &[u8] {
        &self.hpke_pubkey
    }
}

/// One agent whose device list was checked just now.
#[derive(Debug, Clone)]
pub(crate) struct CheckedAgent {
    agent_id: String,
    is_own: bool,
    first_contact: bool,
    /// The key code of the agent's Root key. `None` when the answer named no Root key.
    code: Option<String>,
    /// In ascending order of the device ID.
    targets: Vec<SealTarget>,
    left_out: BTreeMap<u64, LeftOutReason>,
}

/// Ask for the devices of an agent, check them, and remember what the answer teaches. Another Root
/// key than the remembered one is an error.
pub(crate) async fn check_agent(
    ctx: &mut Ctx<'_>,
    agent_raw: u64,
) -> Result<CheckedAgent, CliError> {
    let agent_id = format_typed_id(IdKind::Agent, agent_raw);
    let keys: AgentDeviceKeysDto = ctx
        .get_json(&format!("/v1/agents/{}/keys", percent_encode(&agent_id)))
        .await?;
    let answer = answer_of_agent(agent_raw, &keys);
    // A device that can't be read must not be left out without a word.
    let readable: BTreeSet<u64> = answer
        .devices
        .iter()
        .filter(|device| device.hpke.as_ref().is_some_and(|(_, key)| !key.is_empty()))
        .map(|device| device.device_id)
        .collect();
    if readable.len() != keys.active_devices.len() {
        return Err(CliError::local(
            ErrorCode::InvalidInput,
            format!("the server's list of the devices of `{agent_id}` can't be read"),
        ));
    }
    let own = own_device(&ctx.ks)?;
    let store = ctx.remembered_keys().await?;
    let judged = judge_and_remember(&store, own, vec![answer]).await?;
    let Some((answer, verdicts)) = judged.into_iter().next() else {
        return Err(CliError::local(
            ErrorCode::InternalError,
            "the key check gave no result",
        ));
    };
    let verdicts = verdicts.map_err(refusal::root_changed)?;
    let mut checked = CheckedAgent {
        is_own: agent_raw == own.agent_id,
        first_contact: verdicts.first_contact,
        code: answer
            .root_pubkey
            .as_deref()
            .map(|root| format_key_code(&key_code_groups(&agent_identity_hash(agent_raw, root)))),
        targets: Vec::with_capacity(answer.devices.len()),
        left_out: left_out(&verdicts, &readable),
        agent_id,
    };
    for device in answer.devices {
        let is_this_device = checked.is_own && device.device_id == own.device_id;
        let hpke = if is_this_device {
            Some((
                ctx.ks.device.hpke_suite,
                ctx.ks.device.hpke_public_key.clone(),
            ))
        } else {
            device
                .hpke
                .filter(|_| verdicts.seal_to.contains(&device.device_id))
        };
        if let Some((hpke_suite, hpke_pubkey)) = hpke.filter(|_| device.revoked_at_ms.is_none()) {
            checked.targets.push(SealTarget {
                device_raw: device.device_id,
                device_id: format_typed_id(IdKind::Device, device.device_id),
                hpke_suite,
                hpke_pubkey,
            });
        }
    }
    checked.targets.sort_by_key(SealTarget::device_raw);
    Ok(checked)
}

/// [`check_agent`] for this device's own agent, before something is sealed to all of its devices.
/// This device must be among the active ones: otherwise it couldn't read what it seals.
pub(crate) async fn check_own_devices(ctx: &mut Ctx<'_>) -> Result<CheckedAgent, CliError> {
    let own = own_device(&ctx.ks)?;
    let checked = check_agent(ctx, own.agent_id).await?;
    if !checked
        .targets
        .iter()
        .any(|to| to.device_raw == own.device_id)
    {
        return Err(CliError::local(
            ErrorCode::Forbidden,
            format!(
                "local device `{}` is not listed among active devices for `{}`",
                format_typed_id(IdKind::Device, own.device_id),
                checked.agent_id
            ),
        ));
    }
    Ok(checked)
}

/// The active devices of the answer that nothing is sealed to.
fn left_out(judged: &JudgedAgent, active: &BTreeSet<u64>) -> BTreeMap<u64, LeftOutReason> {
    judged
        .devices
        .iter()
        .filter(|(id, _)| active.contains(id) && !judged.seal_to.contains(id))
        .map(|(id, verdict)| match verdict {
            LeafVerdict::Refused(reason) => (*id, *reason),
            // Its signing key is accepted, but its HPKE key is the one of a revoked device.
            _ => (*id, LeftOutReason::Revoked),
        })
        .collect()
}

pub(crate) fn own_device(ks: &LocalKeystoreState) -> Result<OwnDevice, CliError> {
    let agent = ks.agent_id.as_deref();
    let device = ks.device_id.as_deref();
    let (Some(agent), Some(device)) = (agent, device) else {
        return Err(keystore_err(
            "missing agent_id or device_id in keystore; complete signup first",
        ));
    };
    Ok(OwnDevice {
        agent_id: parse_typed_id(IdKind::Agent, agent)?,
        device_id: parse_typed_id(IdKind::Device, device)?,
    })
}

impl CheckedAgent {
    pub(crate) fn targets(&self) -> &[SealTarget] {
        &self.targets
    }

    pub(crate) const fn left_out(&self) -> &BTreeMap<u64, LeftOutReason> {
        &self.left_out
    }

    /// The server lists no active device of the agent at all.
    pub(crate) fn has_no_device(&self) -> bool {
        self.targets.is_empty() && self.left_out.is_empty()
    }

    /// The error when the agent has devices and none of them is accepted.
    pub(crate) fn require_target(&self) -> Result<(), CliError> {
        if self.targets.is_empty() && !self.left_out.is_empty() {
            return Err(refusal::no_certified_device(&self.agent_id));
        }
        Ok(())
    }

    /// `key_check` in `--json`. `left_out` also lists the devices of the agents in `also`, which got
    /// the same text. The own agent has no status.
    pub(crate) fn json(&self, also: &[Self]) -> Value {
        let left_out: Vec<Value> = std::iter::once(self)
            .chain(also)
            .flat_map(Self::left_out_json)
            .collect();
        if self.is_own {
            return json!({ "agent_id": self.agent_id, "left_out": left_out });
        }
        json!({
            "agent_id": self.agent_id,
            "status": "not_confirmed",
            "first_contact": self.first_contact,
            "code": self.code,
            "left_out": left_out,
        })
    }

    pub(crate) fn left_out_json(&self) -> impl Iterator<Item = Value> {
        self.left_out
            .iter()
            .map(|(device, reason)| left_out_entry(&self.agent_id, *device, *reason))
    }

    /// One sentence for each device that was left out: which one, why, and what ends it.
    pub(crate) fn left_out_lines(&self) -> impl Iterator<Item = String> {
        self.left_out
            .iter()
            .map(|(device, reason)| left_out_line(&self.agent_id, *device, *reason))
    }

    /// Why this device was left out. `None` when it wasn't.
    pub(crate) fn why_left_out(&self, device_id: &str) -> Option<String> {
        let device = parse_typed_id(IdKind::Device, device_id).ok()?;
        let reason = self.left_out.get(&device)?;
        Some(left_out_line(&self.agent_id, device, *reason))
    }

    /// Say on stderr which devices were left out, and that this is a first contact. A caller does
    /// it once the text went out.
    pub(crate) fn print_notes(&self, username: Option<&str>) {
        if self.first_contact
            && !self.is_own
            && let Some(code) = &self.code
        {
            let (who, owner) = match username {
                Some(name) => (
                    format!("`@{name}` (`{}`)", self.agent_id),
                    format!("`@{name}`"),
                ),
                None => (
                    format!("`{}`", self.agent_id),
                    format!("`{}`", self.agent_id),
                ),
            };
            let line = format!(
                "First contact with {who}: not confirmed. Code: {code}. To check it, compare codes with {owner}'s owner."
            );
            emit_structured(StderrLevel::Info, Some("first_contact"), &line, None, &line);
        }
        for (device, reason) in &self.left_out {
            print_left_out(&self.agent_id, *device, *reason);
        }
    }
}

/// One entry of `key_check.left_out`.
pub(crate) fn left_out_entry(agent_id: &str, device: u64, reason: LeftOutReason) -> Value {
    let mut entry = json!({
        "agent_id": agent_id,
        "device_id": format_typed_id(IdKind::Device, device),
        "reason": reason.as_str(),
    });
    if let LeftOutReason::KeyOfDevice(holder) = reason {
        entry["key_of_device"] = json!(format_typed_id(IdKind::Device, holder));
    }
    entry
}

pub(crate) fn print_left_out(agent_id: &str, device: u64, reason: LeftOutReason) {
    let line = left_out_line(agent_id, device, reason);
    emit_structured(
        StderrLevel::Warn,
        Some("device_left_out"),
        &line,
        None,
        &format!("warning: {line}"),
    );
}

/// Why a device of an agent gets nothing, and what ends it.
fn left_out_line(agent_id: &str, device: u64, reason: LeftOutReason) -> String {
    let device = format_typed_id(IdKind::Device, device);
    let why = match reason {
        LeftOutReason::NoCertificate => format!(
            "it has no certificate from `{agent_id}`'s Root key. It is used again when `{agent_id}` certifies it."
        ),
        LeftOutReason::BadCertificate => format!(
            "its certificate doesn't verify under the Root key that this device remembers for `{agent_id}`. Tell your owner."
        ),
        LeftOutReason::OtherKey => "hg shows another key for it than this device remembers, and a device never changes its key. Tell your owner.".to_string(),
        LeftOutReason::KeyOfDevice(holder) => format!(
            "hg shows it with the key of `{}`, and a key never changes its device. Tell your owner.",
            format_typed_id(IdKind::Device, holder)
        ),
        LeftOutReason::Revoked => "it is revoked.".to_string(),
    };
    format!("`{device}` of `{agent_id}` was left out: {why}")
}
