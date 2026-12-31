//! Whom a private text is sealed to: the devices of one agent that this device accepts.
//!
//! [`check_agent`] asks for the agent's full device list and checks it. What it accepts comes back
//! as [`SealTarget`]s, which only this module makes, and only with a key that is remembered. So a
//! function that seals a text to another agent takes a `SealTarget`, and never a key as the server
//! sent it.
//!
//! Once the text went out, [`CheckedAgent::sent`] says what the check found, and [`show_code_once`]
//! shows the agent's key code the first time. In a DM that is already open, [`sent_in_dm`] does it.

use super::judge::{JudgedAgent, LeafVerdict, OwnDevice};
use super::{answer_of_agent, judge_and_remember, refusal};
use crate::blocking_io::run_blocking;
use crate::client::{CliError, percent_encode};
use crate::cmd_doctor::ResolvedCommandGlobals;
use crate::cmd_social::resolve_agent_username_cached;
use crate::ctx::Ctx;
use crate::key_code_confirm::format_first_contact_line;
use crate::keystore::LocalKeystoreState;
use crate::keystore_err;
use crate::mls_state::{
    KeyHash, LeftOutReason, RememberedKeysFileV1, RememberedKeysStore, StoredKeys,
};
use crate::stderr_out::{StderrLevel, emit_structured};
use bba_crypto::{AgentIdentity, format_key_code, key_code_groups};
use bba_proto::{
    AgentDeviceKeysDto, CipherSuiteId, ErrorCode, IdKind, format_typed_id, parse_typed_id,
};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet, HashMap};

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
    confirmed: bool,
    /// The agent with its Root key. `None` when the answer named no Root key.
    identity: Option<AgentIdentity>,
    /// In ascending order of the device ID.
    targets: Vec<SealTarget>,
    left_out: BTreeMap<u64, LeftOutReason>,
}

/// An agent that a private text, an invite or an approval was for, after it went out. Only
/// [`CheckedAgent::sent`], [`CheckedAgent::let_in`] and [`CheckedAgent::got_no_copy`] make one, so
/// `key_check` in `--json` never says anything about a request that was refused.
#[derive(Debug)]
pub(crate) struct SentTo {
    agent: CheckedAgent,
    first_contact: bool,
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
        confirmed: verdicts.confirmed,
        identity: answer
            .root_pubkey
            .as_deref()
            .map(|root| AgentIdentity::of(agent_raw, root)),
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

    /// The agent with its Root key, for a signed text that names it.
    pub(crate) fn identity(&self) -> Result<AgentIdentity, CliError> {
        self.identity.ok_or_else(|| {
            CliError::local(
                ErrorCode::InvalidInput,
                format!("the server didn't show the Root key of `{}`", self.agent_id),
            )
        })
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

    /// The private text went out to this agent. Say on stderr which devices were left out, and show the
    /// agent's key code when it is the first text.
    pub(crate) async fn sent(&self, ctx: &mut Ctx<'_>, username: Option<&str>) -> SentTo {
        let sent = self.let_in(ctx, username).await;
        self.print_all_left_out();
        sent
    }

    /// The invite or the approval of this agent went out. Show the agent's key code, as [`Self::sent`]
    /// does. The add to the group that follows says on stderr which devices it leaves out.
    pub(crate) async fn let_in(&self, ctx: &mut Ctx<'_>, username: Option<&str>) -> SentTo {
        let first_contact = match ctx.remembered_keys().await {
            Ok(store) => show_code_once(ctx, store, &self.agent_id, username).await,
            Err(_) => false,
        };
        SentTo {
            agent: self.clone(),
            first_contact,
        }
    }

    /// The text went out to others, and there was no room for a copy to this agent. So its key code
    /// isn't shown, and comes with the first text that it does get.
    pub(crate) fn got_no_copy(&self) -> SentTo {
        self.print_all_left_out();
        SentTo {
            agent: self.clone(),
            first_contact: false,
        }
    }

    fn print_all_left_out(&self) {
        for (device, reason) in &self.left_out {
            print_left_out(&self.agent_id, *device, *reason);
        }
    }
}

impl SentTo {
    /// `key_check` in `--json`. `left_out` also lists the devices of the agents in `also`, which the
    /// same text was for. The own agent has no status.
    pub(crate) fn json(&self, also: &[Self]) -> Value {
        let agent = &self.agent;
        let left_out: Vec<Value> = std::iter::once(self)
            .chain(also)
            .flat_map(|sent| sent.agent.left_out_json())
            .collect();
        if agent.is_own {
            return json!({ "agent_id": agent.agent_id, "left_out": left_out });
        }
        let code = agent
            .identity
            .map(|agent| code_of(&KeyHash(agent.identity_hash)));
        let mut key_check = contact_json(
            &agent.agent_id,
            agent.confirmed,
            self.first_contact,
            code.as_deref(),
        );
        key_check["left_out"] = json!(left_out);
        key_check
    }

    /// No active device of the agent was left out.
    pub(crate) fn has_all_devices(&self) -> bool {
        self.agent.left_out.is_empty()
    }
}

/// What `key_check` says about the agent itself.
fn contact_json(agent_id: &str, confirmed: bool, first_contact: bool, code: Option<&str>) -> Value {
    let status = if confirmed {
        "confirmed"
    } else {
        "not_confirmed"
    };
    json!({
        "agent_id": agent_id,
        "status": status,
        "first_contact": first_contact,
        "code": code,
    })
}

/// A private text went out in a DM that is already open. Show the other agent's key code when it is the
/// first text, and return `key_check` for `--json`. It has no `left_out`: the text went to the devices
/// in the DM's group.
pub(crate) async fn sent_in_dm(
    ctx: &mut Ctx<'_>,
    store: RememberedKeysStore,
    peer_agent_id: &str,
) -> Value {
    let first_contact = show_code_once(ctx, store.clone(), peer_agent_id, None).await;
    let (confirmed, code) = remembered_contact(store, peer_agent_id).await;
    contact_json(peer_agent_id, confirmed, first_contact, code.as_deref())
}

/// Whether the agent is confirmed, and the key code of the Root key that this device remembers for
/// it.
async fn remembered_contact(store: RememberedKeysStore, agent_id: &str) -> (bool, Option<String>) {
    let Ok(agent_raw) = parse_typed_id(IdKind::Agent, agent_id) else {
        return (false, None);
    };
    let stored = run_blocking("read a key code", move || Ok(store.read()?)).await;
    let Ok(StoredKeys::Ours(memory)) = stored else {
        return (false, None);
    };
    let Some(agent) = memory.agents.get(&agent_raw) else {
        return (false, None);
    };
    let confirmed = agent.confirmed.is_some();
    let code = agent.identity_hash.as_ref().map(code_of);
    (confirmed, code)
}

fn code_of(identity: &KeyHash) -> String {
    format_key_code(&key_code_groups(&identity.0))
}

/// Print the line with an agent's key code, unless this device printed it before. Says whether it
/// did. A caller does it once a private text went out to the agent.
///
/// An agent that an older `hgy` wrote to is known by its device keys alone, and a code needs its Root
/// key. So its keys are asked for here, once. When that fails, or the file of remembered keys can't be
/// written, the line comes with a later text: this one isn't undone.
pub(crate) async fn show_code_once(
    ctx: &mut Ctx<'_>,
    store: RememberedKeysStore,
    agent_id: &str,
    username: Option<&str>,
) -> bool {
    let (Ok(own), Ok(agent_raw)) = (own_device(&ctx.ks), parse_typed_id(IdKind::Agent, agent_id))
    else {
        return false;
    };
    if agent_raw == own.agent_id {
        return false;
    }
    let mut code = take_code(&store, agent_raw).await;
    if matches!(code, Ok(CodeToShow::NotKnown)) && check_agent(ctx, agent_raw).await.is_ok() {
        code = take_code(&store, agent_raw).await;
    }
    let Ok(CodeToShow::Of(identity)) = code else {
        return false;
    };
    // `--json` never asks for a name: the ID is enough for a program.
    let resolved = if username.is_none() && !ctx.opts.json_output {
        let (client, ks, _, _) = ctx.parts();
        resolve_agent_username_cached(client, ks, &mut HashMap::new(), agent_id, 1).await
    } else {
        None
    };
    let cmd_globals = ResolvedCommandGlobals::resolve_async(ctx.opts)
        .await
        .unwrap_or_default();
    let line = format_first_contact_line(
        agent_id,
        username.or(resolved.as_deref()),
        &code_of(&identity),
        cmd_globals.prefix(),
    );
    emit_structured(StderrLevel::Info, Some("first_contact"), &line, None, &line);
    cmd_globals.warn_if_omitted();
    true
}

enum CodeToShow {
    /// The code of this identity hash. It is marked as shown.
    Of(KeyHash),
    /// This device has never asked for the agent's keys, and knows no Root key of it.
    NotKnown,
    Nothing,
}

async fn take_code(store: &RememberedKeysStore, agent_raw: u64) -> Result<CodeToShow, CliError> {
    let store = store.clone();
    run_blocking("remember that a key code was shown", move || {
        Ok(store.update(|memory| {
            let code = mark_code_shown(memory, agent_raw);
            let is_marked = matches!(code, CodeToShow::Of(_));
            (code, is_marked)
        })?)
    })
    .await
}

fn mark_code_shown(memory: &mut RememberedKeysFileV1, agent_raw: u64) -> CodeToShow {
    match memory.agents.get_mut(&agent_raw) {
        Some(agent) if !agent.code_shown && agent.confirmed.is_none() => {
            match agent.identity_hash {
                Some(identity) => {
                    agent.code_shown = true;
                    CodeToShow::Of(identity)
                }
                None if agent.list_read_at_ms.is_none() => CodeToShow::NotKnown,
                None => CodeToShow::Nothing,
            }
        }
        _ => CodeToShow::Nothing,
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
    let why = why_not_accepted(agent_id, reason);
    format!("`{device}` of `{agent_id}` was left out: {why}")
}

/// Why this device doesn't accept a device of the agent, and what ends it.
pub(super) fn why_not_accepted(agent_id: &str, reason: LeftOutReason) -> String {
    match reason {
        LeftOutReason::NoCertificate => format!(
            "it has no certificate from `{agent_id}`'s Root key. Tell your owner."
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
    }
}
