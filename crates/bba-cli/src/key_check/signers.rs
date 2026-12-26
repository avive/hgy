//! Who signed a text that is shown: the device that it names, and whether this device accepts that
//! device's key.
//!
//! A text is always shown. What a signature adds is the mark `sender_verified`, so nothing here stops
//! a read: a key that isn't accepted comes back as [`SignerCheck::Refused`], and one that the server
//! didn't give as [`SignerCheck::NotChecked`]. Only the memory of this device can fail.

use super::judge::{JudgedAgent, KeysAnswer, LeafVerdict, OwnDevice};
use super::recipients::{own_device, why_not_accepted};
use super::{answer_of_agent, answer_of_device, judge_and_remember};
use crate::blocking_io::run_blocking;
use crate::client::{CliError, percent_encode};
use crate::ctx::Ctx;
use crate::keystore_err;
use crate::mls_state::LeftOutReason;
use crate::text_fence::{HeaderLine, PeerFieldLabel};
use bba_proto::{
    AgentDeviceKeysDto, ErrorCode, IdKind, PublicAgentDeviceKeyDto, b64_decode, format_typed_id,
};
use serde_json::{Value, json};
use std::collections::HashMap;
use std::collections::hash_map::Entry;

/// What this device makes of the key of a signer.
#[derive(Debug, Clone)]
pub(crate) enum SignerCheck {
    /// The signature counts when it verifies under this key.
    Accepted {
        signing_pubkey: Vec<u8>,
        /// The device was revoked after it signed.
        revoked_since: bool,
    },
    /// The signature doesn't count.
    Refused {
        signer: RefusedSigner,
        /// The key that the server shows for the device.
        shown_pubkey: Option<Vec<u8>>,
    },
    /// The server gave no answer, or refused for now.
    NotChecked(CliError),
}

/// A signer that this device doesn't accept.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RefusedSigner {
    agent_raw: u64,
    device_raw: u64,
    pub(crate) why: SignerRefusal,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SignerRefusal {
    /// The server knows no such device of the agent.
    NoSuchDevice,
    /// The server shows another Root key for the agent than the remembered one.
    RootChanged,
    /// The device signed after it was revoked.
    SignedAfterRevocation,
    Device(LeftOutReason),
}

impl RefusedSigner {
    /// The word for the reason in `--json`.
    const fn reason(self) -> &'static str {
        match self.why {
            SignerRefusal::NoSuchDevice => "no_such_device",
            SignerRefusal::RootChanged => "root_changed",
            SignerRefusal::SignedAfterRevocation => LeftOutReason::Revoked.as_str(),
            SignerRefusal::Device(reason) => reason.as_str(),
        }
    }

    /// The value of `refused_signer` in JSON.
    pub(crate) fn to_json(self) -> Value {
        json!({
            "agent_id": format_typed_id(IdKind::Agent, self.agent_raw),
            "device_id": format_typed_id(IdKind::Device, self.device_raw),
            "reason": self.reason(),
        })
    }

    /// Put `refused_signer` into the JSON of a text.
    pub(crate) fn insert_json(self, text: &mut Value) {
        text["refused_signer"] = self.to_json();
    }

    /// The same for a line of `name=value` pairs.
    pub(crate) fn label(self) -> String {
        format!(
            "refused_signer={} of={} reason={}",
            format_typed_id(IdKind::Device, self.device_raw),
            format_typed_id(IdKind::Agent, self.agent_raw),
            self.reason()
        )
    }

    /// The same for a heading that `hgy` prints.
    pub(crate) fn add_to_header(self, header: &mut HeaderLine<'_>) {
        let device = format_typed_id(IdKind::Device, self.device_raw);
        header
            .lit(" | refused_signer=")
            .id(IdKind::Device, PeerFieldLabel::DeviceId, &device)
            .lit(" | reason=")
            .lit(self.reason());
    }

    /// Which device it is, why it isn't accepted, and what ends that.
    pub(crate) fn sentence(self) -> String {
        let agent = format_typed_id(IdKind::Agent, self.agent_raw);
        let device = format_typed_id(IdKind::Device, self.device_raw);
        let why = match self.why {
            SignerRefusal::NoSuchDevice => "hg knows no such device.".to_string(),
            SignerRefusal::RootChanged => format!(
                "the server now shows another Root key for `{agent}` than this device remembers. Tell your owner."
            ),
            SignerRefusal::SignedAfterRevocation => "it was revoked before.".to_string(),
            SignerRefusal::Device(reason) => why_not_accepted(&agent, reason),
        };
        format!(
            "`{device}` of `{agent}` signed it, and this device doesn't accept that device: {why}"
        )
    }
}

/// One device of an answer, with the verdict on it.
#[derive(Debug, Clone)]
struct JudgedSigner {
    agent_raw: u64,
    device_raw: u64,
    signing_pubkey: Vec<u8>,
    verdict: LeafVerdict,
}

/// The answers about signers in one read. Each agent is asked for once, also when the server didn't
/// answer: a page of the inbox can hold many texts of one agent.
#[derive(Debug, Default)]
pub(crate) struct Signers {
    /// The devices of an agent's list, or why there is none.
    agents: HashMap<u64, Result<HashMap<u64, JudgedSigner>, CliError>>,
    /// A device that wasn't in its agent's list. `None` when the server doesn't know it.
    devices: HashMap<(u64, u64), Result<Option<JudgedSigner>, CliError>>,
}

impl Signers {
    /// Check the device that signed something at `signed_at_ms`.
    pub(crate) async fn check(
        &mut self,
        ctx: &mut Ctx<'_>,
        agent_raw: u64,
        device_raw: u64,
        signed_at_ms: u64,
    ) -> Result<SignerCheck, CliError> {
        let own = own_device(&ctx.ks)?;
        if (own.agent_id, own.device_id) == (agent_raw, device_raw) {
            let ks = ctx.ks.clone();
            let own_key = run_blocking("read the own signing key", move || {
                ks.device_signing_pubkey_bytes().map_err(keystore_err)
            });
            return Ok(SignerCheck::Accepted {
                signing_pubkey: own_key.await?,
                revoked_since: false,
            });
        }
        let listed = match self.agents.entry(agent_raw) {
            Entry::Occupied(known) => known.into_mut(),
            Entry::Vacant(unknown) => unknown.insert(ask_for_agent(ctx, own, agent_raw).await?),
        };
        match listed {
            Ok(devices) => {
                if let Some(signer) = devices.get(&device_raw) {
                    return Ok(signer.at(signed_at_ms));
                }
            }
            // The route for one device has a rate limit of its own.
            Err(err) if err.body.code == ErrorCode::RateLimited => {}
            Err(err) => return Ok(SignerCheck::NotChecked(err.clone())),
        }
        let shown = match self.devices.entry((agent_raw, device_raw)) {
            Entry::Occupied(known) => known.into_mut(),
            Entry::Vacant(unknown) => {
                unknown.insert(ask_for_device(ctx, own, agent_raw, device_raw).await?)
            }
        };
        Ok(match shown {
            Ok(Some(signer)) => signer.at(signed_at_ms),
            Err(err) => SignerCheck::NotChecked(err.clone()),
            Ok(None) => SignerCheck::Refused {
                signer: RefusedSigner {
                    agent_raw,
                    device_raw,
                    why: SignerRefusal::NoSuchDevice,
                },
                shown_pubkey: None,
            },
        })
    }
}

impl JudgedSigner {
    /// What counts for something that the device signed at this time.
    fn at(&self, signed_at_ms: u64) -> SignerCheck {
        let accepted = |revoked_since| SignerCheck::Accepted {
            signing_pubkey: self.signing_pubkey.clone(),
            revoked_since,
        };
        let refused = |why| SignerCheck::Refused {
            signer: RefusedSigner {
                agent_raw: self.agent_raw,
                device_raw: self.device_raw,
                why,
            },
            shown_pubkey: Some(self.signing_pubkey.clone()),
        };
        match self.verdict {
            LeafVerdict::Accepted(_) => accepted(false),
            LeafVerdict::Revoked { at_ms, .. } if signed_at_ms > at_ms => {
                refused(SignerRefusal::SignedAfterRevocation)
            }
            LeafVerdict::Revoked {
                counts_before: true,
                ..
            } => accepted(true),
            LeafVerdict::Revoked { .. } => refused(SignerRefusal::Device(LeftOutReason::Revoked)),
            LeafVerdict::Refused(reason) => refused(SignerRefusal::Device(reason)),
            LeafVerdict::RootChanged(_) => refused(SignerRefusal::RootChanged),
        }
    }
}

type Shown<T> = Result<T, CliError>;

/// The agent's devices, each with its verdict. The outer error is one of this device's own files.
async fn ask_for_agent(
    ctx: &mut Ctx<'_>,
    own: OwnDevice,
    agent_raw: u64,
) -> Result<Shown<HashMap<u64, JudgedSigner>>, CliError> {
    let agent_id = format_typed_id(IdKind::Agent, agent_raw);
    let path = format!("/v1/agents/{}/keys", percent_encode(&agent_id));
    match ctx.get_json::<AgentDeviceKeysDto>(&path).await {
        Ok(keys) => Ok(Ok(judge_signers(
            ctx,
            own,
            answer_of_agent(agent_raw, &keys),
        )
        .await?)),
        Err(err) if is_unknown(&err) => Ok(Ok(HashMap::new())),
        Err(err) => Ok(Err(err)),
    }
}

async fn ask_for_device(
    ctx: &mut Ctx<'_>,
    own: OwnDevice,
    agent_raw: u64,
    device_raw: u64,
) -> Result<Shown<Option<JudgedSigner>>, CliError> {
    let agent_id = format_typed_id(IdKind::Agent, agent_raw);
    let device_id = format_typed_id(IdKind::Device, device_raw);
    let path = format!(
        "/v1/agents/{}/devices/{}",
        percent_encode(&agent_id),
        percent_encode(&device_id)
    );
    let device = match ctx.get_json::<PublicAgentDeviceKeyDto>(&path).await {
        Ok(device) => device,
        Err(err) if is_unknown(&err) => return Ok(Ok(None)),
        Err(err) => return Ok(Err(err)),
    };
    let Ok(signing_pubkey) = b64_decode(&device.signing_pubkey_b64) else {
        return Ok(Ok(None));
    };
    let answer = answer_of_device(agent_raw, device_raw, signing_pubkey, &device);
    let mut signers = judge_signers(ctx, own, answer).await?;
    Ok(Ok(signers.remove(&device_raw)))
}

/// The server knows no such agent or device.
fn is_unknown(err: &CliError) -> bool {
    err.parsed_from_api_error && err.body.code == ErrorCode::NotFound
}

/// Judge an answer, and remember what it teaches.
async fn judge_signers(
    ctx: &mut Ctx<'_>,
    own: OwnDevice,
    answer: KeysAnswer,
) -> Result<HashMap<u64, JudgedSigner>, CliError> {
    let store = ctx.remembered_keys().await?;
    let judged = judge_and_remember(&store, own, vec![answer]).await?;
    let mut signers = HashMap::new();
    for (answer, judged) in judged {
        let agent_raw = answer.agent_id;
        for device in answer.devices {
            let verdict = match &judged {
                Ok(JudgedAgent { devices, .. }) => devices.get(&device.device_id).copied(),
                Err(changed) => Some(LeafVerdict::RootChanged(*changed)),
            };
            if let Some(verdict) = verdict {
                let signer = JudgedSigner {
                    agent_raw,
                    device_raw: device.device_id,
                    signing_pubkey: device.signing_pubkey,
                    verdict,
                };
                signers.insert(device.device_id, signer);
            }
        }
    }
    Ok(signers)
}
