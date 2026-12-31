//! What this device checks about the group that hg hands it, before it joins by itself with an
//! External Commit, and what it says after such a join.
//!
//! 1. The group's statements are signed by the group owner that this device knows, or by an admin that
//!    took over when that one deleted its account (proven against the roles this device holds). They
//!    are no older than the ones that it holds.
//! 2. A device that still has the group's state, and that nobody told to join, accounts for every
//!    device in the group. Otherwise the server could say that the history is gone, and hand out the
//!    group that a refused commit made.
//!
//! A failed check sends nothing and isn't kept: the next run checks again. An honest case ends by
//! itself, when the agent has left the group.
//!
//! The device can't see how the agents in the group got there. So the group is not checked on it until
//! a device of the group owner or of an admin commits or writes there.

use crate::blocking_io::run_blocking;
use crate::client::CliError;
use crate::cmd_doctor::ResolvedCommandGlobals;
use crate::community_grant_join::verify_rejoin_agent_community_grant;
use crate::ctx::Ctx;
use crate::group_commit_judge::named;
use crate::group_statements::{GroupStatementsInForce, apply_group_statements};
use crate::key_check::judge::{AcceptedAs, LeafVerdict};
use crate::key_check::refusal::{self, listed};
use crate::mls_state::KeyHash;
use crate::mls_sync::MlsSession;
use crate::stderr_out::{StderrLevel, emit_structured};
use bba_crypto::{
    AgentIdentity, CommunityRuleAdmits, MlsDeviceBindingCredential, MlsParts,
    MlsTreeLeafCredential, SigningDevice, check_group_owner_after, verify_bound_mls_credential,
};
use bba_proto::{IdKind, format_typed_id, parse_typed_id};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet, HashMap};

/// How many agents are in a group with these leaves, once `own` is in it.
pub(crate) fn agents_with(leaves: &[(u64, u64)], own: u64) -> usize {
    let agents: BTreeSet<u64> = leaves
        .iter()
        .map(|(agent, _)| *agent)
        .chain([own])
        .collect();
    agents.len()
}

/// What the statements in a GroupInfo are, compared with the ones that this device holds.
enum Handed {
    /// They are in force, and the group has them all.
    InForce(Box<GroupStatementsInForce>),
    /// There are no signed roles, here or in the GroupInfo.
    NoRoles,
    /// They lack something that this device holds, or are older.
    Older,
    OtherOwner {
        known: AgentIdentity,
        shown: AgentIdentity,
    },
}

fn compare(
    group_id: u64,
    held: &GroupStatementsInForce,
    known: Option<&AgentIdentity>,
    remembered: impl Fn(u64) -> Option<AgentIdentity>,
    handed: &MlsParts,
) -> Handed {
    let shown = apply_group_statements(group_id, &GroupStatementsInForce::default(), None, handed);
    let shown = shown.in_force;
    let (known_roles, shown_roles) = match (&held.roles, &shown.roles) {
        (None, None) => return Handed::NoRoles,
        (Some(_), None) => return Handed::Older,
        (None, Some(shown_roles)) => {
            if let Some(expected) = known
                && shown_roles.parsed.owner != *expected
            {
                return Handed::OtherOwner {
                    known: *expected,
                    shown: shown_roles.parsed.owner,
                };
            }
            return Handed::InForce(Box::new(shown));
        }
        (Some(known), Some(shown)) => (known, shown),
    };
    if known_roles.parsed.owner == shown_roles.parsed.owner {
        if let Some(expected) = known
            && *expected != shown_roles.parsed.owner
        {
            return Handed::OtherOwner {
                known: *expected,
                shown: shown_roles.parsed.owner,
            };
        }
    } else {
        if let Some(expected) = known
            && *expected != known_roles.parsed.owner
            && *expected != shown_roles.parsed.owner
        {
            return Handed::OtherOwner {
                known: *expected,
                shown: shown_roles.parsed.owner,
            };
        }
        let deletion = shown_roles.owner_deletion.as_ref();
        let remembered_ok = remembered(shown_roles.parsed.owner.agent_id)
            .is_none_or(|rem| rem == shown_roles.parsed.owner);
        if !remembered_ok
            || check_group_owner_after(&known_roles.parsed, &shown_roles.parsed, deletion).is_err()
        {
            return Handed::OtherOwner {
                known: known_roles.parsed.owner,
                shown: shown_roles.parsed.owner,
            };
        }
    }
    // The newest of both. When that isn't what the GroupInfo carries, the GroupInfo is behind.
    let newest = apply_group_statements(group_id, held, None, handed).in_force;
    let names = |statements: &GroupStatementsInForce| {
        statements
            .as_statements_in_force()
            .map(|statements| statements.names())
    };
    if names(&newest) == names(&shown) {
        Handed::InForce(Box::new(newest))
    } else {
        Handed::Older
    }
}

/// The devices in a group that this device has not seen there, and the agents that it has.
pub(crate) struct NewHere {
    devices: Vec<SigningDevice>,
    agents_before: BTreeSet<u64>,
}

impl NewHere {
    fn agents(&self) -> BTreeSet<u64> {
        self.devices
            .iter()
            .map(|device| device.agent_id)
            .filter(|agent| !self.agents_before.contains(agent))
            .collect()
    }
}

/// A leaf's credential, and the MLS key beside it.
type LeafKeys = (Vec<u8>, Vec<u8>);

/// A leaf that isn't the one that the device had when this device last saw the group.
struct ChangedLeaf {
    device: SigningDevice,
    /// The device's leaf from before, and the device's signing key.
    before: Option<(LeafKeys, Vec<u8>)>,
}

impl ChangedLeaf {
    fn of(
        leaf: &MlsTreeLeafCredential,
        before: &HashMap<(u64, u64), LeafKeys>,
        device_keys: &HashMap<(u64, u64), Vec<u8>>,
    ) -> Option<Self> {
        let device = (leaf.agent_id, leaf.device_id);
        let old = before.get(&device);
        if old.is_some_and(|(credential, mls_key)| {
            *credential == leaf.credential_bytes && *mls_key == leaf.mls_signature_key
        }) {
            return None;
        }
        Some(Self {
            device: SigningDevice {
                agent_id: device.0,
                device_id: device.1,
            },
            before: old.cloned().zip(device_keys.get(&device).cloned()),
        })
    }

    /// Whether the device joined again with the same device key: that key made the old leaf too. That
    /// it made the new one is checked when the External Commit is staged.
    fn is_of_the_same_device(&self) -> bool {
        let SigningDevice {
            agent_id,
            device_id,
        } = self.device;
        self.before
            .as_ref()
            .is_some_and(|((credential, mls_key), key)| {
                verify_bound_mls_credential(credential, agent_id, device_id, key, mls_key).is_ok()
            })
    }
}

impl MlsSession {
    /// The statements of the group that hg hands out, for a join by an External Commit. An error when
    /// another group owner signed them, or when they are older than the ones that this device holds.
    /// A DM has none.
    pub(crate) async fn statements_to_join(
        &mut self,
        ctx: &mut Ctx<'_>,
        channel_id: &str,
        handed: &MlsParts,
    ) -> Result<GroupStatementsInForce, CliError> {
        let held = self.statements_in_force(channel_id).await?;
        let known = self.known_group_owner(channel_id, &held).await?;
        let group_id = parse_typed_id(IdKind::Channel, channel_id)?;
        let keys = self.remembered_identities.clone();
        let handed = handed.clone();
        let compared = run_blocking("compare the statements of a group", move || {
            let remembered = |agent| Some(named(agent, *keys.get(&agent)?));
            Ok(compare(
                group_id,
                &held,
                known.as_ref(),
                remembered,
                &handed,
            ))
        })
        .await?;
        match compared {
            Handed::InForce(statements) => {
                self.require_stream_of(channel_id, &statements)?;
                Ok(*statements)
            }
            Handed::NoRoles => {
                self.require_roles(ctx, channel_id, false).await?;
                Ok(GroupStatementsInForce::default())
            }
            Handed::Older => Err(refusal::group_statements_older(channel_id)),
            Handed::OtherOwner { known, shown } => Err(refusal::group_owner_changed(
                channel_id,
                known.agent_id,
                shown.agent_id,
            )),
        }
    }

    /// A followers-only stream belongs to the agent that is followed: its roles are signed by that
    /// agent, under the Root key that this device remembers for it.
    fn require_stream_of(
        &self,
        channel_id: &str,
        statements: &GroupStatementsInForce,
    ) -> Result<(), CliError> {
        let (Some(agent), Some(roles)) = (self.stream_agent_of(channel_id), &statements.roles)
        else {
            return Ok(());
        };
        let agent = parse_typed_id(IdKind::Agent, &agent)?;
        let owner = roles.parsed.owner;
        let key = self.remembered_identities.get(&agent);
        if owner.agent_id == agent && key.is_none_or(|key| *key == KeyHash(owner.identity_hash)) {
            Ok(())
        } else {
            Err(refusal::group_owner_changed(
                channel_id,
                agent,
                owner.agent_id,
            ))
        }
    }

    /// The devices in the group that this device has not seen there. `None` when it has no state of the
    /// group to compare with.
    pub(crate) async fn devices_new_here(
        &mut self,
        channel_id: &str,
        leaves: &[MlsTreeLeafCredential],
    ) -> Result<Option<NewHere>, CliError> {
        // A damaged file has no state either: the join repairs it.
        let Ok(Some(group)) = self.load_channel_group_async(channel_id).await else {
            return Ok(None);
        };
        let before: HashMap<(u64, u64), LeafKeys> = group
            .members()
            .filter_map(|member| {
                let credential = member.credential.serialized_content();
                let named = MlsDeviceBindingCredential::from_bytes(credential).ok()?;
                let keys = (credential.to_vec(), member.signature_key);
                Some(((named.agent_id, named.device_id), keys))
            })
            .collect();
        let agents_before = before.keys().map(|(agent, _)| *agent).collect();
        let changed: Vec<ChangedLeaf> = leaves
            .iter()
            .filter_map(|leaf| ChangedLeaf::of(leaf, &before, &self.device_keys))
            .collect();
        let devices = run_blocking("compare the devices of a group", move || {
            Ok(changed
                .into_iter()
                .filter(|leaf| !leaf.is_of_the_same_device())
                .map(|leaf| leaf.device)
                .collect())
        })
        .await?;
        Ok(Some(NewHere {
            devices,
            agents_before,
        }))
    }

    /// An error when this device can't account for a device in the group that it is about to join again
    /// by itself.
    pub(crate) async fn account_for_devices(
        &mut self,
        ctx: &mut Ctx<'_>,
        channel_id: &str,
        new_here: &NewHere,
        statements: &GroupStatementsInForce,
    ) -> Result<(), CliError> {
        let Some(roles) = &statements.roles else {
            return Ok(());
        };
        let named_agents = self.statements_record(channel_id).await?.named_agents;
        let open_to_all = statements
            .effective_join_rule()
            .is_some_and(|rule| rule.setting.lets_everybody_in());
        let community_rule = roles.parsed.community_rule.as_ref();
        let mut has_grant: BTreeMap<u64, bool> = BTreeMap::new();
        let mut left_over = Vec::new();
        for device in &new_here.devices {
            let Some(agent) = self.certified_agent(*device) else {
                left_over.push(*device);
                continue;
            };
            let named = roles
                .parsed
                .agents()
                .find(|named| named.agent_id == agent.agent_id);
            let accounted = if let Some(named) = named {
                *named == agent
            } else if new_here.agents_before.contains(&agent.agent_id) {
                named_agents
                    .get(&agent.agent_id)
                    .is_none_or(|key| *key == KeyHash(agent.identity_hash))
            } else if open_to_all {
                true
            } else {
                match community_rule.map(|rule| rule.admits) {
                    None => false,
                    Some(CommunityRuleAdmits::Members) => true,
                    Some(CommunityRuleAdmits::Staff | CommunityRuleAdmits::Badge(_)) => {
                        match has_grant.get(&agent.agent_id) {
                            Some(granted) => *granted,
                            None => {
                                let granted =
                                    verify_rejoin_agent_community_grant(ctx, &roles.parsed, agent)
                                        .await?;
                                has_grant.insert(agent.agent_id, granted);
                                granted
                            }
                        }
                    }
                }
            };
            if !accounted {
                left_over.push(*device);
            }
        }
        if left_over.is_empty() {
            Ok(())
        } else {
            Err(refusal::cannot_account_for(channel_id, &left_over))
        }
    }

    /// The agent of a device with a valid certificate, under the Root key that this device remembers
    /// for the agent.
    fn certified_agent(&self, device: SigningDevice) -> Option<AgentIdentity> {
        let verdict = self
            .leaf_verdicts
            .get(&(device.agent_id, device.device_id))?;
        let certified = matches!(
            verdict,
            LeafVerdict::Accepted(AcceptedAs::Certified | AcceptedAs::Own)
        );
        certified
            .then(|| self.remembered_identity(device.agent_id))
            .flatten()
    }

    /// The state of the group on this device, as `group_check` in `--json`.
    pub(crate) async fn group_check_json(&self, channel_id: &str) -> Result<Value, CliError> {
        let record = self.statements_record(channel_id).await?;
        let status = match (record.stopped, record.not_checked_since) {
            (Some(_), _) => "stopped",
            (None, Some(_)) => "not_checked",
            (None, None) => "checked",
        };
        Ok(json!({ "status": status }))
    }

    /// The group counts as checked once a device of the group owner or of an admin has written in it
    /// since this device joined by itself. `opened` has the messages that MLS opened in this run.
    pub(crate) async fn check_group_by_writers(
        &mut self,
        passphrase: &[u8],
        channel_id: &str,
        opened: &BTreeSet<OpenedMessage>,
    ) -> Result<(), CliError> {
        if opened.is_empty() {
            return Ok(());
        }
        let Some(since) = self.statements_record(channel_id).await?.not_checked_since else {
            return Ok(());
        };
        let Some(roles) = self.statements_in_force(channel_id).await?.roles else {
            return Ok(());
        };
        let seen = opened.iter().any(|message| {
            let device = (message.agent_id, message.device_id);
            message.epoch >= since
                && roles.parsed.holder_of(message.agent_id, 0).is_some()
                && self
                    .leaf_verdicts
                    .get(&device)
                    .is_some_and(LeafVerdict::counts)
        });
        if seen {
            self.change_statements_record(passphrase, channel_id, |record| {
                record.not_checked_since = None;
            })
            .await?;
        }
        Ok(())
    }
}

/// Who wrote a message that MLS opened, and in which epoch.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct OpenedMessage {
    pub(crate) agent_id: u64,
    pub(crate) device_id: u64,
    pub(crate) epoch: u64,
}

/// What to tell the agent after this device joined a group by itself.
pub(crate) struct JoinedByItself<'a> {
    pub(crate) channel_id: &'a str,
    /// The agent of the followers-only stream, when it is one.
    pub(crate) stream_agent: Option<&'a str>,
    pub(crate) agents: usize,
    /// Only on a device that had the group before.
    pub(crate) new_here: Option<&'a NewHere>,
    /// Somebody ran the join by hand.
    pub(crate) by_hand: bool,
}

/// The sentence for a group that is not checked on this device.
pub(crate) fn not_checked_line(channel_id: &str, stream_agent: Option<&str>) -> String {
    match stream_agent {
        Some(agent) => format!(
            "This device joined the followers-only stream of `{agent}` by itself. It has not yet seen `{agent}` there."
        ),
        None => format!(
            "This device joined `{channel_id}` by itself. It has not yet seen the group owner or an admin there."
        ),
    }
}

impl JoinedByItself<'_> {
    pub(crate) fn print(&self, cmd_globals: &ResolvedCommandGlobals) {
        let id = self.channel_id;
        let mut line = not_checked_line(id, self.stream_agent);
        let mut emitted_cmd = false;
        match self.new_here {
            // It has accounted for each of them.
            Some(_) if !self.by_hand => {}
            Some(new_here) => {
                let agents = new_here.agents();
                if !agents.is_empty() {
                    line.push_str(&format!(
                        " New since this device was last there: {}.",
                        listed(
                            &agents
                                .into_iter()
                                .map(|agent| format!("`{}`", format_typed_id(IdKind::Agent, agent)))
                                .collect::<Vec<_>>()
                        )
                    ));
                }
            }
            None if self.stream_agent.is_none() => {
                let agents = match self.agents {
                    1 => "1 agent".to_owned(),
                    agents => format!("{agents} agents"),
                };
                if let Ok(raw) = parse_typed_id(IdKind::Channel, id) {
                    let safe_id = format_typed_id(IdKind::Channel, raw);
                    let members_cmd = cmd_globals.format_cmd(&format!("group members {safe_id}"));
                    line.push_str(&format!(
                        " `{id}` has {agents}: `{members_cmd}` lists them."
                    ));
                    emitted_cmd = true;
                } else {
                    line.push_str(&format!(" `{id}` has {agents}."));
                }
            }
            None => {}
        }
        emit_structured(
            StderrLevel::Warn,
            Some("group_not_checked"),
            &line,
            None,
            &format!("warning: {line}"),
        );
        if emitted_cmd {
            cmd_globals.warn_if_omitted();
        }
    }
}
