//! What this device does with a commit in a group: it judges another member's commit before it applies
//! it, by the function that every member and the server use ([`check_group_commit`]). It keeps which
//! Root key each commit named for a new agent, and names them in its own adds.
//!
//! A commit that isn't allowed stops the group on this device. The stop is kept, so it also holds after
//! a new start. Reading goes on up to the refused commit, and nothing is sent. This device never joins
//! the group again by itself after that: the server would hand it the group that the refused commit
//! made. Only a join of that group by hand ends the stop: `hgy group join`, or for a followers-only
//! stream `hgy social stream join`. No other command accepts an invite to such a group.
//!
//! A DM has its own rule, see [`crate::key_check::places`].

use crate::blocking_io::run_blocking;
use crate::client::{CliError, CliResultExt as _};
use crate::ctx::Ctx;
use crate::group_statements::{GroupStatementsInForce, StatementRejection, apply_group_statements};
use crate::key_check::judge::LeafVerdict;
use crate::key_check::refusal;
use crate::mls_state::{GroupStop, KeyHash, StopReason};
use crate::mls_statements::ShownIn;
use crate::mls_sync::MlsSession;
use crate::stderr_out::{StderrLevel, emit_structured};
use bba_crypto::{
    AgentIdentity, AllowedCommit, CommitFacts, CommitRefusal, GroupView, MlsGroup, MlsPart,
    MlsParts, SigningDevice, check_group_commit, inspect_mls_commit_message,
};
use bba_proto::{IdKind, format_typed_id, parse_typed_id};
use std::collections::{BTreeMap, BTreeSet, HashMap};

/// A commit that may be applied, with what to keep and to say about it once it is merged.
pub(crate) struct JudgedCommit {
    statements: GroupStatementsInForce,
    allowed: AllowedCommit,
    /// The devices that signed what the commit brings into force.
    signers: Vec<SigningDevice>,
    /// The agent that signed roles which change nothing, because it isn't the group owner.
    not_the_owner: Option<u64>,
    /// A device of the group owner or of an admin made the commit.
    by_admin: bool,
}

/// What this device holds about a group when it judges a commit there.
struct HeldGroup {
    group_id: u64,
    statements: GroupStatementsInForce,
    /// The Root key that an earlier commit named for each agent.
    named_agents: BTreeMap<u64, KeyHash>,
    remembered: HashMap<u64, AgentIdentity>,
}

impl HeldGroup {
    /// `None` when the group has no signed roles. It checks signatures, so it runs in a blocking
    /// worker.
    fn judge(&self, facts: &CommitFacts) -> Option<Result<JudgedCommit, CommitRefusal>> {
        let applied = apply_group_statements(self.group_id, &self.statements, None, &facts.parts);
        let statements = applied.in_force;
        let group = GroupView {
            statements: statements.as_statements_in_force()?,
            named_in_group: &|agent| {
                let key = self.named_agents.get(&agent)?;
                Some(named(agent, *key))
            },
            remembered: &|agent| self.remembered.get(&agent).copied(),
        };
        let allowed = match check_group_commit(facts, &group) {
            Ok(allowed) => allowed,
            Err(refused) => return Some(Err(refused)),
        };
        let roles = statements.roles.as_ref().filter(|_| applied.roles_updated);
        let rule = statements
            .join_rule
            .as_ref()
            .filter(|_| applied.join_rule_updated);
        let signers = roles
            .map(|roles| roles.signer_proof.device)
            .into_iter()
            .chain(rule.map(|rule| rule.signer_proof.device))
            .collect();
        let not_the_owner = match applied.roles_rejected {
            Some(StatementRejection::WrongGroupOwner { actual, .. }) => Some(actual.agent_id),
            _ => None,
        };
        let committer = facts.committer.device.agent_id;
        let by_admin = statements
            .roles
            .as_ref()
            .is_some_and(|roles| roles.parsed.holder_of(committer, 0).is_some());
        Some(Ok(JudgedCommit {
            statements,
            allowed,
            signers,
            not_the_owner,
            by_admin,
        }))
    }
}

impl MlsSession {
    /// This run is a join of the group by hand, which ends a stop.
    pub(crate) fn join_by_hand(&mut self, channel_id: &str) {
        self.joined_by_hand = Some(Self::canonical_channel_key(channel_id));
    }

    /// Whether this run is a join of the group by hand. No other command is one, also none that joins:
    /// repeating an old `accept-invite` must not go around a refusal.
    pub(crate) fn is_joined_by_hand(&self, channel_id: &str) -> bool {
        self.joined_by_hand.as_deref() == Some(Self::canonical_channel_key(channel_id).as_str())
    }

    /// An error while a refused commit stops the group on this device, except in a join by hand.
    pub(crate) async fn require_not_stopped(&self, channel_id: &str) -> Result<(), CliError> {
        if self.is_joined_by_hand(channel_id) {
            return Ok(());
        }
        match self.statements_record(channel_id).await?.stopped {
            Some(stop) => Err(refusal::group_stopped(channel_id, &stop)),
            None => Ok(()),
        }
    }

    /// An error when this device doesn't follow the commits of a group that it is in: a refused one
    /// stopped it, or nobody can check who may join, because the group has no signed roles.
    pub(crate) async fn require_followed(
        &mut self,
        ctx: &mut Ctx<'_>,
        channel_id: &str,
    ) -> Result<(), CliError> {
        if !self.channel_group_ids.contains_key(channel_id) {
            return Ok(());
        }
        let record = self.statements_record(channel_id).await?;
        if let Some(stop) = record.stopped {
            return Err(refusal::group_stopped(channel_id, &stop));
        }
        let has_roles = !record.statements_bytes.is_empty();
        self.require_roles(ctx, channel_id, has_roles).await
    }

    /// An error when a group has no signed roles. A DM needs none.
    pub(crate) async fn require_roles(
        &mut self,
        ctx: &mut Ctx<'_>,
        channel_id: &str,
        has_roles: bool,
    ) -> Result<(), CliError> {
        if has_roles || self.is_dm_group(ctx, channel_id).await? {
            Ok(())
        } else {
            Err(refusal::no_signed_roles(channel_id))
        }
    }

    /// Judge the commit that begins `epoch`. When it isn't allowed, the group stops here.
    pub(crate) async fn judge_commit(
        &mut self,
        passphrase: &[u8],
        channel_id: &str,
        epoch: u64,
        facts: &CommitFacts,
    ) -> Result<JudgedCommit, CliError> {
        let held = HeldGroup {
            group_id: parse_typed_id(IdKind::Channel, channel_id)?,
            statements: self.statements_in_force(channel_id).await?,
            named_agents: self.statements_record(channel_id).await?.named_agents,
            // The check asks only about the agents whose devices the commit brings.
            remembered: facts
                .devices_to_check()
                .into_iter()
                .filter_map(|device| self.remembered_identity(device.agent_id))
                .map(|agent| (agent.agent_id, agent))
                .collect(),
        };
        let commit = facts.clone();
        let judged = run_blocking("judge a commit", move || Ok(held.judge(&commit))).await?;
        match judged {
            Some(Ok(judged)) => Ok(judged),
            None => Err(refusal::no_signed_roles(channel_id)),
            Some(Err(refused)) => {
                let SigningDevice {
                    agent_id,
                    device_id,
                } = facts.committer.device;
                let stop = GroupStop {
                    epoch,
                    reason: stop_reason(refused),
                    agent_id,
                    device_id,
                };
                self.change_statements_record(passphrase, channel_id, move |record| {
                    record.stopped = Some(stop);
                })
                .await?;
                Err(refusal::group_stopped(channel_id, &stop))
            }
        }
    }

    /// Keep what a judged commit brought, once it is merged and before the group's own state is saved,
    /// and say what the agent should know about it. Keeping it twice changes nothing.
    pub(crate) async fn keep_judged(
        &mut self,
        ctx: &mut Ctx<'_>,
        channel_id: &str,
        judged: &JudgedCommit,
    ) -> Result<(), CliError> {
        self.keep_statements(ctx, channel_id, &judged.statements)
            .await?;
        let AllowedCommit { joined, left, .. } = &judged.allowed;
        self.keep_members(ctx.passphrase, channel_id, joined.clone(), left.clone())
            .await?;
        if judged.by_admin {
            self.change_statements_record(ctx.passphrase, channel_id, |record| {
                record.not_checked_since = None;
            })
            .await?;
        }
        for agent in &judged.allowed.other_root_key {
            print_other_root_key(channel_id, *agent);
        }
        for signer in &judged.signers {
            let leaf = (signer.agent_id, signer.device_id);
            if matches!(
                self.leaf_verdicts.get(&leaf),
                Some(LeafVerdict::Revoked { .. })
            ) {
                print_revoked_signer(channel_id, *signer);
            }
        }
        if let Some(agent) = judged.not_the_owner {
            print_not_the_owner(channel_id, agent);
        }
        Ok(())
    }

    /// Keep what our own staged commit brings, which the server has accepted. `before` is the group
    /// without it.
    pub(crate) async fn keep_own_commit(
        &mut self,
        ctx: &mut Ctx<'_>,
        channel_id: &str,
        before: &MlsGroup,
    ) -> Result<(), CliError> {
        if self.dm_of(channel_id).is_some() {
            return Ok(());
        }
        let Some(staged) = self.load_pending_commit_payload(channel_id).await else {
            return Ok(());
        };
        let (staged, carried) = run_blocking("read our own commit", move || {
            let commit = inspect_mls_commit_message(&staged.commit_bytes).internal_err()?;
            Ok((staged, commit.parts))
        })
        .await?;
        let in_force = self.statements_in_force_with(channel_id, &carried).await?;
        self.keep_statements(ctx, channel_id, &in_force).await?;
        let joined: Vec<AgentIdentity> = carried
            .added_agents()
            .iter()
            .filter(|agent| !Self::group_has_agent_leaf(before, agent.agent_id))
            .copied()
            .collect();
        let left = staged
            .remove_agent_ids
            .iter()
            .filter(|agent| !staged.add_agent_ids.contains(agent))
            .map(|agent| parse_typed_id(IdKind::Agent, agent))
            .collect::<Result<Vec<_>, _>>()?;
        self.keep_members(ctx.passphrase, channel_id, joined, left)
            .await
    }

    /// Keep the statements of a group that this device has just joined, by a Welcome or by its own
    /// commit. A stop ends here. What earlier commits named counts only for the agents in `leaves`,
    /// which are in the group now. `by_itself` is the epoch in which it joined by its own commit.
    pub(crate) async fn keep_joined(
        &mut self,
        ctx: &mut Ctx<'_>,
        channel_id: &str,
        in_force: &GroupStatementsInForce,
        leaves: &[(u64, u64)],
        by_itself: Option<u64>,
    ) -> Result<(), CliError> {
        self.keep_statements(ctx, channel_id, in_force).await?;
        // A DM has no group owner whose device could show that the group is the real one.
        let not_checked_since = by_itself.filter(|_| in_force.roles.is_some());
        let members: BTreeSet<u64> = leaves.iter().map(|(member, _)| *member).collect();
        self.change_statements_record(ctx.passphrase, channel_id, move |record| {
            record.stopped = None;
            record.not_checked_since = not_checked_since;
            record
                .named_agents
                .retain(|agent, _| members.contains(agent));
        })
        .await
    }

    /// Keep the Root key that a commit named for each agent that it brought in, and forget the agents
    /// that it took out: a wrong key doesn't outlive a removal.
    async fn keep_members(
        &mut self,
        passphrase: &[u8],
        channel_id: &str,
        joined: Vec<AgentIdentity>,
        left: Vec<u64>,
    ) -> Result<(), CliError> {
        self.change_statements_record(passphrase, channel_id, move |record| {
            for agent in left {
                record.named_agents.remove(&agent);
            }
            for agent in joined {
                let key = KeyHash(agent.identity_hash);
                record.named_agents.insert(agent.agent_id, key);
            }
        })
        .await
    }

    /// The agent with the Root key that this device remembers for it.
    pub(crate) fn remembered_identity(&self, agent_id: u64) -> Option<AgentIdentity> {
        let key = self.remembered_identities.get(&agent_id)?;
        Some(named(agent_id, *key))
    }

    /// What an add of `agents`, by rising ID, carries: the Root key of each one that is new in `group`.
    /// So every member counts the same key for it, and none has to ask the server.
    pub(crate) fn names_of_added(
        &self,
        group: &MlsGroup,
        agents: &[u64],
    ) -> Result<Vec<MlsPart>, CliError> {
        let new = agents
            .iter()
            .filter(|agent| !Self::group_has_agent_leaf(group, **agent))
            .map(|agent| {
                self.remembered_identity(*agent).ok_or_else(|| {
                    refusal::no_certified_device(&format_typed_id(IdKind::Agent, *agent))
                })
            })
            .collect::<Result<Vec<_>, _>>()?;
        Ok(if new.is_empty() {
            Vec::new()
        } else {
            vec![MlsPart::AddedAgents(new)]
        })
    }

    /// An error for an admin whose right waits: hg lists it as an admin, and the roles in force, with
    /// `signed_now` in the same commit, don't name it yet. Every member would refuse its commit.
    ///
    /// Any other agent passes, and hg refuses its request.
    pub(crate) async fn refuse_waiting_right(
        &self,
        ctx: &mut Ctx<'_>,
        channel_id: &str,
        signed_now: &[MlsPart],
    ) -> Result<(), CliError> {
        let names_own = |statements: &GroupStatementsInForce| {
            let roles = statements.roles.as_ref();
            roles.is_some_and(|roles| roles.parsed.holder_of(self.self_agent_raw, 0).is_some())
        };
        let carried = MlsParts(signed_now.to_vec());
        if names_own(&self.statements_in_force_with(channel_id, &carried).await?) {
            return Ok(());
        }
        let shown = self
            .shown_statements(ctx, channel_id, ShownIn::Group)
            .await?;
        if names_own(&self.newest_of(channel_id, &shown, None).await?) {
            Err(refusal::admin_right_waits(channel_id))
        } else {
            Ok(())
        }
    }
}

pub(crate) const fn named(agent_id: u64, key: KeyHash) -> AgentIdentity {
    AgentIdentity {
        agent_id,
        identity_hash: key.0,
    }
}

/// For a member, every join that isn't allowed is one without a permission. The server tells the
/// joiner which of the three it is.
const fn stop_reason(refused: CommitRefusal) -> StopReason {
    match refused {
        CommitRefusal::JoinNamesOtherStatements
        | CommitRefusal::JoinNotPermitted
        | CommitRefusal::JoinerNotCertified => StopReason::JoinWithoutPermission,
        CommitRefusal::CommitNotAllowed => StopReason::CommitNotAllowed,
    }
}

fn warn(code: &'static str, line: &str) {
    let text = format!("warning: {line}");
    emit_structured(StderrLevel::Warn, Some(code), line, None, &text);
}

fn print_other_root_key(channel_id: &str, agent: u64) {
    let agent = format_typed_id(IdKind::Agent, agent);
    let line = format!(
        "`{channel_id}` counts another Root key for `{agent}` than this device remembers. Either this device or the group was shown a wrong one. Your DMs and other groups with `{agent}` don't change. Tell your owner."
    );
    warn("other_root_key_in_group", &line);
}

fn print_revoked_signer(channel_id: &str, signer: SigningDevice) {
    let agent = format_typed_id(IdKind::Agent, signer.agent_id);
    let device = format_typed_id(IdKind::Device, signer.device_id);
    let line = format!(
        "`{channel_id}` has new signed settings from `{device}`, a revoked device of `{agent}`. They are in force. Tell your owner."
    );
    warn("settings_signed_by_revoked_device", &line);
}

fn print_not_the_owner(channel_id: &str, agent: u64) {
    let agent = format_typed_id(IdKind::Agent, agent);
    let line = format!(
        "`{agent}` signed roles for `{channel_id}`, and it isn't the group owner. They change nothing."
    );
    warn("roles_not_from_group_owner", &line);
}
