//! What a member decides about a commit in a group: may this agent do this, and is the device a
//! certified one. A commit for which the answer isn't shown is refused.
//!
//! **Every member must decide the same,** or members can no longer read each other. So the decision
//! uses only what all of them have: the commit with what it carries, the group's leaves, and the two
//! statements in force. It asks no server and reads no clock. The server refuses by the same
//! function, so that an honest server never passes a commit at which the members would stop.
//!
//! One thing that only this device has comes in where nothing better exists: the Root key that it
//! remembers for an agent that was in the group before this device joined.
//!
//! One thing is not decided here: whether a device that an admin adds has a certificate. The commit
//! doesn't carry it, and members that ask the server at different times could differ. Such a leaf is
//! applied, and the reader shows it as unverified.

use crate::{
    AgentIdentity, CommitFacts, CommitLeaf, CommunityRule, CommunityRuleAdmits, GroupJoinRule,
    JoinSetting, SigningDevice, StatementsInForce,
};
use std::collections::BTreeSet;

/// What a member holds about the group when it judges a commit.
pub struct GroupView<'a> {
    /// The statements in force after the ones that the commit itself carries.
    pub statements: StatementsInForce<'a>,
    /// The identity that an earlier commit of this group named for an agent that is in it.
    pub named_in_group: &'a dyn Fn(u64) -> Option<AgentIdentity>,
    /// The identity that this device remembers for an agent.
    pub remembered: &'a dyn Fn(u64) -> Option<AgentIdentity>,
}

/// Why a commit must not be applied.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CommitRefusal {
    /// A device joined by itself and named other statements than the ones in force, or none. So it was
    /// given wrong ones.
    JoinNamesOtherStatements,
    /// A device joined by itself, and nothing in the statements in force lets its agent do that.
    JoinNotPermitted,
    /// A device joined by itself without a valid certificate under the Root key that counts for its
    /// agent.
    JoinerNotCertified,
    /// A member committed that is no admin, showed no valid certificate, or added an agent without
    /// naming its Root key.
    CommitNotAllowed,
}

/// A commit that a member applies, and what to keep and to say about it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AllowedCommit {
    /// Each agent that had no leaf before the commit and has one after it, by rising agent ID, with
    /// the Root key that counts for it in this group from now on.
    pub joined: Vec<AgentIdentity>,
    /// Each agent that had a leaf before the commit and has none after it, by rising agent ID.
    pub left: Vec<u64>,
    /// Each agent whose Root key in this group is another one than this device remembers, by rising
    /// agent ID. The key of the group counts here.
    pub other_root_key: Vec<u64>,
}

/// Judge one commit. See the head of this file for what may decide.
pub fn check_group_commit(
    facts: &CommitFacts,
    group: &GroupView<'_>,
) -> Result<AllowedCommit, CommitRefusal> {
    let judge = Judge {
        facts,
        group,
        committer: certified_committer(facts),
    };
    if facts.external {
        judge.check_join()?;
    } else {
        judge.check_members_commit()?;
    }
    let (joined, left) = judge.changes();
    // If an add named no Root key for a new agent, each member would look the agent up by itself, and
    // they could differ. A device that joins by itself has shown its own.
    let joined = joined
        .into_iter()
        .map(|agent_id| judge.identity_of_new(agent_id))
        .collect::<Option<Vec<_>>>()
        .ok_or(CommitRefusal::CommitNotAllowed)?;
    Ok(AllowedCommit {
        other_root_key: judge.other_root_keys(&joined),
        joined,
        left,
    })
}

/// The agent that the committing device proves to belong to: the key in its proof made the
/// committer's leaf, and its certificate is valid under the Root key that the proof carries.
fn certified_committer(facts: &CommitFacts) -> Option<AgentIdentity> {
    let proof = facts.parts.proof_of(facts.committer.device)?;
    let agent = proof.claimed_agent();
    (facts.committer.is_signed_by(&proof.signing_pubkey) && proof.verify(&agent).is_ok())
        .then_some(agent)
}

struct Judge<'a> {
    facts: &'a CommitFacts,
    group: &'a GroupView<'a>,
    /// See [`certified_committer`]. Whether this Root key is the right one for the agent is decided
    /// by comparing it.
    committer: Option<AgentIdentity>,
}

impl Judge<'_> {
    /// Only the group owner and the admins commit as members, and any of the rights is enough for it.
    fn check_members_commit(&self) -> Result<(), CommitRefusal> {
        let agent_id = self.facts.committer.device.agent_id;
        let admin = self.group.statements.roles.0.holder_of(agent_id, 0);
        if admin.is_some() && admin == self.committer.as_ref() {
            Ok(())
        } else {
            Err(CommitRefusal::CommitNotAllowed)
        }
    }

    /// Whether a device may join by itself.
    fn check_join(&self) -> Result<(), CommitRefusal> {
        let agent_id = self.facts.committer.device.agent_id;
        if self.facts.parts.statement_names() != Some(&self.group.statements.names()) {
            return Err(CommitRefusal::JoinNamesOtherStatements);
        }
        if self.puts_itself_back() {
            return Ok(());
        }
        let Some(committer) = self.committer else {
            return Err(CommitRefusal::JoinerNotCertified);
        };
        let counts = if self.has_leaf_before(agent_id) {
            self.identity_of_present(agent_id)
        } else if self.may_join_as_new(&committer) {
            self.identity_of_new(agent_id)
        } else {
            return Err(CommitRefusal::JoinNotPermitted);
        };
        if counts.is_none_or(|agent| agent == committer) {
            Ok(())
        } else {
            Err(CommitRefusal::JoinerNotCertified)
        }
    }

    /// The commit removes a leaf of the same device, and the device key in the commit signed both
    /// leaves. The group's own state proves this, without a certificate.
    fn puts_itself_back(&self) -> bool {
        let new_leaf = &self.facts.committer;
        let old_leaf = |leaf: &&CommitLeaf| leaf.device == new_leaf.device;
        let Some(key) = self.facts.parts.key_of(new_leaf.device) else {
            return false;
        };
        self.facts
            .removed
            .iter()
            .find(old_leaf)
            .is_some_and(|old| old.is_signed_by(&key.signing_pubkey))
            && new_leaf.is_signed_by(&key.signing_pubkey)
    }

    /// Whether an agent that isn't in the group may join it by itself.
    fn may_join_as_new(&self, agent: &AgentIdentity) -> bool {
        let statements = &self.group.statements;
        let roles = statements.roles.0;
        let rule = statements.join_rule.map(|(rule, _)| rule);
        roles.holder_of(agent.agent_id, 0).is_some()
            || rule.is_some_and(|rule| lets_everybody_in(rule) || self.shows_a_link_of(rule, agent))
            || (roles.community_rule.as_ref())
                .is_some_and(|rule| self.fits_community_rule(rule, agent))
    }

    /// Whether the joining device holds the secret of a link that the join rule names.
    fn shows_a_link_of(&self, rule: &GroupJoinRule, agent: &AgentIdentity) -> bool {
        let device_id = self.facts.committer.device.device_id;
        let link = self.facts.parts.link_proof();
        link.is_some_and(|link| link.verify(rule, agent, device_id).is_ok())
    }

    /// Whether the community rule lets the joining agent in. For every member of the community, who
    /// qualifies is the server's word. A rule for staff or for a badge asks for a signed grant that
    /// counts under the roles statement in force.
    fn fits_community_rule(&self, rule: &CommunityRule, agent: &AgentIdentity) -> bool {
        match rule.admits {
            CommunityRuleAdmits::Members => true,
            CommunityRuleAdmits::Staff | CommunityRuleAdmits::Badge(_) => {
                let Some(grant) = self.facts.parts.community_grant() else {
                    return false;
                };
                let Ok(signer) = grant.grant_signer() else {
                    return false;
                };
                let Some(signer_proof) = self.facts.parts.proof_of(signer) else {
                    return false;
                };
                let Some(joiner_proof) = self.facts.parts.proof_of(self.facts.committer.device)
                else {
                    return false;
                };
                self.group
                    .statements
                    .roles
                    .0
                    .verify_joiner_grant(grant, signer_proof, joiner_proof)
                    .is_ok_and(|verified| verified.agent == *agent)
            }
        }
    }

    fn named_by_roles(&self, agent_id: u64) -> Option<AgentIdentity> {
        let mut agents = self.group.statements.roles.0.agents();
        agents.find(|agent| agent.agent_id == agent_id).copied()
    }

    /// Which Root key counts for an agent that had a leaf before the commit. `None` when this device
    /// meets the agent here for the first time: then the one that its device shows counts.
    fn identity_of_present(&self, agent_id: u64) -> Option<AgentIdentity> {
        self.named_by_roles(agent_id)
            .or_else(|| (self.group.named_in_group)(agent_id))
            .or_else(|| (self.group.remembered)(agent_id))
    }

    /// Which Root key counts for an agent that this commit brings in. What this device remembers
    /// decides nothing here, because the other members don't have it.
    fn identity_of_new(&self, agent_id: u64) -> Option<AgentIdentity> {
        self.named_by_roles(agent_id).or_else(|| {
            if self.facts.external {
                return self.committer;
            }
            let mut added = self.facts.parts.added_agents().iter();
            added.find(|agent| agent.agent_id == agent_id).copied()
        })
    }

    fn other_root_keys(&self, joined: &[AgentIdentity]) -> Vec<u64> {
        let agents: BTreeSet<u64> = joined
            .iter()
            .chain(&self.committer)
            .filter(|agent| {
                (self.group.remembered)(agent.agent_id).is_some_and(|known| known != **agent)
            })
            .map(|agent| agent.agent_id)
            .collect();
        agents.into_iter().collect()
    }

    fn has_leaf_before(&self, agent_id: u64) -> bool {
        self.facts
            .devices_before
            .iter()
            .any(|device| device.agent_id == agent_id)
    }

    /// The agents that have a leaf only after the commit, and the ones that have one only before it.
    /// An agent whose last leaf goes while another device of it comes was never out of the group.
    fn changes(&self) -> (Vec<u64>, Vec<u64>) {
        let facts = self.facts;
        let agents = |devices: &mut dyn Iterator<Item = SigningDevice>| -> BTreeSet<u64> {
            devices.map(|device| device.agent_id).collect()
        };
        let is_removed =
            |device: &SigningDevice| facts.removed.iter().any(|leaf| leaf.device == *device);
        let before = agents(&mut facts.devices_before.iter().copied());
        let stay = facts
            .devices_before
            .iter()
            .copied()
            .filter(|d| !is_removed(d));
        let come = facts.added.iter().map(|leaf| leaf.device);
        let joins = facts.external.then_some(facts.committer.device);
        let after = agents(&mut stay.chain(come).chain(joins));
        (
            after.difference(&before).copied().collect(),
            before.difference(&after).copied().collect(),
        )
    }
}

/// Whether anybody may join by itself. In a paid stream the server checks the payment.
fn lets_everybody_in(rule: &GroupJoinRule) -> bool {
    match rule.setting {
        JoinSetting::Open | JoinSetting::StreamOpen | JoinSetting::StreamPaidSubscription => true,
        JoinSetting::InviteOnly
        | JoinSetting::RequestToJoin
        | JoinSetting::StreamApprovalRequired => false,
    }
}
