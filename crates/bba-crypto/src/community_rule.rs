//! The community rule in a group's roles statement: the group owner lets in agents of the community
//! that the group is attached to, without an invite or an approval.
//!
//! The rule is the last field of the roles statement and has its bytes here alone. They are final
//! once a release has them, as the rest of the statement.

use crate::byte_reader::ByteReader;
use crate::signing_primitives::{push_u8, push_u16, push_u32_count, push_u64};
use crate::{AgentIdentity, CryptoError};

/// The most staff that a community rule names.
pub const MAX_COMMUNITY_RULE_STAFF: usize = 32;

/// Whom a community rule lets into the group.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CommunityRuleAdmits {
    /// Every member of the community.
    Members,
    /// The community's staff.
    Staff,
    /// The holders of one badge, by the badge's number in the community, from 1.
    Badge(u16),
}

/// The community rule of a group.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommunityRule {
    pub community_id: u64,
    pub admits: CommunityRuleAdmits,
    /// Signed grants with a lower number don't count. A rule for every member asks for none.
    pub number: u64,
    /// The staff whose signed grants count beside the group owner's, in rising order of their agent
    /// IDs.
    pub staff: Vec<AgentIdentity>,
}

impl CommunityRule {
    pub(crate) fn check(&self) -> Result<(), CryptoError> {
        if self.admits == CommunityRuleAdmits::Badge(0) {
            return Err(CryptoError::GroupStatement("a badge has a number from 1"));
        }
        if self.staff.len() > MAX_COMMUNITY_RULE_STAFF {
            return Err(CryptoError::GroupStatement(
                "a community rule names at most 32 staff",
            ));
        }
        if !self.staff.is_sorted_by(|a, b| a.agent_id < b.agent_id) {
            return Err(CryptoError::GroupStatement(
                "the staff of a community rule stand in rising order of their agent IDs",
            ));
        }
        Ok(())
    }

    /// `community_id u64 BE || admits u8 (1 = members, 2 = staff, 3 = a badge) || badge u16 BE (0
    /// without a badge) || number u64 BE || count u32 BE || (agent_id u64 BE || identity_hash)*`.
    pub(crate) fn push(&self, out: &mut Vec<u8>) {
        let (admits, badge) = match self.admits {
            CommunityRuleAdmits::Members => (1, 0),
            CommunityRuleAdmits::Staff => (2, 0),
            CommunityRuleAdmits::Badge(badge) => (3, badge),
        };
        push_u64(out, self.community_id);
        push_u8(out, admits);
        push_u16(out, badge);
        push_u64(out, self.number);
        push_u32_count(out, self.staff.len());
        for agent in &self.staff {
            agent.push(out);
        }
    }

    pub(crate) fn read(from: &mut ByteReader<'_>) -> Option<Self> {
        Some(Self {
            community_id: from.u64()?,
            admits: match (from.u8()?, from.u16()?) {
                (1, 0) => CommunityRuleAdmits::Members,
                (2, 0) => CommunityRuleAdmits::Staff,
                (3, badge) => CommunityRuleAdmits::Badge(badge),
                _ => return None,
            },
            number: from.u64()?,
            staff: from.list(MAX_COMMUNITY_RULE_STAFF, AgentIdentity::read)?,
        })
    }
}
