//! The signed grant: one agent is staff of a community, or holds one of its badges.
//!
//! A group can let in the staff of its community, or the holders of a badge, without an invite. The
//! joining agent then shows a signed grant. Every member checks it from the commit and the roles
//! statement in force, and asks the server for nothing. [`GroupRoles::verify_joiner_grant`] alone
//! decides whether a grant counts, so all members decide the same.
//!
//! The grant travels as the other statements do: the signed bytes with the signature beside them,
//! and the signer's proof as a part of its own.
//!
//! The bytes are final once a release has them. A later form needs a new label.

use crate::byte_reader::ByteReader;
use crate::group_statements::header;
use crate::signing_primitives::{push_u8, push_u16, push_u64};
use crate::{
    AgentIdentity, CommunityRuleAdmits, CryptoError, DeviceProof, GroupRoles, RootIdentity,
    SignedGroupStatement, SigningDevice,
};

/// Domain label of the signed grant.
pub const COMMUNITY_GRANT_V1_DOMAIN: &str = "bba-community-grant-v1";

/// What a grant gives.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CommunityGrantGives {
    /// The agent is staff of the community.
    Staff,
    /// The agent holds this badge, by the badge's number in the community, from 1.
    Badge(u16),
}

/// The signed grant.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommunityGrant {
    pub community_id: u64,
    pub gives: CommunityGrantGives,
    /// From 1. The grant counts under a community rule whose number isn't higher.
    pub number: u64,
    /// Who gets it. The identity hash ties the grant to one Root key.
    pub agent: AgentIdentity,
    pub signer: SigningDevice,
}

impl CommunityGrant {
    fn check(&self) -> Result<(), CryptoError> {
        if self.number == 0 {
            return Err(CryptoError::GroupStatement("a grant has a number from 1"));
        }
        if self.gives == CommunityGrantGives::Badge(0) {
            return Err(CryptoError::GroupStatement("a badge has a number from 1"));
        }
        Ok(())
    }

    /// The bytes that the signer's device signs, 118 in all:
    /// `HDR("bba-community-grant-v1") || community_id u64 BE || gives u8 (2 = staff, 3 = a badge) ||
    /// badge u16 BE (0 for staff) || number u64 BE || agent_id u64 BE || identity_hash (48 B) ||
    /// signer_agent_id u64 BE || signer_device_id u64 BE`.
    pub fn signed_bytes(&self) -> Result<Vec<u8>, CryptoError> {
        self.check()?;
        let (gives, badge) = match self.gives {
            CommunityGrantGives::Staff => (2, 0),
            CommunityGrantGives::Badge(badge) => (3, badge),
        };
        let mut out = header(COMMUNITY_GRANT_V1_DOMAIN);
        push_u64(&mut out, self.community_id);
        push_u8(&mut out, gives);
        push_u16(&mut out, badge);
        push_u64(&mut out, self.number);
        self.agent.push(&mut out);
        push_u64(&mut out, self.signer.agent_id);
        push_u64(&mut out, self.signer.device_id);
        Ok(out)
    }

    fn from_signed_bytes(bytes: &[u8]) -> Result<Self, CryptoError> {
        let read = || {
            let mut rest = ByteReader(bytes.strip_prefix(&*header(COMMUNITY_GRANT_V1_DOMAIN))?);
            let grant = Self {
                community_id: rest.u64()?,
                gives: match (rest.u8()?, rest.u16()?) {
                    (2, 0) => CommunityGrantGives::Staff,
                    (3, badge) => CommunityGrantGives::Badge(badge),
                    _ => return None,
                },
                number: rest.u64()?,
                agent: AgentIdentity::read(&mut rest)?,
                signer: SigningDevice {
                    agent_id: rest.u64()?,
                    device_id: rest.u64()?,
                },
            };
            rest.end_with(grant)
        };
        let grant = read().ok_or(CryptoError::GroupStatement("not a signed grant"))?;
        grant.check()?;
        Ok(grant)
    }

    /// Sign the grant with the device named in it.
    pub fn sign(&self, device: &RootIdentity) -> Result<SignedGroupStatement, CryptoError> {
        SignedGroupStatement::sign(self.signed_bytes()?, device)
    }
}

impl SignedGroupStatement {
    /// Who signed a grant, to find the signer's proof. Nothing is verified yet.
    pub fn grant_signer(&self) -> Result<SigningDevice, CryptoError> {
        CommunityGrant::from_signed_bytes(&self.signed_bytes).map(|grant| grant.signer)
    }

    /// Verify that this is a grant, signed by a certified device of `signer`. Whether that agent may
    /// give it, and whether it counts in a group, is not checked:
    /// see [`GroupRoles::verify_joiner_grant`].
    pub fn verify_grant(
        &self,
        signer: &AgentIdentity,
        proof: &DeviceProof,
    ) -> Result<CommunityGrant, CryptoError> {
        let grant = CommunityGrant::from_signed_bytes(&self.signed_bytes)?;
        if grant.signer.agent_id != signer.agent_id {
            return Err(CryptoError::GroupStatement(
                "another agent signed the grant",
            ));
        }
        self.verify_signer(signer, grant.signer.device_id, proof)?;
        Ok(grant)
    }
}

impl GroupRoles {
    /// Verify that `grant` lets the device of `joiner` into this group by its community rule. A grant
    /// counts when all of this holds:
    ///
    /// 1. A certified device of its signer signed it.
    /// 2. The signer is the group owner, or staff that the community rule names, under the Root key
    ///    that the roles statement names for it.
    /// 3. It is of the rule's community, and gives what the rule lets in.
    /// 4. Its number is not lower than the rule's.
    /// 5. It names the joining agent, and that agent's Root key certified the joining device.
    ///
    /// `self` must be the verified roles statement in force. That the joining leaf holds the key in
    /// `joiner` is for the caller to check, as [`DeviceProof`] says. Under a rule for every member no
    /// grant counts, because none is asked for.
    pub fn verify_joiner_grant(
        &self,
        grant: &SignedGroupStatement,
        signer: &DeviceProof,
        joiner: &DeviceProof,
    ) -> Result<CommunityGrant, CryptoError> {
        let grant = self.verify_grant_by_rule(grant, signer)?;
        joiner.verify(&grant.agent)?;
        Ok(grant)
    }

    /// Conditions 1 to 4 of [`Self::verify_joiner_grant`]: the grant counts in this group for the agent
    /// that it names. Whether the joining device belongs to that agent is for the caller to check.
    pub fn verify_grant_by_rule(
        &self,
        grant: &SignedGroupStatement,
        signer: &DeviceProof,
    ) -> Result<CommunityGrant, CryptoError> {
        let may_sign = self.may_sign(&CommunityGrant::from_signed_bytes(&grant.signed_bytes)?)?;
        grant.verify_grant(may_sign, signer)
    }

    /// Points 2 to 4 of [`Self::verify_joiner_grant`]. Returns who has to have signed the grant.
    fn may_sign(&self, grant: &CommunityGrant) -> Result<&AgentIdentity, CryptoError> {
        let refuse = |why| Err(CryptoError::GroupStatement(why));
        let Some(rule) = &self.community_rule else {
            return refuse("the group has no community rule");
        };
        let let_in = match rule.admits {
            CommunityRuleAdmits::Members => {
                return refuse("a rule for every member asks for no grant");
            }
            CommunityRuleAdmits::Staff => CommunityGrantGives::Staff,
            CommunityRuleAdmits::Badge(badge) => CommunityGrantGives::Badge(badge),
        };
        let Some(may_sign) = std::iter::once(&self.owner)
            .chain(&rule.staff)
            .find(|agent| agent.agent_id == grant.signer.agent_id)
        else {
            return refuse("the signer is neither the group owner nor staff that the rule names");
        };
        if grant.community_id != rule.community_id {
            return refuse("the grant is of another community");
        }
        if grant.gives != let_in {
            return refuse("the grant gives something else than the rule lets in");
        }
        if grant.number < rule.number {
            return refuse("the grant's number is lower than the rule's");
        }
        Ok(may_sign)
    }

    /// Whether a grant that was verified before it was stored still counts under this community rule.
    /// A member decides with [`Self::verify_joiner_grant`], from what the joining device shows.
    #[must_use]
    pub fn takes_stored_grant(&self, signed_bytes: &[u8]) -> bool {
        CommunityGrant::from_signed_bytes(signed_bytes)
            .is_ok_and(|grant| self.may_sign(&grant).is_ok())
    }
}
