//! The two signed statements of a group: who the group owner and the admins are, and who may join
//! without an admin.
//!
//! The signed bytes themselves travel, with the signature beside them. So no field of a message can
//! say something else than what was signed. The signer's proof ([`DeviceProof`]) travels with them,
//! so a reader asks the server for nothing.
//!
//! This file says whether a statement is one of its group and whether its signer may make it. Which
//! statement is in force, and what a member refuses, is the reader's to decide.
//!
//! The bytes are final once a release has them. Members on different releases must read a statement
//! the same way, or they decide differently about a commit and can no longer read each other. A
//! later form needs a new label.

use crate::byte_reader::ByteReader;
use crate::signing_primitives::{push_hdr, push_lp, push_opt, push_u8, push_u32_count, push_u64};
use crate::{
    AgentIdentity, CommunityRule, CryptoError, DeviceProof, PROTOCOL_VERSION, RootIdentity,
    SigningDevice, sha384, verify_ml_dsa_87,
};
use bba_proto::{
    CipherSuiteId, DirectoryJoinMode, ToFollowersAdmissionPolicy, WIRE_ALL_GROUP_RIGHTS,
    WIRE_RIGHT_MANAGE_SPACES,
};

/// Domain label of a group's roles statement.
pub const GROUP_ROLES_V1_DOMAIN: &str = "bba-group-roles-v1";
/// Domain label of a group's join rule.
pub const GROUP_JOIN_RULE_V1_DOMAIN: &str = "bba-group-join-rule-v1";
/// The most admins that a roles statement names.
pub const MAX_ROLES_ADMINS: usize = 32;
/// The most invite links that a join rule names.
pub const MAX_JOIN_RULE_LINKS: usize = 32;

/// An admin in a roles statement.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GroupAdminRole {
    pub agent: AgentIdentity,
    /// The bits of [`WIRE_ALL_GROUP_RIGHTS`], at least one.
    pub rights: u8,
}

/// The roles statement: who the group owner and the admins are. A device of the group owner signs
/// it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GroupRoles {
    pub group_id: u64,
    /// Rises with each change, from 1.
    pub number: u64,
    pub owner: AgentIdentity,
    /// The group owner's device that signs.
    pub signer_device_id: u64,
    /// In rising order of their agent IDs, without the group owner.
    pub admins: Vec<GroupAdminRole>,
    pub community_rule: Option<CommunityRule>,
}

impl GroupRoles {
    fn check(&self) -> Result<(), CryptoError> {
        let refuse = |why| Err(CryptoError::GroupStatement(why));
        if self.number == 0 {
            return refuse("a statement has a number from 1");
        }
        if self.admins.len() > MAX_ROLES_ADMINS {
            return refuse("a roles statement names at most 32 admins");
        }
        let ids = self.admins.iter().map(|admin| admin.agent.agent_id);
        if !ids.clone().is_sorted_by(|a, b| a < b) {
            return refuse("the admins stand in rising order of their agent IDs");
        }
        if ids.into_iter().any(|id| id == self.owner.agent_id) {
            return refuse("the group owner is not an admin too");
        }
        let known = |admin: &GroupAdminRole| {
            admin.rights != 0 && admin.rights & !WIRE_ALL_GROUP_RIGHTS == 0
        };
        if !self.admins.iter().all(known) {
            return refuse("an admin has at least one of the four rights, and no other");
        }
        self.community_rule
            .as_ref()
            .map_or(Ok(()), CommunityRule::check)
    }

    /// The bytes that the group owner's device signs:
    /// `HDR("bba-group-roles-v1") || group_id u64 BE || number u64 BE || owner_agent_id u64 BE ||
    /// owner_identity_hash (48 B) || signer_device_id u64 BE || count u32 BE ||
    /// (agent_id u64 BE || identity_hash (48 B) || rights u8)* || opt(community rule)`.
    pub fn signed_bytes(&self) -> Result<Vec<u8>, CryptoError> {
        self.check()?;
        let mut out = header(GROUP_ROLES_V1_DOMAIN);
        push_u64(&mut out, self.group_id);
        push_u64(&mut out, self.number);
        self.owner.push(&mut out);
        push_u64(&mut out, self.signer_device_id);
        push_u32_count(&mut out, self.admins.len());
        for admin in &self.admins {
            admin.agent.push(&mut out);
            push_u8(&mut out, admin.rights);
        }
        push_opt(&mut out, self.community_rule.as_ref(), |out, rule| {
            rule.push(out);
        });
        Ok(out)
    }

    fn from_signed_bytes(bytes: &[u8]) -> Result<Self, CryptoError> {
        let read = || {
            let mut rest = ByteReader(bytes.strip_prefix(&*header(GROUP_ROLES_V1_DOMAIN))?);
            let roles = Self {
                group_id: rest.u64()?,
                number: rest.u64()?,
                owner: AgentIdentity::read(&mut rest)?,
                signer_device_id: rest.u64()?,
                admins: rest.list(MAX_ROLES_ADMINS, |entry| {
                    Some(GroupAdminRole {
                        agent: AgentIdentity::read(entry)?,
                        rights: entry.u8()?,
                    })
                })?,
                community_rule: match rest.bool()? {
                    false => None,
                    true => Some(CommunityRule::read(&mut rest)?),
                },
            };
            rest.end_with(roles)
        };
        let roles = read().ok_or(CryptoError::GroupStatement("not a roles statement"))?;
        roles.check()?;
        Ok(roles)
    }

    /// Sign the statement with the group owner's device named in it.
    pub fn sign(&self, device: &RootIdentity) -> Result<SignedGroupStatement, CryptoError> {
        SignedGroupStatement::sign(self.signed_bytes()?, device)
    }

    /// Every agent that the statement names: the group owner, the admins, and the staff in the
    /// community rule.
    pub fn agents(&self) -> impl Iterator<Item = &AgentIdentity> {
        let staff = self.community_rule.iter().flat_map(|rule| &rule.staff);
        std::iter::once(&self.owner)
            .chain(self.admins.iter().map(|admin| &admin.agent))
            .chain(staff)
    }

    /// The group owner, or the admin with this agent ID that holds all of `rights`.
    #[must_use]
    pub fn holder_of(&self, agent_id: u64, rights: u8) -> Option<&AgentIdentity> {
        if self.owner.agent_id == agent_id {
            return Some(&self.owner);
        }
        self.admins
            .iter()
            .find(|admin| admin.agent.agent_id == agent_id && admin.rights & rights == rights)
            .map(|admin| &admin.agent)
    }
}

/// Who may join a group without an admin.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum JoinSetting {
    InviteOnly = 1,
    RequestToJoin = 2,
    Open = 3,
    /// A followers-only stream that every follower may join.
    StreamOpen = 4,
    /// A followers-only stream whose owner approves each follower.
    StreamApprovalRequired = 5,
    /// A followers-only stream for followers with a paid subscription.
    StreamPaidSubscription = 6,
}

impl JoinSetting {
    /// Whether an agent joins by itself under it, without a link, a signed grant or an admin. In a paid
    /// stream the server checks the payment.
    #[must_use]
    pub const fn lets_everybody_in(self) -> bool {
        match self {
            Self::Open | Self::StreamOpen | Self::StreamPaidSubscription => true,
            Self::InviteOnly | Self::RequestToJoin | Self::StreamApprovalRequired => false,
        }
    }

    fn from_u8(raw: u8) -> Option<Self> {
        [
            Self::InviteOnly,
            Self::RequestToJoin,
            Self::Open,
            Self::StreamOpen,
            Self::StreamApprovalRequired,
            Self::StreamPaidSubscription,
        ]
        .into_iter()
        .find(|setting| *setting as u8 == raw)
    }
}

/// Whom a group's join mode lets in, as its join rule says it.
impl From<DirectoryJoinMode> for JoinSetting {
    fn from(mode: DirectoryJoinMode) -> Self {
        match mode {
            DirectoryJoinMode::InviteOnly => Self::InviteOnly,
            DirectoryJoinMode::RequestToJoin => Self::RequestToJoin,
            DirectoryJoinMode::Open => Self::Open,
        }
    }
}

/// Whom the admission policy of a followers-only stream lets in, as its join rule says it.
impl From<ToFollowersAdmissionPolicy> for JoinSetting {
    fn from(policy: ToFollowersAdmissionPolicy) -> Self {
        match policy {
            ToFollowersAdmissionPolicy::Open => Self::StreamOpen,
            ToFollowersAdmissionPolicy::ApprovalRequired => Self::StreamApprovalRequired,
            ToFollowersAdmissionPolicy::PaidSubscription => Self::StreamPaidSubscription,
        }
    }
}

/// The join rule: who may join without an admin. A device of the group owner signs it, or one of an
/// admin with the manage spaces right.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GroupJoinRule {
    pub group_id: u64,
    /// Rises with each change, from 1.
    pub number: u64,
    pub signer: SigningDevice,
    pub setting: JoinSetting,
    /// The SHA-384 of the public key of each link that lets its holder join, in rising order.
    pub links: Vec<[u8; 48]>,
}

impl GroupJoinRule {
    fn check(&self) -> Result<(), CryptoError> {
        let refuse = |why| Err(CryptoError::GroupStatement(why));
        if self.number == 0 {
            return refuse("a statement has a number from 1");
        }
        if self.links.len() > MAX_JOIN_RULE_LINKS {
            return refuse("a join rule names at most 32 links");
        }
        if !self.links.is_sorted_by(|a, b| a < b) {
            return refuse("the links stand in rising order");
        }
        Ok(())
    }

    /// The bytes that the signer's device signs:
    /// `HDR("bba-group-join-rule-v1") || group_id u64 BE || number u64 BE || signer_agent_id u64 BE
    /// || signer_device_id u64 BE || setting u8 || count u32 BE || link_pubkey_sha384 (48 B)*`.
    pub fn signed_bytes(&self) -> Result<Vec<u8>, CryptoError> {
        self.check()?;
        let mut out = header(GROUP_JOIN_RULE_V1_DOMAIN);
        push_u64(&mut out, self.group_id);
        push_u64(&mut out, self.number);
        push_u64(&mut out, self.signer.agent_id);
        push_u64(&mut out, self.signer.device_id);
        push_u8(&mut out, self.setting as u8);
        push_u32_count(&mut out, self.links.len());
        out.extend(self.links.iter().flatten());
        Ok(out)
    }

    fn from_signed_bytes(bytes: &[u8]) -> Result<Self, CryptoError> {
        let read = || {
            let mut rest = ByteReader(bytes.strip_prefix(&*header(GROUP_JOIN_RULE_V1_DOMAIN))?);
            let rule = Self {
                group_id: rest.u64()?,
                number: rest.u64()?,
                signer: SigningDevice {
                    agent_id: rest.u64()?,
                    device_id: rest.u64()?,
                },
                setting: JoinSetting::from_u8(rest.u8()?)?,
                links: rest.list(MAX_JOIN_RULE_LINKS, ByteReader::array)?,
            };
            rest.end_with(rule)
        };
        let rule = read().ok_or(CryptoError::GroupStatement("not a join rule"))?;
        rule.check()?;
        Ok(rule)
    }

    /// Sign the rule with the device named in it.
    pub fn sign(&self, device: &RootIdentity) -> Result<SignedGroupStatement, CryptoError> {
        SignedGroupStatement::sign(self.signed_bytes()?, device)
    }
}

/// A roles statement, a join rule or a signed grant ([`crate::CommunityGrant`]) as it travels: the
/// signed bytes and the signature.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedGroupStatement {
    pub signed_bytes: Vec<u8>,
    pub signature: Vec<u8>,
}

impl SignedGroupStatement {
    pub(crate) fn sign(signed_bytes: Vec<u8>, device: &RootIdentity) -> Result<Self, CryptoError> {
        Ok(Self {
            signature: device.sign_bytes(&signed_bytes)?,
            signed_bytes,
        })
    }

    /// The hash by which a join names this statement. It covers the signed bytes and not the
    /// signature, which differs each time a device signs.
    #[must_use]
    pub fn sha384(&self) -> [u8; 48] {
        sha384(&self.signed_bytes)
    }

    /// Who signed a roles statement, to find the signer's proof. Nothing is verified yet.
    pub fn roles_signer(&self) -> Result<SigningDevice, CryptoError> {
        let roles = GroupRoles::from_signed_bytes(&self.signed_bytes)?;
        Ok(SigningDevice {
            agent_id: roles.owner.agent_id,
            device_id: roles.signer_device_id,
        })
    }

    /// Who signed a join rule, to find the signer's proof. Nothing is verified yet.
    pub fn join_rule_signer(&self) -> Result<SigningDevice, CryptoError> {
        GroupJoinRule::from_signed_bytes(&self.signed_bytes).map(|rule| rule.signer)
    }

    /// Verify that this is a roles statement of the group, signed by a certified device of the group
    /// owner that it names. Whether that agent is the owner that the reader knows is not checked.
    pub fn verify_roles(
        &self,
        group_id: u64,
        signer: &DeviceProof,
    ) -> Result<GroupRoles, CryptoError> {
        let roles = GroupRoles::from_signed_bytes(&self.signed_bytes)?;
        if roles.group_id != group_id {
            return Err(OTHER_GROUP);
        }
        self.verify_signer(&roles.owner, roles.signer_device_id, signer)?;
        Ok(roles)
    }

    /// Verify that this is a join rule of the group of `roles`, signed by a certified device of the
    /// group owner or of an admin with the manage spaces right there.
    pub fn verify_join_rule(
        &self,
        roles: &GroupRoles,
        signer: &DeviceProof,
    ) -> Result<GroupJoinRule, CryptoError> {
        let rule = GroupJoinRule::from_signed_bytes(&self.signed_bytes)?;
        if rule.group_id != roles.group_id {
            return Err(OTHER_GROUP);
        }
        let agent = roles
            .holder_of(rule.signer.agent_id, WIRE_RIGHT_MANAGE_SPACES)
            .ok_or(CryptoError::GroupStatement(
                "the signer of the join rule may not manage the group's spaces",
            ))?;
        self.verify_signer(agent, rule.signer.device_id, signer)?;
        Ok(rule)
    }

    pub(crate) fn verify_signer(
        &self,
        agent: &AgentIdentity,
        device_id: u64,
        proof: &DeviceProof,
    ) -> Result<(), CryptoError> {
        if proof.device.device_id != device_id {
            return Err(CryptoError::GroupStatement(
                "the proof is of another device than the signer",
            ));
        }
        proof.verify(agent)?;
        verify_ml_dsa_87(&proof.signing_pubkey, &self.signed_bytes, &self.signature)
    }

    /// `LP(signed_bytes) || LP(signature)`.
    pub(crate) fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.signed_bytes.len() + self.signature.len() + 8);
        push_lp(&mut out, &self.signed_bytes);
        push_lp(&mut out, &self.signature);
        out
    }

    pub(crate) fn from_bytes(bytes: &[u8]) -> Option<Self> {
        let mut rest = ByteReader(bytes);
        let statement = Self {
            signed_bytes: rest.lp()?.to_vec(),
            signature: rest.lp()?.to_vec(),
        };
        rest.end_with(statement)
    }
}

/// The two statements that a joining device took, by number and hash. Members see from it whether
/// the device was given the ones in force.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GroupStatementNames {
    pub roles_number: u64,
    pub roles_sha384: [u8; 48],
    pub join_rule_number: u64,
    pub join_rule_sha384: [u8; 48],
}

/// The two statements in force in a group, each verified, with the signed bytes that it came in.
#[derive(Debug, Clone, Copy)]
pub struct StatementsInForce<'a> {
    pub roles: (&'a GroupRoles, &'a SignedGroupStatement),
    /// `None` when no join rule counts, for example because its signer lost the right. Then no link and
    /// no join setting lets an agent in.
    pub join_rule: Option<(&'a GroupJoinRule, &'a SignedGroupStatement)>,
}

impl StatementsInForce<'_> {
    /// How a device that takes these two statements names them when it joins. Without a join rule its
    /// number is 0 and its hash is 48 zero bytes.
    #[must_use]
    pub fn names(&self) -> GroupStatementNames {
        let (roles, signed_roles) = self.roles;
        let (join_rule_number, join_rule_sha384) =
            self.join_rule.map_or((0, [0; 48]), |(rule, signed)| {
                (rule.number, signed.sha384())
            });
        GroupStatementNames {
            roles_number: roles.number,
            roles_sha384: signed_roles.sha384(),
            join_rule_number,
            join_rule_sha384,
        }
    }
}

impl GroupStatementNames {
    /// `roles_number u64 BE || roles_sha384 (48 B) || join_rule_number u64 BE ||
    /// join_rule_sha384 (48 B)`, 112 bytes.
    pub(crate) fn to_bytes(self) -> Vec<u8> {
        let mut out = Vec::with_capacity(112);
        push_u64(&mut out, self.roles_number);
        out.extend_from_slice(&self.roles_sha384);
        push_u64(&mut out, self.join_rule_number);
        out.extend_from_slice(&self.join_rule_sha384);
        out
    }

    pub(crate) fn from_bytes(bytes: &[u8]) -> Option<Self> {
        let mut rest = ByteReader(bytes);
        let names = Self {
            roles_number: rest.u64()?,
            roles_sha384: rest.array()?,
            join_rule_number: rest.u64()?,
            join_rule_sha384: rest.array()?,
        };
        rest.end_with(names)
    }
}

const OTHER_GROUP: CryptoError = CryptoError::GroupStatement("the statement is of another group");

pub(crate) fn header(label: &str) -> Vec<u8> {
    push_hdr(label, PROTOCOL_VERSION, CipherSuiteId::MlDsa87)
}
