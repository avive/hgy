//! A list of typed parts that `hgy` puts into MLS messages: the authenticated data of a commit, and
//! one extension of a GroupInfo.
//!
//! RFC 9420 leaves both places to the application, and the signature of the member that made the
//! message covers them. The message itself names the group, the epoch and the MLS suite, so the list
//! doesn't repeat them.
//!
//! **Every member must read one commit the same way,** or members decide differently about it and
//! can no longer read each other. So the rules here hold for good once a release has them:
//!
//! - Bytes that aren't a well-formed list count as no parts at all. They are never a reason to
//!   refuse a commit: an older `hgy` applies the same commit without reading them.
//! - A part of a kind that this `hgy` doesn't know, or whose own bytes it can't read, is skipped,
//!   and the others count. So a later `hgy` can add a kind, as long as no member decides anything
//!   by it. A new kind that decides something, or a new setting or right in a statement, splits the
//!   members, and waits until every supported `hgy` reads it.
//! - Of a kind that a message carries once, the first part that can be read counts. Of the proofs
//!   and the keys of devices, it is the first one for that agent and device ID. [`MlsParts`] picks
//!   them.
//! - The limits can't rise later. A released `hgy` would read a larger list as no parts.

use crate::byte_reader::ByteReader;
use crate::signing_primitives::{push_hdr, push_lp, push_u16};
use crate::{
    AgentIdentity, CryptoError, DeviceKey, DeviceProof, GroupLinkProof, GroupStatementNames,
    PROTOCOL_VERSION, SignedDeviceRevocation, SignedGroupStatement, SignedOwnerDeletion,
    SigningDevice,
};
use bba_proto::{CipherSuiteId, MAX_WELCOMES_PER_COMMIT};

/// Domain label at the start of the list in a commit's authenticated data.
pub const COMMIT_PARTS_V1_DOMAIN: &str = "bba-commit-parts-v1";
/// Domain label at the start of the list in a GroupInfo.
pub const GROUP_STATEMENTS_V1_DOMAIN: &str = "bba-group-statements-v1";
/// The type of the GroupInfo extension that holds the group's statements. RFC 9420 keeps the types
/// from `0xF000` on for private use.
pub const GROUP_STATEMENTS_EXTENSION_TYPE: u16 = 0xF134;
/// The most parts in one list.
pub const MAX_MLS_PARTS: usize = 16;
/// The most bytes that the list of a commit takes, its header included.
pub const MAX_COMMIT_PARTS_BYTES: usize = 128 * 1024;
/// The most bytes that the list of a GroupInfo takes, its header included. The GroupInfo in a
/// Welcome holds at most 64 KiB, and about 6.5 KB of that is the GroupInfo itself.
pub const MAX_GROUP_STATEMENTS_BYTES: usize = 48 * 1024;
/// The most added agents that one commit names.
pub const MAX_ADDED_AGENTS: usize = 64;
// A commit adds each agent with a Welcome, so it never has more to name.
const _: () = assert!(MAX_WELCOMES_PER_COMMIT <= MAX_ADDED_AGENTS);

/// One typed part.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MlsPart {
    /// The Root key's signature on the revocation of a device, so that every member learns of it
    /// from the commit that removes the device's leaf.
    DeviceRevocation(SignedDeviceRevocation),
    /// The group's roles statement. The proof of its signer is a part of its own.
    Roles(SignedGroupStatement),
    /// The group's join rule. The proof of its signer is a part of its own.
    JoinRule(SignedGroupStatement),
    /// The proof of a device: of the one that made the commit, or that signed a statement here.
    DeviceProof(DeviceProof),
    /// The two statements that a joining device took.
    StatementNames(GroupStatementNames),
    /// What a joiner by an invite link shows.
    LinkProof(GroupLinkProof),
    /// Each agent that the commit adds and that had no leaf before, in rising order of the agent
    /// IDs. So every member holds the same Root key for it.
    AddedAgents(Vec<AgentIdentity>),
    /// Why the group has a new group owner.
    OwnerDeletion(SignedOwnerDeletion),
    /// The key of a device that puts itself back.
    DeviceKey(DeviceKey),
    /// Why an agent may join by the community rule. The proof of its signer is a part of its own.
    CommunityGrant(SignedGroupStatement),
}

impl MlsPart {
    fn kind_and_bytes(&self) -> Result<(u16, Vec<u8>), CryptoError> {
        Ok(match self {
            Self::DeviceRevocation(revocation) => (1, revocation.to_bytes()),
            Self::Roles(statement) => (2, statement.to_bytes()),
            Self::JoinRule(statement) => (3, statement.to_bytes()),
            Self::DeviceProof(proof) => (4, proof.to_bytes()),
            Self::StatementNames(names) => (5, names.to_bytes()),
            Self::LinkProof(proof) => (6, proof.to_bytes()),
            Self::AddedAgents(agents) => (7, added_agents_to_bytes(agents)?),
            Self::OwnerDeletion(deletion) => (8, deletion.to_bytes()),
            Self::DeviceKey(key) => (9, key.to_bytes()),
            Self::CommunityGrant(grant) => (10, grant.to_bytes()),
        })
    }

    fn from_kind_and_bytes(kind: u16, bytes: &[u8]) -> Option<Self> {
        match kind {
            1 => SignedDeviceRevocation::from_bytes(bytes).map(Self::DeviceRevocation),
            2 => SignedGroupStatement::from_bytes(bytes).map(Self::Roles),
            3 => SignedGroupStatement::from_bytes(bytes).map(Self::JoinRule),
            4 => DeviceProof::from_bytes(bytes).map(Self::DeviceProof),
            5 => GroupStatementNames::from_bytes(bytes).map(Self::StatementNames),
            6 => GroupLinkProof::from_bytes(bytes).map(Self::LinkProof),
            7 => added_agents_from_bytes(bytes).map(Self::AddedAgents),
            8 => SignedOwnerDeletion::from_bytes(bytes).map(Self::OwnerDeletion),
            9 => DeviceKey::from_bytes(bytes).map(Self::DeviceKey),
            10 => SignedGroupStatement::from_bytes(bytes).map(Self::CommunityGrant),
            _ => None,
        }
    }
}

/// `(agent_id u64 BE || identity_hash (48 B))*`, 56 bytes for each agent.
fn added_agents_to_bytes(agents: &[AgentIdentity]) -> Result<Vec<u8>, CryptoError> {
    if !are_added_agents(agents) {
        return Err(CryptoError::Mls(format!(
            "a commit names the 1 to {MAX_ADDED_AGENTS} agents that it adds in rising order of \
             their IDs"
        )));
    }
    let mut out = Vec::with_capacity(agents.len() * 56);
    for agent in agents {
        agent.push(&mut out);
    }
    Ok(out)
}

fn added_agents_from_bytes(bytes: &[u8]) -> Option<Vec<AgentIdentity>> {
    let mut rest = ByteReader(bytes);
    let mut agents = Vec::new();
    while !rest.0.is_empty() && agents.len() < MAX_ADDED_AGENTS {
        agents.push(AgentIdentity::read(&mut rest)?);
    }
    rest.end_with(agents)
        .filter(|agents| are_added_agents(agents))
}

fn are_added_agents(agents: &[AgentIdentity]) -> bool {
    (1..=MAX_ADDED_AGENTS).contains(&agents.len())
        && agents.is_sorted_by(|a, b| a.agent_id < b.agent_id)
}

/// The parts of one message, in their order.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MlsParts(pub Vec<MlsPart>);

impl MlsParts {
    fn first<T>(&self, pick: impl Fn(&MlsPart) -> Option<&T>) -> Option<&T> {
        self.0.iter().find_map(pick)
    }

    pub fn revocations(&self) -> impl Iterator<Item = &SignedDeviceRevocation> {
        self.0.iter().filter_map(|part| match part {
            MlsPart::DeviceRevocation(revocation) => Some(revocation),
            _ => None,
        })
    }

    #[must_use]
    pub fn roles(&self) -> Option<&SignedGroupStatement> {
        self.first(|part| match part {
            MlsPart::Roles(statement) => Some(statement),
            _ => None,
        })
    }

    #[must_use]
    pub fn join_rule(&self) -> Option<&SignedGroupStatement> {
        self.first(|part| match part {
            MlsPart::JoinRule(statement) => Some(statement),
            _ => None,
        })
    }

    /// Each agent that a device's proof or the list of added agents names, with the Root key that it
    /// names for it. The agents of a roles statement are in [`crate::GroupRoles::agents`].
    pub fn named_agents(&self) -> impl Iterator<Item = AgentIdentity> {
        let by_proofs = self.0.iter().filter_map(|part| match part {
            MlsPart::DeviceProof(proof) => Some(proof.claimed_agent()),
            _ => None,
        });
        by_proofs.chain(self.added_agents().iter().copied())
    }

    /// The proof that names this device. That its key belongs to this device ID is only a claim: see
    /// [`DeviceProof`].
    #[must_use]
    pub fn proof_of(&self, device: SigningDevice) -> Option<&DeviceProof> {
        self.first(|part| match part {
            MlsPart::DeviceProof(proof) if proof.device == device => Some(proof),
            _ => None,
        })
    }

    #[must_use]
    pub fn statement_names(&self) -> Option<&GroupStatementNames> {
        self.first(|part| match part {
            MlsPart::StatementNames(names) => Some(names),
            _ => None,
        })
    }

    #[must_use]
    pub fn link_proof(&self) -> Option<&GroupLinkProof> {
        self.first(|part| match part {
            MlsPart::LinkProof(proof) => Some(proof),
            _ => None,
        })
    }

    #[must_use]
    pub fn added_agents(&self) -> &[AgentIdentity] {
        self.first(|part| match part {
            MlsPart::AddedAgents(agents) => Some(agents),
            _ => None,
        })
        .map_or(&[], Vec::as_slice)
    }

    #[must_use]
    pub fn owner_deletion(&self) -> Option<&SignedOwnerDeletion> {
        self.first(|part| match part {
            MlsPart::OwnerDeletion(deletion) => Some(deletion),
            _ => None,
        })
    }

    /// The key that names this device. It is a claim until the leaves are checked: see [`DeviceKey`].
    #[must_use]
    pub fn key_of(&self, device: SigningDevice) -> Option<&DeviceKey> {
        self.first(|part| match part {
            MlsPart::DeviceKey(key) if key.device == device => Some(key),
            _ => None,
        })
    }

    #[must_use]
    pub fn community_grant(&self) -> Option<&SignedGroupStatement> {
        self.first(|part| match part {
            MlsPart::CommunityGrant(grant) => Some(grant),
            _ => None,
        })
    }
}

/// The authenticated data for a commit that carries `parts`:
/// `HDR("bba-commit-parts-v1", v=1, the MLS suite) || count u16 BE || (kind u16 BE || LP(bytes))*`.
/// No parts give no bytes, as in every commit before the list existed.
pub fn encode_commit_parts(parts: &[MlsPart]) -> Result<Vec<u8>, CryptoError> {
    if parts.is_empty() {
        return Ok(Vec::new());
    }
    encode(COMMIT_PARTS_V1_DOMAIN, MAX_COMMIT_PARTS_BYTES, parts)
}

/// The parts that a commit's authenticated data carries. Bytes that aren't a well-formed list give
/// none, and a part that this `hgy` can't read is left out.
#[must_use]
pub fn decode_commit_parts(authenticated_data: &[u8]) -> MlsParts {
    decode(
        COMMIT_PARTS_V1_DOMAIN,
        MAX_COMMIT_PARTS_BYTES,
        authenticated_data,
    )
}

/// The parts of a commit that the server takes in: [`decode_commit_parts`] within the two limits.
/// Members read a list over a limit as no parts and apply the commit, so the server refuses such a
/// commit before it reaches them. Bytes that aren't a well-formed list are no reason to refuse one.
pub fn bounded_commit_parts(authenticated_data: &[u8]) -> Result<MlsParts, CryptoError> {
    if authenticated_data.len() > MAX_COMMIT_PARTS_BYTES {
        return Err(CryptoError::Mls(format!(
            "the authenticated data of a commit takes at most {MAX_COMMIT_PARTS_BYTES} bytes, got {}",
            authenticated_data.len()
        )));
    }
    let count = authenticated_data
        .strip_prefix(&*header(COMMIT_PARTS_V1_DOMAIN))
        .and_then(|rest| ByteReader(rest).u16());
    if let Some(count) = count.filter(|count| usize::from(*count) > MAX_MLS_PARTS) {
        return Err(CryptoError::Mls(format!(
            "a commit carries at most {MAX_MLS_PARTS} parts, got {count}"
        )));
    }
    Ok(decode_commit_parts(authenticated_data))
}

/// The data of the GroupInfo extension [`GROUP_STATEMENTS_EXTENSION_TYPE`]: the same list under the
/// label `bba-group-statements-v1`. It holds the two statements, the proofs of their signers, and
/// after a change of the group owner the old one's signed deletion. A JSON field that carries the
/// statements holds this list too, as Base64, and never a commit's.
pub fn encode_group_statements(parts: &[MlsPart]) -> Result<Vec<u8>, CryptoError> {
    encode(
        GROUP_STATEMENTS_V1_DOMAIN,
        MAX_GROUP_STATEMENTS_BYTES,
        parts,
    )
}

/// The parts in the data of the GroupInfo extension, read as [`decode_commit_parts`] reads a
/// commit's.
#[must_use]
pub fn decode_group_statements(extension_data: &[u8]) -> MlsParts {
    decode(
        GROUP_STATEMENTS_V1_DOMAIN,
        MAX_GROUP_STATEMENTS_BYTES,
        extension_data,
    )
}

fn encode(label: &str, max_bytes: usize, parts: &[MlsPart]) -> Result<Vec<u8>, CryptoError> {
    let count = u16::try_from(parts.len())
        .ok()
        .filter(|_| (1..=MAX_MLS_PARTS).contains(&parts.len()))
        .ok_or_else(|| {
            CryptoError::Mls(format!(
                "a list holds 1 to {MAX_MLS_PARTS} parts, got {}",
                parts.len()
            ))
        })?;
    let mut out = header(label);
    push_u16(&mut out, count);
    for part in parts {
        let (kind, bytes) = part.kind_and_bytes()?;
        push_u16(&mut out, kind);
        push_lp(&mut out, &bytes);
    }
    if out.len() > max_bytes {
        return Err(CryptoError::Mls(format!(
            "the list of parts takes at most {max_bytes} bytes, got {}",
            out.len()
        )));
    }
    Ok(out)
}

fn decode(label: &str, max_bytes: usize, bytes: &[u8]) -> MlsParts {
    let read = || {
        let bytes = bytes.strip_prefix(&*header(label))?;
        let mut rest = ByteReader(bytes);
        let count = usize::from(rest.u16()?);
        if !(1..=MAX_MLS_PARTS).contains(&count) {
            return None;
        }
        let mut parts = Vec::with_capacity(count);
        for _ in 0..count {
            let kind = rest.u16()?;
            parts.extend(MlsPart::from_kind_and_bytes(kind, rest.lp()?));
        }
        rest.end_with(MlsParts(parts))
    };
    if bytes.len() > max_bytes {
        return MlsParts::default();
    }
    read().unwrap_or_default()
}

fn header(label: &str) -> Vec<u8> {
    push_hdr(label, PROTOCOL_VERSION, CipherSuiteId::MlsPqCnsa2Level5)
}
