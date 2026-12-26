//! The proof that a joiner holds the secret of an invite link.
//!
//! The link's key pair comes from its secret ([`crate::group_link_key`]), and the group's signed
//! join rule names the hash of its public key. The signature covers the joiner's identity hash, so
//! it counts for one Root key only: a server can't use it for a device of its own under the same
//! agent ID.
//!
//! The bytes are final once a release has them. A later form needs a new label.

use crate::byte_reader::ByteReader;
use crate::signing_primitives::{push_hdr, push_lp, push_u16, push_u64};
use crate::{
    AgentIdentity, CryptoError, GroupJoinRule, PROTOCOL_VERSION, RootIdentity, sha384,
    verify_ml_dsa_87,
};
use bba_proto::CipherSuiteId;

/// Domain label of the statement that a link's key signs for a joiner.
pub const GROUP_LINK_JOIN_V1_DOMAIN: &str = "bba-group-link-join-v1";

/// A link's public key and its signature for one joining device.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GroupLinkProof {
    pub protocol_version: u16,
    pub signature_suite: CipherSuiteId,
    pub link_pubkey: Vec<u8>,
    pub signature: Vec<u8>,
}

/// The 147 bytes that the link's key signs:
/// `HDR("bba-group-link-join-v1") || group_id u64 BE || link_pubkey_sha384 (48 B) ||
/// joiner_agent_id u64 BE || joiner_identity_hash (48 B) || joiner_device_id u64 BE`.
#[must_use]
pub fn canonical_group_link_join_v1_bytes(
    protocol_version: u16,
    suite: CipherSuiteId,
    group_id: u64,
    link_pubkey_sha384: &[u8; 48],
    joiner: &AgentIdentity,
    joiner_device_id: u64,
) -> Vec<u8> {
    let mut out = push_hdr(GROUP_LINK_JOIN_V1_DOMAIN, protocol_version, suite);
    push_u64(&mut out, group_id);
    out.extend_from_slice(link_pubkey_sha384);
    joiner.push(&mut out);
    push_u64(&mut out, joiner_device_id);
    out
}

impl GroupLinkProof {
    /// Sign with the link's key for one device of the joiner.
    pub fn sign(
        link_key: &RootIdentity,
        group_id: u64,
        joiner: &AgentIdentity,
        joiner_device_id: u64,
    ) -> Result<Self, CryptoError> {
        let link_pubkey = link_key.public_key_bytes().to_vec();
        let signature = link_key.sign_bytes(&canonical_group_link_join_v1_bytes(
            PROTOCOL_VERSION,
            CipherSuiteId::MlDsa87,
            group_id,
            &sha384(&link_pubkey),
            joiner,
            joiner_device_id,
        ))?;
        Ok(Self {
            protocol_version: PROTOCOL_VERSION,
            signature_suite: CipherSuiteId::MlDsa87,
            link_pubkey,
            signature,
        })
    }

    /// Verify that `rule` names this link, and that the link's key signed for this device of
    /// `joiner`. The device itself is checked by its own proof.
    pub fn verify(
        &self,
        rule: &GroupJoinRule,
        joiner: &AgentIdentity,
        joiner_device_id: u64,
    ) -> Result<(), CryptoError> {
        let link_pubkey_sha384 = sha384(&self.link_pubkey);
        if !rule.links.contains(&link_pubkey_sha384) {
            return Err(CryptoError::GroupStatement(
                "the join rule doesn't name this link",
            ));
        }
        self.verify_for_link(rule.group_id, &link_pubkey_sha384, joiner, joiner_device_id)
    }

    /// Verify that the key of the link with this hash signed for this device of `joiner`. For the
    /// server, which knows the link that a buyer pays by from its token.
    pub fn verify_for_link(
        &self,
        group_id: u64,
        link_pubkey_sha384: &[u8; 48],
        joiner: &AgentIdentity,
        joiner_device_id: u64,
    ) -> Result<(), CryptoError> {
        if self.protocol_version != PROTOCOL_VERSION {
            return Err(CryptoError::UnsupportedProtocolVersion(
                self.protocol_version,
            ));
        }
        if self.signature_suite != CipherSuiteId::MlDsa87 {
            return Err(CryptoError::UnsupportedSuite(self.signature_suite));
        }
        if sha384(&self.link_pubkey) != *link_pubkey_sha384 {
            return Err(CryptoError::GroupStatement(
                "the proof is by the key of another link",
            ));
        }
        let signed = canonical_group_link_join_v1_bytes(
            self.protocol_version,
            self.signature_suite,
            group_id,
            link_pubkey_sha384,
            joiner,
            joiner_device_id,
        );
        verify_ml_dsa_87(&self.link_pubkey, &signed, &self.signature)
    }

    /// `protocol_version u16 BE || suite u16 BE || LP(link_pubkey) || LP(signature)`.
    pub(crate) fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.link_pubkey.len() + self.signature.len() + 12);
        push_u16(&mut out, self.protocol_version);
        push_u16(&mut out, self.signature_suite as u16);
        push_lp(&mut out, &self.link_pubkey);
        push_lp(&mut out, &self.signature);
        out
    }

    pub(crate) fn from_bytes(bytes: &[u8]) -> Option<Self> {
        let mut rest = ByteReader(bytes);
        let proof = Self {
            protocol_version: rest.u16()?,
            signature_suite: rest.signature_suite()?,
            link_pubkey: rest.lp()?.to_vec(),
            signature: rest.lp()?.to_vec(),
        };
        rest.end_with(proof)
    }
}
