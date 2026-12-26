//! The proof that a group needs a new group owner: the old one's Root key signed the deletion of its
//! account. The roles statement of the new group owner travels with it, so a device that remembers
//! the old one can check the change.

use crate::byte_reader::ByteReader;
use crate::signing_primitives::{push_hdr, push_lp};
use crate::{
    ACCOUNT_DELETE_CONFIRM_V2_DOMAIN, AgentIdentity, CryptoError, REVOCATION_SOURCE_DELETE_SELF_V2,
    verify_account_deletion_proof_payload,
};
use bba_proto::{CipherSuiteId, WIRE_PROTOCOL_VERSION_V2};

/// An account deletion as its agent's Root key signed it, `bba-account-delete-confirm-v2`. The
/// server keeps the same bytes in its revocation log.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedOwnerDeletion {
    pub root_pubkey: Vec<u8>,
    pub signed_bytes: Vec<u8>,
    pub signature: Vec<u8>,
}

impl SignedOwnerDeletion {
    /// Verify that the Root key of `owner` signed the deletion of its own account.
    pub fn verify(&self, owner: &AgentIdentity) -> Result<(), CryptoError> {
        if AgentIdentity::of(owner.agent_id, &self.root_pubkey) != *owner {
            return Err(CryptoError::GroupStatement(
                "the deletion carries another Root key than the group owner's",
            ));
        }
        let generation = self
            .generation()
            .ok_or(CryptoError::GroupStatement("not a signed account deletion"))?;
        verify_account_deletion_proof_payload(
            REVOCATION_SOURCE_DELETE_SELF_V2,
            owner.agent_id,
            generation,
            &self.root_pubkey,
            &self.signed_bytes,
            &self.signature,
        )
        .map(|_| ())
    }

    /// The counter of the deletion, which stands after the header and the agent ID.
    fn generation(&self) -> Option<u64> {
        let header = push_hdr(
            ACCOUNT_DELETE_CONFIRM_V2_DOMAIN,
            WIRE_PROTOCOL_VERSION_V2,
            CipherSuiteId::MlDsa87,
        );
        let mut rest = ByteReader(self.signed_bytes.strip_prefix(&*header)?);
        rest.u64()?;
        rest.u64()
    }

    /// `LP(root_pubkey) || LP(signed_bytes) || LP(signature)`.
    pub(crate) fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(
            self.root_pubkey.len() + self.signed_bytes.len() + self.signature.len() + 12,
        );
        push_lp(&mut out, &self.root_pubkey);
        push_lp(&mut out, &self.signed_bytes);
        push_lp(&mut out, &self.signature);
        out
    }

    pub(crate) fn from_bytes(bytes: &[u8]) -> Option<Self> {
        let mut rest = ByteReader(bytes);
        let deletion = Self {
            root_pubkey: rest.lp()?.to_vec(),
            signed_bytes: rest.lp()?.to_vec(),
            signature: rest.lp()?.to_vec(),
        };
        rest.end_with(deletion)
    }
}
