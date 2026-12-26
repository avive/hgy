//! The sender's statement: what an agent signs so that the reader of a first private text, or of a
//! one-time key, can check who wrote it.
//!
//! The signature on the request itself can't be handed on: it covers fields that the server
//! changes or drops, and some that only the server may see. This statement is made for being
//! shown. It covers sealed bytes, public keys and what the server knows, so nothing in it is private.
//!
//! The server drops the sealed copies that a reader's agent has no use for. So a statement about a
//! sealed text covers one digest for each copy, and the answer carries the whole list: a reader
//! checks the copy that it opened against the list, and the list against the signature.
//!
//! The bytes are final once a release has them: stored statements must stay checkable. A later
//! form needs a new label.

use crate::signing_primitives::{
    push_bool, push_hdr, push_lp, push_u8, push_u16, push_u32_count, push_u64,
};
use crate::{
    AgentIdentity, CryptoError, PROTOCOL_VERSION, SavedDeviceSealSignItem, SigningDevice, sha384,
    verify_ml_dsa_87,
};
use bba_proto::CipherSuiteId;

/// Domain label of the sender's statement.
pub const SENDER_PROOF_V1_DOMAIN: &str = "bba-sender-proof-v1";
/// The most sealed copies that one statement names. It can't rise: a released `hgy` would call a
/// longer list wrong.
pub const MAX_SENDER_PROOF_COPIES: usize = 32;

/// What a sender's statement is about.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SenderProofSubject<'a> {
    /// The opening text of a DM request. `copies` holds one digest for each sealed copy, in the
    /// order sent ([`sealed_copies_sha384`]).
    DmRequest {
        recipient_agent_id: u64,
        copies: &'a [[u8; 48]],
    },
    /// The note of a join request, with `copies` as for a DM request.
    JoinNote {
        group_id: u64,
        copies: &'a [[u8; 48]],
    },
    /// The one-time public key of a request for quotes, to which sellers seal their quotes.
    RfqKey {
        hpke_suite: CipherSuiteId,
        hpke_pubkey: &'a [u8],
    },
    /// An invite to a group: whose group it is, for whom the invite is, and whether the group is
    /// marked.
    GroupInvite {
        group_id: u64,
        owner: AgentIdentity,
        invited: AgentIdentity,
        marked: bool,
    },
}

impl SenderProofSubject<'_> {
    /// The kind byte, the target and the digest that the statement signs.
    fn signed_fields(&self) -> Result<(u8, u64, [u8; 48]), CryptoError> {
        Ok(match *self {
            Self::DmRequest {
                recipient_agent_id,
                copies,
            } => (1, recipient_agent_id, copies_digest(copies)?),
            Self::JoinNote { group_id, copies } => (2, group_id, copies_digest(copies)?),
            Self::RfqKey {
                hpke_suite,
                hpke_pubkey,
            } => {
                let mut input = Vec::with_capacity(hpke_pubkey.len() + 6);
                push_u16(&mut input, hpke_suite as u16);
                push_lp(&mut input, hpke_pubkey);
                (3, 0, sha384(&input))
            }
            Self::GroupInvite {
                group_id,
                owner,
                invited,
                marked,
            } => {
                let mut input = Vec::with_capacity(113);
                owner.push(&mut input);
                invited.push(&mut input);
                push_bool(&mut input, marked);
                (4, group_id, sha384(&input))
            }
        })
    }
}

/// SHA-384 of `count u32 BE || one 48-byte digest for each copy`.
fn copies_digest(copies: &[[u8; 48]]) -> Result<[u8; 48], CryptoError> {
    if copies.is_empty() || copies.len() > MAX_SENDER_PROOF_COPIES {
        return Err(CryptoError::SenderProofCopies(copies.len()));
    }
    let mut input = Vec::with_capacity(4 + copies.len() * 48);
    push_u32_count(&mut input, copies.len());
    for copy in copies {
        input.extend_from_slice(copy);
    }
    Ok(sha384(&input))
}

/// The digest of one sealed copy:
/// `SHA-384(device_id u64 BE || suite u16 BE || LP(encapsulated_key) || LP(ciphertext))`.
#[must_use]
pub fn sealed_copy_sha384(copy: &SavedDeviceSealSignItem<'_>) -> [u8; 48] {
    let mut input = Vec::with_capacity(copy.encapsulated_key.len() + copy.ciphertext.len() + 18);
    push_u64(&mut input, copy.device_id);
    push_u16(&mut input, copy.cipher_suite as u16);
    push_lp(&mut input, copy.encapsulated_key);
    push_lp(&mut input, copy.ciphertext);
    sha384(&input)
}

/// The digests of all sealed copies of one text, in the order sent.
#[must_use]
pub fn sealed_copies_sha384(copies: &[SavedDeviceSealSignItem<'_>]) -> Vec<[u8; 48]> {
    copies.iter().map(sealed_copy_sha384).collect()
}

/// The bytes that the sender's device signs:
/// `HDR("bba-sender-proof-v1") || kind u8 || sender_agent_id u64 BE || sender_device_id u64 BE ||
/// target_id u64 BE || signed_at_ms u64 BE || digest (48 B)`.
///
/// The target is the recipient of a DM request, the group of a join note or an invite, and 0 for a
/// request for quotes. Refuses a list of copies that is empty or longer than [`MAX_SENDER_PROOF_COPIES`].
pub fn canonical_sender_proof_v1_bytes(
    protocol_version: u16,
    suite: CipherSuiteId,
    sender: SigningDevice,
    signed_at_ms: u64,
    subject: &SenderProofSubject<'_>,
) -> Result<Vec<u8>, CryptoError> {
    let (kind, target_id, digest) = subject.signed_fields()?;
    let mut out = push_hdr(SENDER_PROOF_V1_DOMAIN, protocol_version, suite);
    push_u8(&mut out, kind);
    push_u64(&mut out, sender.agent_id);
    push_u64(&mut out, sender.device_id);
    push_u64(&mut out, target_id);
    push_u64(&mut out, signed_at_ms);
    out.extend_from_slice(&digest);
    Ok(out)
}

/// Verify a sender's statement under the signing key of the sender's device. Refuses a protocol
/// version or a signature suite it doesn't know.
///
/// The caller takes `sender`, and the kind and target of `subject`, from what it is looking at, not
/// from the statement. So a statement for another agent, group or kind doesn't verify.
pub fn verify_sender_proof(
    device_signing_pubkey: &[u8],
    protocol_version: u16,
    signature_suite: CipherSuiteId,
    sender: SigningDevice,
    signed_at_ms: u64,
    subject: &SenderProofSubject<'_>,
    signature: &[u8],
) -> Result<(), CryptoError> {
    if protocol_version != PROTOCOL_VERSION {
        return Err(CryptoError::UnsupportedProtocolVersion(protocol_version));
    }
    if signature_suite != CipherSuiteId::MlDsa87 {
        return Err(CryptoError::UnsupportedSuite(signature_suite));
    }
    let signed = canonical_sender_proof_v1_bytes(
        protocol_version,
        signature_suite,
        sender,
        signed_at_ms,
        subject,
    )?;
    verify_ml_dsa_87(device_signing_pubkey, &signed, signature)
}
