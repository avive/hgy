//! What `hgy` puts into the authenticated data of an MLS commit: a list of typed parts.
//!
//! RFC 9420 leaves a commit's authenticated data to the application. The committer's signature
//! covers it, and every member that processes the commit reads it. The commit itself names the
//! group, the epoch and the MLS suite, so the list doesn't repeat them.
//!
//! **Every member must read one commit the same way,** or members decide differently about it and
//! can no longer read each other. So the rules here hold for good once a release has them:
//!
//! - Authenticated data that isn't a well-formed list counts as no parts at all. It is never a
//!   reason to refuse a commit: an older `hgy` applies the same commit without reading it.
//! - A part of a kind that this `hgy` doesn't know, or whose own bytes it can't read, is skipped,
//!   and the others count. So a later `hgy` can add a kind.
//! - The two limits can't rise later. A released `hgy` would read a larger list as no parts.

use crate::signing_primitives::{push_hdr, push_lp, push_u16, push_u64};
use crate::{CryptoError, PROTOCOL_VERSION, canonical_device_revoke_bytes, verify_ml_dsa_87};
use bba_proto::CipherSuiteId;

/// Domain label at the start of the list.
pub const COMMIT_PARTS_V1_DOMAIN: &str = "bba-commit-parts-v1";
/// The most parts that one commit carries.
pub const MAX_COMMIT_PARTS: usize = 16;
/// The most bytes that the whole list takes, its header included.
pub const MAX_COMMIT_PARTS_BYTES: usize = 128 * 1024;

const KIND_DEVICE_REVOCATION: u16 = 1;

/// One typed part of a commit's authenticated data.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CommitAadPart {
    /// The Root key's signature on the revocation of a device, so that every member learns of it
    /// from the commit that removes the device's leaf.
    DeviceRevocation(SignedDeviceRevocation),
}

/// The revocation of one device, `bba-device-revoke-v1`, with what a reader needs to check it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedDeviceRevocation {
    pub agent_id: u64,
    pub device_id: u64,
    /// The time that the Root key signed. The server's own time for the revocation differs.
    pub signed_at_ms: u64,
    pub protocol_version: u16,
    pub signature_suite: CipherSuiteId,
    pub signature: Vec<u8>,
}

impl SignedDeviceRevocation {
    /// Verify the revocation under the agent's Root public key. Refuses a protocol version or a
    /// signature suite it doesn't know.
    pub fn verify(&self, root_public_key: &[u8]) -> Result<(), CryptoError> {
        if self.protocol_version != PROTOCOL_VERSION {
            return Err(CryptoError::UnsupportedProtocolVersion(
                self.protocol_version,
            ));
        }
        if self.signature_suite != CipherSuiteId::MlDsa87 {
            return Err(CryptoError::UnsupportedSuite(self.signature_suite));
        }
        let signed = canonical_device_revoke_bytes(
            self.protocol_version,
            self.signature_suite,
            self.agent_id,
            self.device_id,
            self.signed_at_ms,
        );
        verify_ml_dsa_87(root_public_key, &signed, &self.signature)
    }

    /// `agent_id u64 BE || device_id u64 BE || signed_at_ms u64 BE || protocol_version u16 BE ||
    /// suite u16 BE || LP(signature)`.
    fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.signature.len() + 32);
        push_u64(&mut out, self.agent_id);
        push_u64(&mut out, self.device_id);
        push_u64(&mut out, self.signed_at_ms);
        push_u16(&mut out, self.protocol_version);
        push_u16(&mut out, self.signature_suite as u16);
        push_lp(&mut out, &self.signature);
        out
    }

    fn from_bytes(bytes: &[u8]) -> Option<Self> {
        let mut rest = Reader(bytes);
        let agent_id = rest.u64()?;
        let device_id = rest.u64()?;
        let signed_at_ms = rest.u64()?;
        let protocol_version = rest.u16()?;
        if rest.u16()? != CipherSuiteId::MlDsa87 as u16 {
            return None;
        }
        let signature = rest.lp()?.to_vec();
        rest.is_empty().then_some(Self {
            agent_id,
            device_id,
            signed_at_ms,
            protocol_version,
            signature_suite: CipherSuiteId::MlDsa87,
            signature,
        })
    }
}

impl CommitAadPart {
    fn kind_and_bytes(&self) -> (u16, Vec<u8>) {
        match self {
            Self::DeviceRevocation(revocation) => (KIND_DEVICE_REVOCATION, revocation.to_bytes()),
        }
    }

    fn from_kind_and_bytes(kind: u16, bytes: &[u8]) -> Option<Self> {
        match kind {
            KIND_DEVICE_REVOCATION => {
                SignedDeviceRevocation::from_bytes(bytes).map(Self::DeviceRevocation)
            }
            _ => None,
        }
    }
}

/// The authenticated data for a commit that carries `parts`:
/// `HDR("bba-commit-parts-v1", v=1, the MLS suite) || count u16 BE || (kind u16 BE || LP(bytes))*`.
/// No parts give no bytes, as in every commit before the list existed.
pub fn encode_commit_parts(parts: &[CommitAadPart]) -> Result<Vec<u8>, CryptoError> {
    if parts.is_empty() {
        return Ok(Vec::new());
    }
    let count = u16::try_from(parts.len())
        .ok()
        .filter(|_| parts.len() <= MAX_COMMIT_PARTS)
        .ok_or_else(|| {
            CryptoError::Mls(format!(
                "a commit carries at most {MAX_COMMIT_PARTS} parts, got {}",
                parts.len()
            ))
        })?;
    let mut out = header();
    push_u16(&mut out, count);
    for part in parts {
        let (kind, bytes) = part.kind_and_bytes();
        push_u16(&mut out, kind);
        push_lp(&mut out, &bytes);
    }
    if out.len() > MAX_COMMIT_PARTS_BYTES {
        return Err(CryptoError::Mls(format!(
            "the parts of a commit take at most {MAX_COMMIT_PARTS_BYTES} bytes, got {}",
            out.len()
        )));
    }
    Ok(out)
}

/// The parts that a commit's authenticated data carries, in their order. Bytes that aren't a
/// well-formed list give none, and a part that this `hgy` can't read is left out.
#[must_use]
pub fn decode_commit_parts(authenticated_data: &[u8]) -> Vec<CommitAadPart> {
    read_list(authenticated_data).unwrap_or_default()
}

fn read_list(bytes: &[u8]) -> Option<Vec<CommitAadPart>> {
    if bytes.len() > MAX_COMMIT_PARTS_BYTES {
        return None;
    }
    let mut rest = Reader(bytes.strip_prefix(header().as_slice())?);
    let count = usize::from(rest.u16()?);
    if count == 0 || count > MAX_COMMIT_PARTS {
        return None;
    }
    let mut parts = Vec::with_capacity(count);
    for _ in 0..count {
        let kind = rest.u16()?;
        parts.extend(CommitAadPart::from_kind_and_bytes(kind, rest.lp()?));
    }
    rest.is_empty().then_some(parts)
}

fn header() -> Vec<u8> {
    push_hdr(
        COMMIT_PARTS_V1_DOMAIN,
        PROTOCOL_VERSION,
        CipherSuiteId::MlsPqCnsa2Level5,
    )
}

/// Reads big-endian fields from the front of a slice.
struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, len: usize) -> Option<&'a [u8]> {
        let (head, tail) = self.0.split_at_checked(len)?;
        self.0 = tail;
        Some(head)
    }

    fn array<const N: usize>(&mut self) -> Option<[u8; N]> {
        self.take(N)?.try_into().ok()
    }

    fn u16(&mut self) -> Option<u16> {
        self.array().map(u16::from_be_bytes)
    }

    fn u64(&mut self) -> Option<u64> {
        self.array().map(u64::from_be_bytes)
    }

    /// A `u32 BE` length and that many bytes.
    fn lp(&mut self) -> Option<&'a [u8]> {
        let len = self.array().map(u32::from_be_bytes)?;
        self.take(usize::try_from(len).ok()?)
    }

    fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}
