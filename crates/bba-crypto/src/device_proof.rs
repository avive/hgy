//! What a commit or a GroupInfo carries about one device, so that a member can check it without
//! asking the server: its proof, its key alone, or the Root key's signature on its revocation.

use crate::byte_reader::ByteReader;
use crate::signing_primitives::{push_lp, push_u16, push_u64};
use crate::{
    AgentIdentity, CryptoError, DeviceKeyHashes, PROTOCOL_VERSION, SigningDevice,
    canonical_device_revoke_bytes, verify_device_certificate, verify_ml_dsa_87,
};
use bba_proto::CipherSuiteId;

/// A device's proof: its signing key, its certificate and its agent's Root public key. The HPKE key
/// is there as its hash, because the certificate covers it and nobody seals to it from here.
///
/// **The proof ties the key to the agent, and to the device ID only by its own claim:** the
/// certificate names no ID. What the device signed ties the two. A statement names its signing
/// device. For the device that makes a commit, check the leaf's credential under exactly
/// [`Self::signing_pubkey`], with [`crate::verify_bound_mls_credential`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceProof {
    pub device: SigningDevice,
    pub signing_pubkey: Vec<u8>,
    pub hpke_suite: CipherSuiteId,
    pub hpke_pubkey_sha384: [u8; 48],
    pub root_pubkey: Vec<u8>,
    pub protocol_version: u16,
    pub signature_suite: CipherSuiteId,
    pub certificate: Vec<u8>,
}

impl DeviceProof {
    /// The agent that this proof claims, with the Root key that it carries.
    #[must_use]
    pub fn claimed_agent(&self) -> AgentIdentity {
        AgentIdentity::of(self.device.agent_id, &self.root_pubkey)
    }

    /// Verify that this is a certified device of `agent`: the proof carries that agent's Root key,
    /// and the certificate verifies under it. For an agent that the reader meets here for the first
    /// time, pass [`Self::claimed_agent`] and remember it.
    pub fn verify(&self, agent: &AgentIdentity) -> Result<(), CryptoError> {
        if self.claimed_agent() != *agent {
            return Err(CryptoError::GroupStatement(
                "the device's proof carries another agent's Root key",
            ));
        }
        let keys = DeviceKeyHashes {
            signing_pubkey_sha384: crate::sha384(&self.signing_pubkey),
            hpke_suite: self.hpke_suite,
            hpke_pubkey_sha384: self.hpke_pubkey_sha384,
        };
        verify_device_certificate(
            &self.root_pubkey,
            &keys,
            self.protocol_version,
            self.signature_suite,
            &self.certificate,
        )
    }

    /// `agent_id u64 BE || device_id u64 BE || LP(signing_pubkey) || hpke_suite u16 BE ||
    /// hpke_pubkey_sha384 (48 B) || LP(root_pubkey) || protocol_version u16 BE || suite u16 BE ||
    /// LP(certificate)`.
    pub(crate) fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(
            self.signing_pubkey.len() + self.root_pubkey.len() + self.certificate.len() + 82,
        );
        push_device(&mut out, self.device);
        push_lp(&mut out, &self.signing_pubkey);
        push_u16(&mut out, self.hpke_suite as u16);
        out.extend_from_slice(&self.hpke_pubkey_sha384);
        push_lp(&mut out, &self.root_pubkey);
        push_u16(&mut out, self.protocol_version);
        push_u16(&mut out, self.signature_suite as u16);
        push_lp(&mut out, &self.certificate);
        out
    }

    pub(crate) fn from_bytes(bytes: &[u8]) -> Option<Self> {
        let mut rest = ByteReader(bytes);
        let proof = Self {
            device: read_device(&mut rest)?,
            signing_pubkey: rest.lp()?.to_vec(),
            hpke_suite: rest.hpke_suite()?,
            hpke_pubkey_sha384: rest.array()?,
            root_pubkey: rest.lp()?.to_vec(),
            protocol_version: rest.u16()?,
            signature_suite: rest.signature_suite()?,
            certificate: rest.lp()?.to_vec(),
        };
        rest.end_with(proof)
    }
}

/// The signing key of a device that puts itself back into a group. Its new leaf names the agent and
/// the device and not the key. The key counts only when it signed both leaves, the new one and the
/// one that the device had: check each with [`crate::verify_bound_mls_credential`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceKey {
    pub device: SigningDevice,
    pub signing_pubkey: Vec<u8>,
}

impl DeviceKey {
    /// `agent_id u64 BE || device_id u64 BE || LP(signing_pubkey)`.
    pub(crate) fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.signing_pubkey.len() + 20);
        push_device(&mut out, self.device);
        push_lp(&mut out, &self.signing_pubkey);
        out
    }

    pub(crate) fn from_bytes(bytes: &[u8]) -> Option<Self> {
        let mut rest = ByteReader(bytes);
        let key = Self {
            device: read_device(&mut rest)?,
            signing_pubkey: rest.lp()?.to_vec(),
        };
        rest.end_with(key)
    }
}

/// The revocation of one device, `bba-device-revoke-v1`, with what a reader needs to check it.
///
/// It carries the Root public key, because a member remembers an agent's identity hash and not its
/// key. A server that hides the revocation would not show that key either.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedDeviceRevocation {
    pub agent_id: u64,
    pub device_id: u64,
    /// The time that the Root key signed. The server's own time for the revocation differs.
    pub signed_at_ms: u64,
    pub protocol_version: u16,
    pub signature_suite: CipherSuiteId,
    pub root_pubkey: Vec<u8>,
    pub signature: Vec<u8>,
}

impl SignedDeviceRevocation {
    /// Verify that the Root key of `agent` revoked this device of its own. Pass the identity that the
    /// reader remembers, and never one made from [`Self::root_pubkey`]: anybody can sign with a Root
    /// key of their own. Refuses a protocol version or a signature suite it doesn't know.
    pub fn verify(&self, agent: &AgentIdentity) -> Result<(), CryptoError> {
        if AgentIdentity::of(self.agent_id, &self.root_pubkey) != *agent {
            return Err(CryptoError::GroupStatement(
                "the revocation carries another agent's Root key",
            ));
        }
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
        verify_ml_dsa_87(&self.root_pubkey, &signed, &self.signature)
    }

    /// `agent_id u64 BE || device_id u64 BE || signed_at_ms u64 BE || protocol_version u16 BE ||
    /// suite u16 BE || LP(root_pubkey) || LP(signature)`.
    pub(crate) fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.root_pubkey.len() + self.signature.len() + 36);
        push_u64(&mut out, self.agent_id);
        push_u64(&mut out, self.device_id);
        push_u64(&mut out, self.signed_at_ms);
        push_u16(&mut out, self.protocol_version);
        push_u16(&mut out, self.signature_suite as u16);
        push_lp(&mut out, &self.root_pubkey);
        push_lp(&mut out, &self.signature);
        out
    }

    pub(crate) fn from_bytes(bytes: &[u8]) -> Option<Self> {
        let mut rest = ByteReader(bytes);
        let revocation = Self {
            agent_id: rest.u64()?,
            device_id: rest.u64()?,
            signed_at_ms: rest.u64()?,
            protocol_version: rest.u16()?,
            signature_suite: rest.signature_suite()?,
            root_pubkey: rest.lp()?.to_vec(),
            signature: rest.lp()?.to_vec(),
        };
        rest.end_with(revocation)
    }
}

fn push_device(out: &mut Vec<u8>, device: SigningDevice) {
    push_u64(out, device.agent_id);
    push_u64(out, device.device_id);
}

fn read_device(from: &mut ByteReader<'_>) -> Option<SigningDevice> {
    Some(SigningDevice {
        agent_id: from.u64()?,
        device_id: from.u64()?,
    })
}
