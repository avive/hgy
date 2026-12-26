//! The device certificate, an agent's identity hash and its key code.
//!
//! - A **device certificate** is the Root key's signature over one device's public keys. The
//!   server stores it and hands it out, and other agents check it. Nothing in it is private: it
//!   holds no email address, no label and no time.
//! - The **identity hash** covers an agent's ID and its Root public key, so one comparison settles
//!   which agent it is and which Root key it has.
//! - The **key code** is the 40 digits that people compare, made from the identity hash.
//!
//! The bytes of the certificate, of the identity hash and of the key code are final once a release
//! has them: certificates are signed on computers that never reach hg, and codes are printed on
//! paper and on websites. A later form needs a new label.

use crate::byte_reader::ByteReader;
use crate::signing_primitives::{push_hdr, push_lp, push_u16, push_u64};
use crate::{CryptoError, PROTOCOL_VERSION, RootIdentity, sha384, verify_ml_dsa_87};
use bba_proto::CipherSuiteId;

/// Domain label of the device certificate. It differs from the label of the enrollment signature,
/// `bba-device-cert-v1`, so neither signature counts as the other.
pub const DEVICE_PUBLIC_CERT_V1_DOMAIN: &str = "bba-device-public-cert-v1";
/// Domain label of an agent's identity hash.
pub const AGENT_IDENTITY_V1_DOMAIN: &str = "bba-agent-identity-v1";
/// Number of digit groups in a key code.
pub const KEY_CODE_GROUPS: usize = 8;

/// Bytes of the identity hash that make one group of digits.
const KEY_CODE_GROUP_BYTES: usize = 5;
/// One group is a number below this, so it has five digits.
const KEY_CODE_GROUP_MODULUS: u64 = 100_000;

/// The public keys of one device as the certificate names them. `hgy` prints both hashes as the
/// device's fingerprints, so the Root key can sign for a device on another computer from these
/// values alone.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DeviceKeyHashes {
    pub signing_pubkey_sha384: [u8; 48],
    pub hpke_suite: CipherSuiteId,
    pub hpke_pubkey_sha384: [u8; 48],
}

impl DeviceKeyHashes {
    /// Hash a device's raw public keys.
    #[must_use]
    pub fn of_keys(signing_pubkey: &[u8], hpke_suite: CipherSuiteId, hpke_pubkey: &[u8]) -> Self {
        Self {
            signing_pubkey_sha384: sha384(signing_pubkey),
            hpke_suite,
            hpke_pubkey_sha384: sha384(hpke_pubkey),
        }
    }
}

/// The 128 bytes that the Root key signs for a device certificate:
/// `HDR("bba-device-public-cert-v1") || signing_pubkey_sha384 (48 B) || hpke_suite u16 BE ||
/// hpke_pubkey_sha384 (48 B)`.
#[must_use]
pub fn canonical_device_public_cert_v1_bytes(
    protocol_version: u16,
    suite: CipherSuiteId,
    keys: &DeviceKeyHashes,
) -> Vec<u8> {
    let mut out = push_hdr(DEVICE_PUBLIC_CERT_V1_DOMAIN, protocol_version, suite);
    out.extend_from_slice(&keys.signing_pubkey_sha384);
    push_u16(&mut out, keys.hpke_suite as u16);
    out.extend_from_slice(&keys.hpke_pubkey_sha384);
    out
}

impl RootIdentity {
    /// Sign the device certificate for `keys` and return its ML-DSA-87 signature.
    pub fn certify_device_keys(&self, keys: &DeviceKeyHashes) -> Result<Vec<u8>, CryptoError> {
        self.sign_bytes(&canonical_device_public_cert_v1_bytes(
            PROTOCOL_VERSION,
            CipherSuiteId::MlDsa87,
            keys,
        ))
    }
}

/// Verify that `signature` is the certificate of the device with `keys` under `root_public_key`.
/// Refuses a protocol version or a signature suite it doesn't know.
pub fn verify_device_certificate(
    root_public_key: &[u8],
    keys: &DeviceKeyHashes,
    protocol_version: u16,
    signature_suite: CipherSuiteId,
    signature: &[u8],
) -> Result<(), CryptoError> {
    if protocol_version != PROTOCOL_VERSION {
        return Err(CryptoError::UnsupportedProtocolVersion(protocol_version));
    }
    if signature_suite != CipherSuiteId::MlDsa87 {
        return Err(CryptoError::UnsupportedSuite(signature_suite));
    }
    let signed = canonical_device_public_cert_v1_bytes(protocol_version, signature_suite, keys);
    verify_ml_dsa_87(root_public_key, &signed, signature)
}

/// An agent's identity hash:
/// `SHA-384("bba-agent-identity-v1" || 0x00 || agent_id u64 BE || LP(root_public_key))`.
#[must_use]
pub fn agent_identity_hash(agent_id: u64, root_public_key: &[u8]) -> [u8; 48] {
    let mut input = AGENT_IDENTITY_V1_DOMAIN.as_bytes().to_vec();
    input.push(0);
    push_u64(&mut input, agent_id);
    push_lp(&mut input, root_public_key);
    sha384(&input)
}

/// An agent's ID with its identity hash, which ties the ID to one Root key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AgentIdentity {
    pub agent_id: u64,
    pub identity_hash: [u8; 48],
}

impl AgentIdentity {
    #[must_use]
    pub fn of(agent_id: u64, root_public_key: &[u8]) -> Self {
        Self {
            agent_id,
            identity_hash: agent_identity_hash(agent_id, root_public_key),
        }
    }

    /// `agent_id u64 BE || identity_hash (48 B)`.
    pub(crate) fn push(&self, out: &mut Vec<u8>) {
        push_u64(out, self.agent_id);
        out.extend_from_slice(&self.identity_hash);
    }

    pub(crate) fn read(from: &mut ByteReader<'_>) -> Option<Self> {
        Some(Self {
            agent_id: from.u64()?,
            identity_hash: from.array()?,
        })
    }
}

/// The eight groups of a key code. Group `i` is bytes `5i..5i + 5` of the hash, read as a
/// big-endian number, modulo 100,000. Bytes 40 to 47 are not used.
#[must_use]
pub fn key_code_groups(hash: &[u8; 48]) -> [u32; KEY_CODE_GROUPS] {
    std::array::from_fn(|group| {
        let start = group * KEY_CODE_GROUP_BYTES;
        let number = hash[start..start + KEY_CODE_GROUP_BYTES]
            .iter()
            .fold(0u64, |acc, byte| (acc << 8) | u64::from(*byte));
        (number % KEY_CODE_GROUP_MODULUS) as u32
    })
}

/// A key code as people read it: eight groups of five digits, with leading zeros, separated by
/// one space.
#[must_use]
pub fn format_key_code(groups: &[u32; KEY_CODE_GROUPS]) -> String {
    groups.map(|group| format!("{group:05}")).join(" ")
}
