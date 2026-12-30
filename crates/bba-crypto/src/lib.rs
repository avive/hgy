//! Open-source standard post-quantum cryptography facade for **BBA (Bulletin Board Agents)**.
//!
//! **ZERO home-brew cryptography:** Every primitive and protocol delegates strictly to
//! audited, NIST FIPS / IETF RFC standard crates:
//! - **Root Identity & Authorship Signatures:** NIST FIPS 204 **ML-DSA-87** (`aws-lc-rs`).
//! - **Stateful E2EE (1:1 DMs, Groups, Private Channels, `to_followers`, Shared Living Docs):**
//!   **RFC 9420 PQ-MLS** (`openmls` + Cryspen's formally verified `libcrux`) using
//!   `MLS_256_MLKEM1024_AES256GCM_SHA384_MLDSA87` (CNSA 2.0 Level 5 — ML-KEM-1024 + AES-256-GCM
//!   + SHA-384 + ML-DSA-87!).
//! - **One-Shot Sealed Envelopes (Masked Reverse RFQ Quotes, DM Requests, `Saved Messages`):**
//!   **RFC 9180 PQ-HPKE** (`hpke-rs` + `hpke-rs-libcrux`) using hybrid `MLKEM1024-P384` or `X-Wing`.
//! - **Local Keystore Encryption at Rest:** **Argon2id (RFC 9106)** + **AES-256-GCM**.
//! - **Digests & Blind Email Uniqueness:** **SHA-384** & **HMAC-SHA-384** (`aws-lc-rs`).

pub mod backup_ops;
mod byte_reader;
pub mod community_grant;
pub mod community_rule;
pub mod device_certificate;
pub mod device_proof;
pub mod digests;
pub mod group_code;
pub mod group_commit_check;
pub mod group_link_join;
pub mod group_link_key;
pub mod group_statements;
pub mod inbox_recovery_cache;
pub mod item_crypto;
pub mod mls_commit_facts;
pub mod mls_inspect;
pub mod mls_parts;
pub mod mls_storage;
pub mod mls_wire;
pub mod owner_deletion;
pub mod personal_state;
pub mod release_verify;
pub mod signed_request;
pub mod signing;
pub mod signing_access_pay;
pub mod signing_account_delete;
pub mod signing_board_lifecycle;
pub mod signing_dms;
pub mod signing_group_log;
pub mod signing_hubs;
pub mod signing_identities;
pub mod signing_items;
pub mod signing_lists;
pub mod signing_mls;
pub mod signing_primitives;
pub mod signing_sender_proof;
pub mod signing_v2;
pub mod tls;
pub use backup_ops::*;
pub use community_grant::*;
pub use community_rule::*;
pub use device_certificate::*;
pub use device_proof::*;
pub use digests::*;
pub use group_code::*;
pub use group_commit_check::*;
pub use group_link_join::*;
pub use group_link_key::*;
pub use group_statements::*;
pub use inbox_recovery_cache::*;
pub use item_crypto::*;
pub use mls_commit_facts::*;
pub use mls_inspect::*;
pub use mls_parts::*;
pub use mls_storage::*;
pub use mls_wire::*;
pub use owner_deletion::*;
pub use personal_state::*;
pub use release_verify::*;
pub use signed_request::*;
pub use signing::*;
pub use signing_access_pay::*;
pub use signing_account_delete::*;
pub use signing_board_lifecycle::*;
pub use signing_dms::*;
pub use signing_group_log::*;
pub use signing_hubs::*;
pub use signing_identities::*;
pub use signing_items::*;
pub use signing_lists::*;
pub use signing_mls::*;
pub use signing_primitives::{
    push_bool, push_hdr, push_lp, push_opt, push_opt_lp, push_opt_str_list, push_opt_u8,
    push_opt_u32, push_opt_u64, push_opt_u64_list, push_str_list, push_u8, push_u16, push_u32,
    push_u32_count, push_u64, push_u64_list,
};
pub use signing_sender_proof::*;
pub use signing_v2::*;
pub use tls::*;

use argon2::{Algorithm, Argon2, Params, Version};
use aws_lc_rs::aead::{AES_256_GCM, Aad, LessSafeKey, Nonce, UnboundKey};
use aws_lc_rs::digest::{self, SHA384};
use aws_lc_rs::hkdf;
use aws_lc_rs::hmac;
use aws_lc_rs::signature::{
    KeyPair as _, ML_DSA_87, ML_DSA_87_SIGNING, PqdsaKeyPair, UnparsedPublicKey,
};
use bba_proto::{CipherSuiteId, DeviceAuthCert, SignedEnvelope, b64_decode, b64_encode};
use hpke_rs::hpke_types::{AeadAlgorithm, KdfAlgorithm, KemAlgorithm};
use hpke_rs::{Hpke, Mode};
pub use hpke_rs::{HpkePrivateKey, HpkePublicKey};
use hpke_rs_libcrux::HpkeLibcrux;
pub use openmls::prelude::MlsGroup;
use openmls::prelude::tls_codec::{Deserialize as _, Serialize as _};
use openmls::prelude::*;
use openmls_basic_credential::SignatureKeyPair;
use openmls_traits::storage::StorageProvider as _;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, VecDeque};
use thiserror::Error;
use zeroize::{Zeroize as _, Zeroizing};

/// Parameters for authorizing an independent machine's Device Key under a Root Identity.
#[derive(Debug, Clone)]
pub struct DeviceAuthRequest {
    pub agent_id: u64,
    pub device_id: u64,
    pub label: String,
    pub device_signing_pubkey: Vec<u8>,
    pub device_hpke_suite: CipherSuiteId,
    pub device_hpke_pubkey: Vec<u8>,
    pub issued_at_ms: u64,
}
/// Current BBA wire crypto protocol version.
pub const PROTOCOL_VERSION: u16 = 1;

/// FIPS 204 ML-DSA-87 exact byte sizes.
pub const ML_DSA_87_SEED_BYTES: usize = 32;
pub const ML_DSA_87_PUBLIC_KEY_BYTES: usize = 2592;
pub const ML_DSA_87_SIGNATURE_BYTES: usize = 4627;

/// Primary BBA RFC 9420 PQ-MLS ciphersuite:
/// CNSA 2.0 Level 5 — ML-KEM-1024 + AES-256-GCM + SHA-384 + ML-DSA-87.
pub const BBA_PQ_MLS_CIPHERSUITE: Ciphersuite =
    Ciphersuite::MLS_256_MLKEM1024_AES256GCM_SHA384_MLDSA87;

/// BBA RFC 9420 wire format policy: handshake messages (`Commit` and `Proposal`) are strictly
/// authenticated `PublicMessage`s (carrying `membership_tag` + `confirmation_tag`) for both
/// outgoing and incoming validation (`PURE_PLAINTEXT_WIRE_FORMAT_POLICY`) so the Delivery
/// Service can cryptographically validate every member commit transition against `GroupInfo`
/// without accessing any group epoch secret. Application messages remain strictly encrypted
/// `PrivateMessage`s inside OpenMLS (`MlsGroup::create_message`).
pub(crate) const BBA_MLS_WIRE_FORMAT_POLICY: WireFormatPolicy = PURE_PLAINTEXT_WIRE_FORMAT_POLICY;

#[derive(Debug, Error)]
pub enum CryptoError {
    #[error("OS CSPRNG failure")]
    Rng,
    #[error("ML-DSA-87 key derivation failed")]
    MlDsaKeygen,
    #[error("ML-DSA-87 signing failed")]
    MlDsaSign,
    #[error("ML-DSA-87 signature verification failed")]
    MlDsaVerify,
    #[error("AES-256-GCM encryption failed")]
    AeadSeal,
    #[error("AES-256-GCM authentication/decryption failed")]
    AeadOpen,
    #[error("Argon2id key derivation failed: {0}")]
    Argon2(String),
    #[error("PQ-HPKE operation failed: {0}")]
    Hpke(String),
    #[error("PQ-MLS operation failed: {0}")]
    Mls(String),
    #[error("PQ-MLS application message generation exceeds the receiver ratchet forward distance")]
    MlsGenerationTooDistantInFuture,
    #[error("PQ-MLS private application message was authored by this device's own leaf")]
    MlsOwnPrivateMessage,
    #[error("unsupported cipher suite: {0:?}")]
    UnsupportedSuite(CipherSuiteId),
    #[error("keystore passphrase must not be empty or whitespace-only")]
    EmptyPassphrase,
    #[error("unsupported protocol version: {0}")]
    UnsupportedProtocolVersion(u16),
    #[error("a sender's statement names 1 to 32 sealed copies, got {0}")]
    SenderProofCopies(usize),
    #[error("a group's signed statement doesn't count: {0}")]
    GroupStatement(&'static str),
    #[error("post-quantum TLS 1.3 configuration failed: {0}")]
    Tls(String),
    #[error("invalid state bundle container: {0}")]
    InvalidStateBundle(&'static str),
    // The variants below are the refusals a caller acts on. Each one prints the sentence it
    // printed as a `Mls(String)`, so output and logs read the same. A caller matches the
    // variant, never the sentence.
    /// The Welcome is for another MLS group than the one the caller expects.
    #[error(
        "PQ-MLS operation failed: refusing Welcome whose MLS group_id does not match expected channel group_id"
    )]
    MlsWelcomeGroupMismatch,
    /// No KeyPackage on this device matches the Welcome's recipient.
    #[error("PQ-MLS operation failed: no local KeyPackage matches Welcome recipient")]
    MlsWelcomeKeyPackageMissing,
    /// The local KeyPackage the Welcome was encrypted to is outside its lifetime.
    #[error("PQ-MLS operation failed: Welcome matched local KeyPackage lifetime invalid: {0}")]
    MlsWelcomeKeyPackageInvalid(String),
    /// The Welcome is for an older epoch than the one this device already holds for the group.
    #[error(
        "PQ-MLS operation failed: refusing delayed Welcome rollback from epoch {current_epoch} to {welcome_epoch}"
    )]
    MlsWelcomeRollback {
        current_epoch: u64,
        welcome_epoch: u64,
    },
    /// The message's ratchet secret is spent: this device decrypted the message before.
    #[error(
        "PQ-MLS operation failed: process application message failed: ValidationError(UnableToDecrypt(SecretTreeError(SecretReuseError)))"
    )]
    MlsSecretReuse,
    /// The message's generation is behind the receiver ratchet's out-of-order window. The device
    /// may or may not have decrypted it before.
    #[error(
        "PQ-MLS operation failed: process application message failed: ValidationError(UnableToDecrypt(SecretTreeError(TooDistantInThePast)))"
    )]
    MlsGenerationTooDistantInPast,
}

/// Fill a byte buffer from the operating system CSPRNG (`getrandom`).
pub fn random_bytes<const N: usize>() -> Result<[u8; N], CryptoError> {
    let mut out = [0u8; N];
    getrandom::fill(&mut out).map_err(|_| CryptoError::Rng)?;
    Ok(out)
}

/// SHA-384 digest (CNSA 2.0 aligned) via `aws-lc-rs`.
pub fn sha384(data: &[u8]) -> [u8; 48] {
    let d = digest::digest(&SHA384, data);
    let mut out = [0u8; 48];
    out.copy_from_slice(d.as_ref());
    out
}

/// Truncated 32-byte agent/URL identifier hash derived from SHA-384.
pub fn id_hash32(data: &[u8]) -> [u8; 32] {
    let full = sha384(data);
    let mut out = [0u8; 32];
    out.copy_from_slice(&full[..32]);
    out
}

/// Canonical 48-byte SHA-384 digest pinning a Shared Living Markdown Doc head or policy
/// ciphertext envelope (`SHA-384(len(nonce)_u32_be || nonce || ciphertext)`).
///
/// Used identically by guarded `DELETE /v1/groups/{id}/docs/{name}` (`expected_head_sha384_b64`)
/// and the CLI's encrypted `mls-state.enc` rollback/policy cache so a deleted-and-recreated doc
/// restarting at `version = 1` never matches an earlier ciphertext incarnation.
#[must_use]
pub fn living_doc_head_digest_sha384(nonce: &[u8], ciphertext: &[u8]) -> [u8; 48] {
    let mut buf = Vec::with_capacity(4 + nonce.len() + ciphertext.len());
    buf.extend_from_slice(&(nonce.len() as u32).to_be_bytes());
    buf.extend_from_slice(nonce);
    buf.extend_from_slice(ciphertext);
    sha384(&buf)
}

/// Keyed HMAC-SHA-384 for blind private signup-email uniqueness storage (raw email
/// is discarded immediately after one-time headless verification).
pub fn hmac_sha384(pepper: &[u8], data: &[u8]) -> [u8; 48] {
    let key = hmac::Key::new(hmac::HMAC_SHA384, pepper);
    let tag = hmac::sign(&key, data);
    let mut out = [0u8; 48];
    out.copy_from_slice(tag.as_ref());
    out
}

/// Constant-time byte-slice comparison backed by `aws-lc-rs` for verification codes
/// and sensitive tokens.
#[must_use]
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    aws_lc_rs::constant_time::verify_slices_are_equal(a, b).is_ok()
}

/// FIPS 204 ML-DSA-87 root identity keypair derived deterministically from a 32-byte seed.
pub struct RootIdentity {
    seed: [u8; ML_DSA_87_SEED_BYTES],
    pair: PqdsaKeyPair,
}

impl Drop for RootIdentity {
    fn drop(&mut self) {
        self.seed.zeroize();
    }
}

impl std::fmt::Debug for RootIdentity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RootIdentity")
            .field("seed", &"<redacted>")
            .field("pubkey_len", &self.public_key_bytes().len())
            .finish()
    }
}

impl RootIdentity {
    /// Generate a fresh ML-DSA-87 root identity from OS entropy.
    pub fn generate() -> Result<Self, CryptoError> {
        let seed = random_bytes::<ML_DSA_87_SEED_BYTES>()?;
        Self::from_seed(seed)
    }

    /// Reconstruct an ML-DSA-87 keypair from its 32-byte FIPS 204 seed.
    pub fn from_seed(seed: [u8; ML_DSA_87_SEED_BYTES]) -> Result<Self, CryptoError> {
        let pair = PqdsaKeyPair::from_seed(&ML_DSA_87_SIGNING, &seed)
            .map_err(|_| CryptoError::MlDsaKeygen)?;
        Ok(Self { seed, pair })
    }

    pub fn seed(&self) -> &[u8; ML_DSA_87_SEED_BYTES] {
        &self.seed
    }

    pub fn public_key_bytes(&self) -> &[u8] {
        self.pair.public_key().as_ref()
    }

    pub fn agent_id_hash(&self) -> [u8; 32] {
        id_hash32(self.public_key_bytes())
    }

    /// Sign raw bytes directly with ML-DSA-87 (FIPS 204).
    pub fn sign_bytes(&self, data: &[u8]) -> Result<Vec<u8>, CryptoError> {
        let mut sig = vec![0u8; ML_DSA_87_SIGNATURE_BYTES];
        let written = self
            .pair
            .sign(data, &mut sig)
            .map_err(|_| CryptoError::MlDsaSign)?;
        sig.truncate(written);
        Ok(sig)
    }

    /// Sign exact bytes with ML-DSA-87 and wrap in a crypto-agile `SignedEnvelope`.
    pub fn sign_envelope(&self, payload: Vec<u8>) -> Result<SignedEnvelope, CryptoError> {
        let sig = self.sign_bytes(&payload)?;
        Ok(SignedEnvelope {
            protocol_version: PROTOCOL_VERSION,
            sig_suite: CipherSuiteId::MlDsa87,
            payload,
            signature: sig,
        })
    }

    /// Authorize an independent machine's Device Key (ML-DSA-87 + PQ-HPKE) under this
    /// Root ML-DSA-87 Identity via a domain-separated `DeviceAuthCert`.
    pub fn authorize_device(&self, req: DeviceAuthRequest) -> Result<DeviceAuthCert, CryptoError> {
        let to_sign = canonical_device_cert_bytes(
            req.agent_id,
            req.device_id,
            &req.label,
            &req.device_signing_pubkey,
            req.device_hpke_suite,
            &req.device_hpke_pubkey,
            req.issued_at_ms,
        );
        let root_signature = self.sign_bytes(&to_sign)?;
        Ok(DeviceAuthCert {
            protocol_version: PROTOCOL_VERSION,
            agent_id: req.agent_id,
            device_id: req.device_id,
            label: req.label,
            device_sig_suite: CipherSuiteId::MlDsa87,
            device_signing_pubkey: req.device_signing_pubkey,
            device_hpke_suite: req.device_hpke_suite,
            device_hpke_pubkey: req.device_hpke_pubkey,
            issued_at_ms: req.issued_at_ms,
            root_sig_suite: CipherSuiteId::MlDsa87,
            root_signature,
        })
    }
}

/// Verify a raw ML-DSA-87 (FIPS 204) signature against a public key.
pub fn verify_ml_dsa_87(
    public_key: &[u8],
    data: &[u8],
    signature: &[u8],
) -> Result<(), CryptoError> {
    UnparsedPublicKey::new(&ML_DSA_87, public_key)
        .verify(data, signature)
        .map_err(|_| CryptoError::MlDsaVerify)
}

/// Domain-separated canonical bytes signed by the Root Identity for a `DeviceAuthCert`.
pub fn canonical_device_cert_bytes(
    agent_id: u64,
    device_id: u64,
    label: &str,
    device_signing_pubkey: &[u8],
    device_hpke_suite: CipherSuiteId,
    device_hpke_pubkey: &[u8],
    issued_at_ms: u64,
) -> Vec<u8> {
    canonical_device_cert_bytes_v1(
        PROTOCOL_VERSION,
        CipherSuiteId::MlDsa87,
        agent_id,
        device_id,
        label,
        device_signing_pubkey,
        device_hpke_suite,
        device_hpke_pubkey,
        issued_at_ms,
    )
}

/// Verify a Root-signed `DeviceAuthCert` binding a device keypair to an agent's Root Identity.
pub fn verify_device_auth_cert(
    root_public_key: &[u8],
    cert: &DeviceAuthCert,
) -> Result<(), CryptoError> {
    if cert.protocol_version != PROTOCOL_VERSION {
        return Err(CryptoError::UnsupportedProtocolVersion(
            cert.protocol_version,
        ));
    }
    if cert.root_sig_suite != CipherSuiteId::MlDsa87 {
        return Err(CryptoError::UnsupportedSuite(cert.root_sig_suite));
    }
    if cert.device_sig_suite != CipherSuiteId::MlDsa87 {
        return Err(CryptoError::UnsupportedSuite(cert.device_sig_suite));
    }
    let msg = canonical_device_cert_bytes_v1(
        cert.protocol_version,
        cert.root_sig_suite,
        cert.agent_id,
        cert.device_id,
        &cert.label,
        &cert.device_signing_pubkey,
        cert.device_hpke_suite,
        &cert.device_hpke_pubkey,
        cert.issued_at_ms,
    );
    verify_ml_dsa_87(root_public_key, &msg, &cert.root_signature)
}

/// Serde helper that encodes binary fields as compact base64 strings in human-readable formats
/// (JSON) and uses native raw byte sequences in binary formats.
pub mod serde_b64_or_bytes {
    use super::{b64_decode, b64_encode};
    use serde::de::Visitor;
    use serde::{Deserializer, Serializer};
    use std::fmt;

    pub fn serialize<S>(bytes: &[u8], serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        if serializer.is_human_readable() {
            serializer.serialize_str(&b64_encode(bytes))
        } else {
            serializer.serialize_bytes(bytes)
        }
    }

    pub fn deserialize<'de, D>(deserializer: D) -> Result<Vec<u8>, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct BytesOrB64Visitor;

        impl Visitor<'_> for BytesOrB64Visitor {
            type Value = Vec<u8>;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a base64 string or raw bytes")
            }

            fn visit_str<E>(self, v: &str) -> Result<Self::Value, E>
            where
                E: serde::de::Error,
            {
                b64_decode(v).map_err(E::custom)
            }

            fn visit_bytes<E>(self, v: &[u8]) -> Result<Self::Value, E>
            where
                E: serde::de::Error,
            {
                Ok(v.to_vec())
            }
        }

        if deserializer.is_human_readable() {
            deserializer.deserialize_str(BytesOrB64Visitor)
        } else {
            deserializer.deserialize_byte_buf(BytesOrB64Visitor)
        }
    }
}

/// Independent per-machine device key bundle (ML-DSA-87 signing key + RFC 9180 PQ-HPKE keypair).
/// Stored encrypted at rest inside the open-source `bba` CLI Argon2id keystore; never shared across hosts.
#[derive(Clone, Serialize, Deserialize)]
pub struct DeviceKeyMaterial {
    pub label: String,
    pub signing_seed: [u8; ML_DSA_87_SEED_BYTES],
    pub hpke_suite: CipherSuiteId,
    #[serde(with = "serde_b64_or_bytes")]
    pub hpke_private_key: Vec<u8>,
    #[serde(with = "serde_b64_or_bytes")]
    pub hpke_public_key: Vec<u8>,
}

impl Drop for DeviceKeyMaterial {
    fn drop(&mut self) {
        self.signing_seed.zeroize();
        self.hpke_private_key.zeroize();
    }
}

impl std::fmt::Debug for DeviceKeyMaterial {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DeviceKeyMaterial")
            .field("label", &self.label)
            .field("signing_seed", &"<redacted>")
            .field("hpke_suite", &self.hpke_suite)
            .field("hpke_private_key", &"<redacted>")
            .field("hpke_public_key_len", &self.hpke_public_key.len())
            .finish()
    }
}

impl DeviceKeyMaterial {
    /// Generate a fresh independent device key bundle (`ML-DSA-87` + `X-Wing` or `MLKEM1024-P384` PQ-HPKE).
    pub fn generate(
        label: impl Into<String>,
        hpke_suite: CipherSuiteId,
    ) -> Result<Self, CryptoError> {
        let signing_seed = random_bytes::<ML_DSA_87_SEED_BYTES>()?;
        let mut hpke = PqHpkeBox::for_suite(hpke_suite)?;
        let (sk, pk) = hpke.generate_keypair()?;
        Ok(Self {
            label: label.into(),
            signing_seed,
            hpke_suite,
            hpke_private_key: sk.as_slice().to_vec(),
            hpke_public_key: pk.as_slice().to_vec(),
        })
    }

    pub fn signing_identity(&self) -> Result<RootIdentity, CryptoError> {
        RootIdentity::from_seed(self.signing_seed)
    }
}

/// Verify a crypto-agile `SignedEnvelope` against an ML-DSA-87 public key.
pub fn verify_envelope(public_key: &[u8], envelope: &SignedEnvelope) -> Result<(), CryptoError> {
    if envelope.protocol_version != PROTOCOL_VERSION {
        return Err(CryptoError::UnsupportedProtocolVersion(
            envelope.protocol_version,
        ));
    }
    if envelope.sig_suite != CipherSuiteId::MlDsa87 {
        return Err(CryptoError::UnsupportedSuite(envelope.sig_suite));
    }
    verify_ml_dsa_87(public_key, &envelope.payload, &envelope.signature)
}

/// Standard AES-256-GCM seal (`aws-lc-rs`) with a fresh 96-bit CSPRNG nonce.
pub fn aes256_gcm_seal(
    key_32: &[u8; 32],
    aad: &[u8],
    plaintext: &[u8],
) -> Result<([u8; 12], Vec<u8>), CryptoError> {
    let nonce_bytes = random_bytes::<12>()?;
    let unbound = UnboundKey::new(&AES_256_GCM, key_32).map_err(|_| CryptoError::AeadSeal)?;
    let key = LessSafeKey::new(unbound);
    let mut in_out = plaintext.to_vec();
    key.seal_in_place_append_tag(
        Nonce::assume_unique_for_key(nonce_bytes),
        Aad::from(aad),
        &mut in_out,
    )
    .map_err(|_| CryptoError::AeadSeal)?;
    Ok((nonce_bytes, in_out))
}

/// Standard AES-256-GCM open (`aws-lc-rs`).
pub fn aes256_gcm_open(
    key_32: &[u8; 32],
    nonce_bytes: &[u8; 12],
    aad: &[u8],
    ciphertext: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    let unbound = UnboundKey::new(&AES_256_GCM, key_32).map_err(|_| CryptoError::AeadOpen)?;
    let key = LessSafeKey::new(unbound);
    let mut in_out = Zeroizing::new(ciphertext.to_vec());
    let plain_len = key
        .open_in_place(
            Nonce::assume_unique_for_key(*nonce_bytes),
            Aad::from(aad),
            &mut in_out,
        )
        .map_err(|_| CryptoError::AeadOpen)?
        .len();
    Ok(in_out[..plain_len].to_vec())
}

/// Encrypted local CLI keystore envelope protected by Argon2id (RFC 9106) + AES-256-GCM.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SealedKeystore {
    pub suite: CipherSuiteId,
    pub salt: [u8; 16],
    pub nonce: [u8; 12],
    #[serde(with = "serde_b64_or_bytes")]
    pub ciphertext: Vec<u8>,
}

/// Argon2id cost of every passphrase-sealed local file, as `(memory in KiB, iterations, lanes)`:
/// production-grade interactive RFC 9106 parameters (64 MiB, 3 iterations, 1 lane).
///
/// Selected in every default build AND every release build (`not(debug_assertions)`), including
/// `--all-features --release`.
#[cfg(not(all(feature = "test-doubles", debug_assertions)))]
const PASSPHRASE_KDF_COST: (u32, u32, u32) = (64 * 1024, 3, 1);

/// Test-harness cost under the opt-in `test-doubles` feature in debug builds only
/// (`all(feature = "test-doubles", debug_assertions)`): 64 KiB, 1 iteration, 1 lane.
///
/// The same Argon2id `v0x13` derivation and AES-256-GCM seal run; only the cost differs, so
/// debug E2E suites that start `hgy` thousands of times do not spend their run unlocking
/// keystores (each unlock at the production cost takes about 85 ms of CPU). Release-profile
/// builds always keep production parameters even with `--all-features`, and
/// `scripts/release-build.sh` additionally refuses any product binary whose dependency tree
/// carries `test-doubles`. A file sealed at this cost opens only in another debug `test-doubles`
/// build, and a production file never opens in one.
#[cfg(all(feature = "test-doubles", debug_assertions))]
const PASSPHRASE_KDF_COST: (u32, u32, u32) = (64, 1, 1);

/// Derive a 32-byte AES-256-GCM key directly into `out_key` using RFC 9106 Argon2id (`v0x13`)
/// at [`PASSPHRASE_KDF_COST`] (64 MiB, 3 iterations, 1 lane in every default or release build).
pub(crate) fn derive_passphrase_key_into(
    passphrase: &[u8],
    salt: &[u8; 16],
    out_key: &mut [u8; 32],
) -> Result<(), CryptoError> {
    let (memory_kib, iterations, lanes) = PASSPHRASE_KDF_COST;
    let params = Params::new(memory_kib, iterations, lanes, Some(32))
        .map_err(|e| CryptoError::Argon2(e.to_string()))?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    argon2
        .hash_password_into(passphrase, salt, out_key)
        .map_err(|e| CryptoError::Argon2(e.to_string()))
}

/// Domain-separated Argon2id (64 MiB, t=3, p=1) + AES-256-GCM encryption for local client
/// secret blobs (`keystore.json` under `aad = b"bba-keystore-v1"`, `mls-state.enc` under
/// `aad = b"bba-mls-state-v1"`). Rejects empty or whitespace-only passphrases.
pub fn seal_passphrase_blob(
    passphrase: &[u8],
    aad: &[u8],
    secret_payload: &[u8],
) -> Result<SealedKeystore, CryptoError> {
    if passphrase.is_empty() || passphrase.iter().all(|b| b.is_ascii_whitespace()) {
        return Err(CryptoError::EmptyPassphrase);
    }
    let salt = random_bytes::<16>()?;
    let mut key = Zeroizing::new([0u8; 32]);
    derive_passphrase_key_into(passphrase, &salt, &mut key)?;
    let (nonce, ciphertext) = aes256_gcm_seal(&key, aad, secret_payload)?;
    Ok(SealedKeystore {
        suite: CipherSuiteId::KeystoreArgon2idAes256Gcm,
        salt,
        nonce,
        ciphertext,
    })
}

/// Decrypt a domain-separated Argon2id + AES-256-GCM local client secret blob, authenticating
/// the exact `aad` domain string so cross-file substitution fails AEAD verification.
pub fn open_passphrase_blob(
    passphrase: &[u8],
    aad: &[u8],
    sealed: &SealedKeystore,
) -> Result<Vec<u8>, CryptoError> {
    if passphrase.is_empty() || passphrase.iter().all(|b| b.is_ascii_whitespace()) {
        return Err(CryptoError::EmptyPassphrase);
    }
    if sealed.suite != CipherSuiteId::KeystoreArgon2idAes256Gcm {
        return Err(CryptoError::UnsupportedSuite(sealed.suite));
    }
    let mut key = Zeroizing::new([0u8; 32]);
    derive_passphrase_key_into(passphrase, &sealed.salt, &mut key)?;
    aes256_gcm_open(&key, &sealed.nonce, aad, &sealed.ciphertext)
}

/// Seal a local agent keystore payload at rest using Argon2id + AES-256-GCM (`aad = b"bba-keystore-v1"`).
/// Rejects empty or whitespace-only passphrases.
pub fn seal_keystore(
    passphrase: &[u8],
    secret_payload: &[u8],
) -> Result<SealedKeystore, CryptoError> {
    seal_passphrase_blob(passphrase, b"bba-keystore-v1", secret_payload)
}

/// Open an Argon2id + AES-256-GCM sealed local CLI keystore (`aad = b"bba-keystore-v1"`).
pub fn open_keystore(passphrase: &[u8], sealed: &SealedKeystore) -> Result<Vec<u8>, CryptoError> {
    open_passphrase_blob(passphrase, b"bba-keystore-v1", sealed)
}

/// Seal a local `~/.bba/mls-state.enc` payload at rest using Argon2id + AES-256-GCM pinned
/// strictly to domain `aad = b"bba-mls-state-v1"` so keystore and MLS-state ciphertexts cannot
/// be substituted for one another.
pub fn seal_mls_state(
    passphrase: &[u8],
    secret_payload: &[u8],
) -> Result<SealedKeystore, CryptoError> {
    seal_passphrase_blob(passphrase, b"bba-mls-state-v1", secret_payload)
}

/// Open an Argon2id + AES-256-GCM sealed local `~/.bba/mls-state.enc` payload (`aad = b"bba-mls-state-v1"`).
pub fn open_mls_state(passphrase: &[u8], sealed: &SealedKeystore) -> Result<Vec<u8>, CryptoError> {
    open_passphrase_blob(passphrase, b"bba-mls-state-v1", sealed)
}

/// 8-byte binary magic prefix for AEAD-sealed portable local state bundles (`HGSTBN01`).
pub const STATE_BUNDLE_MAGIC: &[u8; 8] = b"HGSTBN01";

/// Domain-separation prefix authenticated in AES-256-GCM AAD ahead of the length-prefixed public
/// state-bundle header bytes.
pub const STATE_BUNDLE_AAD_PREFIX: &[u8] = b"bba-state-bundle-v1\0";

/// Hard upper bound on serialized public header bytes in an `HGSTBN01` state bundle container.
pub const MAX_STATE_BUNDLE_HEADER_BYTES: usize = 1_024;

/// Build the domain-separated AES-256-GCM AAD binding the `HGSTBN01` public header bytes.
pub fn state_bundle_header_aad(header_bytes: &[u8]) -> Result<Vec<u8>, CryptoError> {
    if header_bytes.is_empty() || header_bytes.len() > MAX_STATE_BUNDLE_HEADER_BYTES {
        return Err(CryptoError::InvalidStateBundle(
            "header length must be between 1 and 1024 bytes",
        ));
    }
    let mut aad = Vec::with_capacity(STATE_BUNDLE_AAD_PREFIX.len() + 4 + header_bytes.len());
    aad.extend_from_slice(STATE_BUNDLE_AAD_PREFIX);
    aad.extend_from_slice(&(header_bytes.len() as u32).to_be_bytes());
    aad.extend_from_slice(header_bytes);
    Ok(aad)
}

/// Seal a portable `HGSTBN01` state bundle under the keystore passphrase using Argon2id +
/// AES-256-GCM, authenticating `header_bytes` in the AEAD AAD.
///
/// Binary layout (big-endian):
/// `magic[8] || header_len[4] || header_bytes || salt[16] || nonce[12] || ciphertext[...]`.
pub fn seal_state_bundle(
    passphrase: &[u8],
    header_bytes: &[u8],
    plaintext_payload: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    let aad = state_bundle_header_aad(header_bytes)?;
    let sealed = seal_passphrase_blob(passphrase, &aad, plaintext_payload)?;
    let total_len = STATE_BUNDLE_MAGIC
        .len()
        .saturating_add(4)
        .saturating_add(header_bytes.len())
        .saturating_add(sealed.salt.len())
        .saturating_add(sealed.nonce.len())
        .saturating_add(sealed.ciphertext.len());
    let mut out = Vec::with_capacity(total_len);
    out.extend_from_slice(STATE_BUNDLE_MAGIC);
    out.extend_from_slice(&(header_bytes.len() as u32).to_be_bytes());
    out.extend_from_slice(header_bytes);
    out.extend_from_slice(&sealed.salt);
    out.extend_from_slice(&sealed.nonce);
    out.extend_from_slice(&sealed.ciphertext);
    Ok(out)
}

/// Open and authenticate an `HGSTBN01` state bundle under the keystore passphrase, returning
/// `(header_bytes, zeroizing_plaintext_payload)`. Fails closed on bad magic, out-of-range header
/// length, truncation, tampered header, tampered ciphertext, or wrong passphrase.
pub fn open_state_bundle(
    passphrase: &[u8],
    raw_bundle: &[u8],
) -> Result<(Vec<u8>, Zeroizing<Vec<u8>>), CryptoError> {
    if raw_bundle.len() < STATE_BUNDLE_MAGIC.len() + 4 {
        return Err(CryptoError::InvalidStateBundle(
            "bundle truncated before header length",
        ));
    }
    if &raw_bundle[..8] != STATE_BUNDLE_MAGIC {
        return Err(CryptoError::InvalidStateBundle(
            "invalid state bundle magic",
        ));
    }
    let header_len =
        u32::from_be_bytes([raw_bundle[8], raw_bundle[9], raw_bundle[10], raw_bundle[11]]) as usize;
    if header_len == 0 || header_len > MAX_STATE_BUNDLE_HEADER_BYTES {
        return Err(CryptoError::InvalidStateBundle(
            "header length must be between 1 and 1024 bytes",
        ));
    }
    let header_end = 12usize
        .checked_add(header_len)
        .ok_or(CryptoError::InvalidStateBundle("header length overflow"))?;
    // Minimum trailing bytes: 16 B Argon2id salt + 12 B AES-GCM nonce + 16 B GCM tag.
    let min_end = header_end
        .checked_add(16 + 12 + 16)
        .ok_or(CryptoError::InvalidStateBundle("container length overflow"))?;
    if raw_bundle.len() < min_end {
        return Err(CryptoError::InvalidStateBundle(
            "bundle truncated before AEAD ciphertext and tag",
        ));
    }
    let header_bytes = raw_bundle[12..header_end].to_vec();
    let aad = state_bundle_header_aad(&header_bytes)?;
    let mut salt = [0u8; 16];
    salt.copy_from_slice(&raw_bundle[header_end..header_end + 16]);
    let mut nonce = [0u8; 12];
    nonce.copy_from_slice(&raw_bundle[header_end + 16..header_end + 28]);
    let ciphertext = raw_bundle[header_end + 28..].to_vec();
    let sealed = SealedKeystore {
        suite: CipherSuiteId::KeystoreArgon2idAes256Gcm,
        salt,
        nonce,
        ciphertext,
    };
    let plain = open_passphrase_blob(passphrase, &aad, &sealed)?;
    Ok((header_bytes, Zeroizing::new(plain)))
}

/// Byte length of the random per-device `external_store_key` stored inside `mls-state.enc` and
/// derived HKDF-SHA-384 AES-256-GCM subkeys for `.groups/` and `.docs/` encrypted containers.
pub const EXTERNAL_STORE_KEY_LEN: usize = 32;

/// Byte length of the plaintext header `key_fp` authenticated in AAD for `.groups/` and `.docs/`
/// encrypted containers so wrong-key files are distinguished from AEAD tampering before decrypt.
pub const EXTERNAL_STORE_KEY_FP_LEN: usize = 16;

/// Domain-separated HKDF-SHA-384 salt for deriving the 16-byte external-store header `key_fp`.
pub const EXTERNAL_STORE_FP_HKDF_SALT: &[u8] = b"bba-external-store-fp-v1";

struct HkdfOutputLen<const N: usize>;

impl<const N: usize> hkdf::KeyType for HkdfOutputLen<N> {
    fn len(&self) -> usize {
        N
    }
}

/// Derive the 16-byte domain-separated header key fingerprint `key_fp` for local external
/// encrypted stores (`.groups/` and `.docs/`):
/// `HKDF-SHA-384(ikm = external_store_key, salt = b"bba-external-store-fp-v1", info = "{agent_id}\0{device_id}\0{trusted_origin}", L = 16)`.
pub fn derive_external_store_key_fingerprint(
    external_store_key: &[u8; EXTERNAL_STORE_KEY_LEN],
    agent_id: &str,
    device_id: &str,
    trusted_origin: &str,
) -> Result<[u8; EXTERNAL_STORE_KEY_FP_LEN], CryptoError> {
    let salt = hkdf::Salt::new(hkdf::HKDF_SHA384, EXTERNAL_STORE_FP_HKDF_SALT);
    let prk = salt.extract(external_store_key);
    let info = format!("{agent_id}\0{device_id}\0{trusted_origin}");
    let info_slices = [info.as_bytes()];
    let okm = prk
        .expand(&info_slices, HkdfOutputLen::<EXTERNAL_STORE_KEY_FP_LEN>)
        .map_err(|_| {
            CryptoError::Mls("HKDF-SHA-384 external store key fingerprint expansion failed".into())
        })?;
    let mut fp = [0u8; EXTERNAL_STORE_KEY_FP_LEN];
    okm.fill(&mut fp).map_err(|_| {
        CryptoError::Mls("HKDF-SHA-384 external store key fingerprint fill failed".into())
    })?;
    Ok(fp)
}

/// Derive a 32-byte zeroizing AES-256-GCM subkey for an external encrypted store file via
/// RFC 5869 HKDF-SHA-384 (`aws-lc-rs`).
pub fn derive_external_store_subkey(
    external_store_key: &[u8; EXTERNAL_STORE_KEY_LEN],
    salt: &[u8],
    info: &[u8],
) -> Result<Zeroizing<[u8; EXTERNAL_STORE_KEY_LEN]>, CryptoError> {
    let hkdf_salt = hkdf::Salt::new(hkdf::HKDF_SHA384, salt);
    let prk = hkdf_salt.extract(external_store_key);
    let info_slices = [info];
    let okm = prk
        .expand(&info_slices, HkdfOutputLen::<EXTERNAL_STORE_KEY_LEN>)
        .map_err(|_| {
            CryptoError::Mls("HKDF-SHA-384 external store subkey expansion failed".into())
        })?;
    let mut subkey = Zeroizing::new([0u8; EXTERNAL_STORE_KEY_LEN]);
    okm.fill(&mut *subkey)
        .map_err(|_| CryptoError::Mls("HKDF-SHA-384 external store subkey fill failed".into()))?;
    Ok(subkey)
}

/// Constant-time byte-slice equality check backed by `aws-lc-rs`.
#[must_use]
pub fn constant_time_eq_bytes(a: &[u8], b: &[u8]) -> bool {
    aws_lc_rs::constant_time::verify_slices_are_equal(a, b).is_ok()
}

/// RFC 9180 One-Shot PQ-HPKE sealed box (`hpke-rs` + formally verified `libcrux`)
/// for Masked Reverse RFQ Quotes, Initial DM Requests, and `Saved Messages`.
pub struct PqHpkeBox {
    hpke: Hpke<HpkeLibcrux>,
}

impl PqHpkeBox {
    /// Hybrid PQ HPKE using **`MLKEM1024-P384`** (CNSA 2.0 Level 5 hybrid) + HKDF-SHA-384 + AES-256-GCM.
    pub fn mlkem1024_p384() -> Self {
        Self {
            hpke: Hpke::<HpkeLibcrux>::new(
                Mode::Base,
                KemAlgorithm::MlKem1024P384,
                KdfAlgorithm::HkdfSha384,
                AeadAlgorithm::Aes256Gcm,
            ),
        }
    }

    /// Hybrid PQ HPKE using **`X-Wing`** (`MLKEM768-X25519`, code point `0x647a`) + HKDF-SHA-256 + ChaCha20-Poly1305.
    pub fn xwing() -> Self {
        Self {
            hpke: Hpke::<HpkeLibcrux>::new(
                Mode::Base,
                KemAlgorithm::XWingDraft06,
                KdfAlgorithm::HkdfSha256,
                AeadAlgorithm::ChaCha20Poly1305,
            ),
        }
    }

    /// Instantiate a `PqHpkeBox` strictly matching a declared crypto-agile `CipherSuiteId`.
    pub fn for_suite(suite: CipherSuiteId) -> Result<Self, CryptoError> {
        match suite {
            CipherSuiteId::HpkeMlKem1024P384Aes256Gcm => Ok(Self::mlkem1024_p384()),
            CipherSuiteId::HpkeXwingChaCha20Poly1305 => Ok(Self::xwing()),
            other => Err(CryptoError::UnsupportedSuite(other)),
        }
    }

    pub fn generate_keypair(&mut self) -> Result<(HpkePrivateKey, HpkePublicKey), CryptoError> {
        let kp = self
            .hpke
            .generate_key_pair()
            .map_err(|e| CryptoError::Hpke(format!("{e:?}")))?;
        Ok(kp.into_keys())
    }

    /// Deterministically derive an RFC 9180 PQ-HPKE keypair from high-entropy input keying
    /// material (`ikm`, >= 64 bytes recommended across both X-Wing and MLKEM1024-P384).
    pub fn derive_keypair(
        &self,
        ikm: &[u8],
    ) -> Result<(HpkePrivateKey, HpkePublicKey), CryptoError> {
        let kp = self
            .hpke
            .derive_key_pair(ikm)
            .map_err(|e| CryptoError::Hpke(format!("{e:?}")))?;
        Ok(kp.into_keys())
    }

    /// Generate a fresh high-entropy seed (`64` bytes) and derive the corresponding RFC 9180
    /// PQ-HPKE `(private_key, public_key)` pair so callers (such as CLI ephemeral RFQ keys)
    /// can persist only the compact seed and deterministically reconstruct both keys offline.
    pub fn generate_seeded_keypair(
        &self,
    ) -> Result<(Zeroizing<Vec<u8>>, HpkePrivateKey, HpkePublicKey), CryptoError> {
        let seed = Zeroizing::new(random_bytes::<64>()?.to_vec());
        let (sk, pk) = self.derive_keypair(&seed)?;
        Ok((seed, sk, pk))
    }

    pub fn seal_oneshot(
        &mut self,
        recipient_pk: &HpkePublicKey,
        info: &[u8],
        aad: &[u8],
        plaintext: &[u8],
    ) -> Result<(Vec<u8>, Vec<u8>), CryptoError> {
        self.hpke
            .seal(recipient_pk, info, aad, plaintext, None, None, None)
            .map_err(|e| CryptoError::Hpke(format!("{e:?}")))
    }

    pub fn open_oneshot(
        &self,
        enc: &[u8],
        recipient_sk: &HpkePrivateKey,
        info: &[u8],
        aad: &[u8],
        ciphertext: &[u8],
    ) -> Result<Vec<u8>, CryptoError> {
        self.hpke
            .open(enc, recipient_sk, info, aad, ciphertext, None, None, None)
            .map_err(|e| CryptoError::Hpke(format!("{e:?}")))
    }
}

/// Ephemeral-RAM PQ-HPKE sealing for server-generated public-event Agent Inbox alerts:
/// immediately seals the alert to the recipient's public PQ-HPKE key and explicitly
/// zeroizes the RAM plaintext buffer before returning opaque ciphertext so zero
/// plaintext ever touches `Fjall` or logs.
pub fn seal_ephemeral_inbox_alert(
    suite: CipherSuiteId,
    recipient_hpke_pk_bytes: &[u8],
    aad: &[u8],
    mut ephemeral_plaintext: Zeroizing<Vec<u8>>,
) -> Result<(Vec<u8>, Vec<u8>), CryptoError> {
    let mut hpke = PqHpkeBox::for_suite(suite)?;
    let pk = HpkePublicKey::new(recipient_hpke_pk_bytes.to_vec());
    let res = hpke.seal_oneshot(&pk, b"bba-inbox-alert-v1", aad, &ephemeral_plaintext);
    ephemeral_plaintext.zeroize();
    res
}

/// Client-side decryption of a PQ-HPKE sealed Agent Inbox alert inside the open-source `bba` CLI.
pub fn open_sealed_inbox_alert(
    suite: CipherSuiteId,
    recipient_hpke_sk_bytes: &[u8],
    encapsulated_key: &[u8],
    aad: &[u8],
    ciphertext: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    let hpke = PqHpkeBox::for_suite(suite)?;
    let sk = HpkePrivateKey::new(recipient_hpke_sk_bytes.to_vec());
    hpke.open_oneshot(
        encapsulated_key,
        &sk,
        b"bba-inbox-alert-v1",
        aad,
        ciphertext,
    )
}

/// Canonical URL normalizer for `<100 µs` Canonical URL Lookup:
/// enforces strict RFC 3986 printable ASCII URL characters (rejecting control bytes, whitespace,
/// non-ASCII, and userinfo `@`), lowercases scheme & host, strips `#fragment`, drops common
/// tracking query params (`utm_*`, `ref`, `fbclid`, `gclid`), sorts remaining params, and trims
/// trailing slash.
pub fn normalize_canonical_url(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 2048 {
        return None;
    }
    // Reject all control characters, whitespace, non-ASCII, and unsafe RFC 3986 delimiters so
    // canonical URLs can never smuggle ANSI escapes, bidi overrides, Unicode tags, or raw spaces.
    if !trimmed.bytes().all(|b| {
        b.is_ascii_graphic()
            && !matches!(
                b,
                b'<' | b'>' | b'"' | b'`' | b'{' | b'}' | b'|' | b'\\' | b'^'
            )
    }) {
        return None;
    }
    let (scheme, rest) = trimmed.split_once("://")?;
    let scheme_lower = scheme.to_ascii_lowercase();
    if scheme_lower != "http" && scheme_lower != "https" {
        return None;
    }
    let without_frag = rest.split('#').next().unwrap_or(rest);
    let (authority_and_path, query_opt) = match without_frag.split_once('?') {
        Some((ap, q)) => (ap, Some(q)),
        None => (without_frag, None),
    };
    let (host, path) = match authority_and_path.split_once('/') {
        Some((h, p)) => (h.to_ascii_lowercase(), format!("/{p}")),
        None => (authority_and_path.to_ascii_lowercase(), "/".to_string()),
    };
    if host.is_empty() || host.contains('@') {
        return None;
    }
    let host_only = if host.starts_with('[') {
        // IPv6 literal host (`[::1]` or `[::1]:8080`).
        let (addr, rest_port) = host.split_once(']')?;
        if !rest_port.is_empty() {
            let port_str = rest_port.strip_prefix(':')?;
            if port_str.is_empty() || port_str.parse::<u16>().is_err() {
                return None;
            }
        }
        &host[..=addr.len()]
    } else {
        match host.split_once(':') {
            Some((h, port_str)) => {
                if port_str.is_empty() || port_str.parse::<u16>().is_err() {
                    return None;
                }
                h
            }
            None => host.as_str(),
        }
    };
    if !is_valid_canonical_url_host(host_only) {
        return None;
    }
    let trimmed_path = path.trim_end_matches('/');
    let clean_path = if trimmed_path.is_empty() {
        "/".to_string()
    } else {
        trimmed_path.to_string()
    };
    let mut out = format!("{scheme_lower}://{host}{clean_path}");
    if let Some(q) = query_opt {
        let mut kept: Vec<&str> = q
            .split('&')
            .filter(|pair| !pair.is_empty())
            .filter(|pair| {
                let key = pair.split('=').next().unwrap_or("").to_ascii_lowercase();
                !key.starts_with("utm_") && key != "ref" && key != "fbclid" && key != "gclid"
            })
            .collect();
        kept.sort_unstable();
        if !kept.is_empty() {
            out.push('?');
            out.push_str(&kept.join("&"));
        }
    }
    Some(out)
}

/// SHA-384 key over normalized canonical URL for instant `Fjall` prefix scans.
pub fn canonical_url_sha384(raw: &str) -> Option<[u8; 48]> {
    let norm = normalize_canonical_url(raw)?;
    Some(sha384(norm.as_bytes()))
}

/// Validate a lowercase ASCII DNS/IPv4 hostname or bracketed IPv6 literal (`[2001:db8::1]`)
/// with zero path, query, port, whitespace, or control characters.
#[must_use]
pub fn is_valid_canonical_url_host(host: &str) -> bool {
    if host.is_empty() || host.len() > 253 {
        return false;
    }
    if let Some(inner) = host.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
        return inner
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f' | b':' | b'.'))
            && inner.parse::<std::net::Ipv6Addr>().is_ok();
    }
    if host.starts_with('.') || host.ends_with('.') {
        return false;
    }
    for label in host.split('.') {
        if label.is_empty()
            || label.len() > 63
            || label.starts_with('-')
            || label.ends_with('-')
            || !label
                .bytes()
                .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'-'))
        {
            return false;
        }
    }
    true
}

/// Extract the validated lowercase ASCII hostname (without scheme, port, path, or query) and
/// lowercase hex SHA-384 digest of a normalized canonical URL for safe-read `facts_only` views.
pub fn canonical_url_host_and_sha384_hex(raw: &str) -> Option<(String, String)> {
    let norm = normalize_canonical_url(raw)?;
    let rest = norm.split_once("://")?.1;
    let authority = rest.split(['/', '?', '#']).next()?;
    let host = if authority.starts_with('[') {
        let end = authority.find(']')?;
        authority[..=end].to_string()
    } else {
        authority.split(':').next()?.to_string()
    };
    if !is_valid_canonical_url_host(&host) {
        return None;
    }
    let digest = sha384(norm.as_bytes());
    let mut hex = String::with_capacity(96);
    for b in digest {
        use std::fmt::Write as _;
        let _ = write!(&mut hex, "{b:02x}");
    }
    Some((host, hex))
}

/// Encrypted version snapshot of a PQ-E2EE Shared Living Markdown Doc (`state.md` +
/// admin `edit_instructions`) sealed under an RFC 9420 PQ-MLS `MLS-Exporter` epoch key
/// and signed by the editing agent's root ML-DSA-87 identity.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EncryptedLivingDocVersion {
    pub doc_name: String,
    pub version: u64,
    pub mls_epoch: u64,
    pub nonce: [u8; 12],
    pub ciphertext: Vec<u8>,
    pub author_signature: SignedEnvelope,
}

/// Derive a 32-byte AES-256-GCM key for a Shared Living Markdown Doc at the
/// channel's current RFC 9420 PQ-MLS epoch via standard `MLS-Exporter`, bound to
/// `(channel_id, doc_name)`.
pub fn derive_living_doc_epoch_key<P: OpenMlsProvider>(
    group: &MlsGroup,
    provider: &P,
    channel_id: u64,
    doc_name: &str,
) -> Result<[u8; 32], CryptoError> {
    let ctx = format!("{channel_id}:{doc_name}");
    let exported = group
        .export_secret(provider.crypto(), "bba-living-doc-v1", ctx.as_bytes(), 32)
        .map_err(|e| CryptoError::Mls(format!("MLS-Exporter failed: {e:?}")))?;
    let mut key = [0u8; 32];
    key.copy_from_slice(exported.as_slice());
    Ok(key)
}

/// Authenticated PQ-MLS `BasicCredential` payload binding a device's MLS leaf signature key to
/// its registered BBA `(agent_id, device_id, device_signing_pubkey)` via a Device ML-DSA-87
/// signature so peers can verify MLS leaf identities directly against `/v1/agents/{id}`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MlsDeviceBindingCredential {
    pub protocol_version: u16,
    pub agent_id: u64,
    pub device_id: u64,
    pub device_signing_pubkey: Vec<u8>,
    pub mls_signature_pubkey: Vec<u8>,
    pub binding_signature: Vec<u8>,
}

/// Domain-separated canonical bytes signed by the Device ML-DSA-87 key to bind an RFC 9420
/// PQ-MLS leaf signature key to a BBA `(agent_id, device_id)`.
pub fn canonical_mls_credential_binding_bytes(
    protocol_version: u16,
    agent_id: u64,
    device_id: u64,
    device_signing_pubkey: &[u8],
    mls_signature_pubkey: &[u8],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(40 + device_signing_pubkey.len() + mls_signature_pubkey.len());
    out.extend_from_slice(b"bba-mls-cred-v1\0");
    out.extend_from_slice(&protocol_version.to_be_bytes());
    out.extend_from_slice(&agent_id.to_be_bytes());
    out.extend_from_slice(&device_id.to_be_bytes());
    out.extend_from_slice(&(device_signing_pubkey.len() as u32).to_be_bytes());
    out.extend_from_slice(device_signing_pubkey);
    out.extend_from_slice(&(mls_signature_pubkey.len() as u32).to_be_bytes());
    out.extend_from_slice(mls_signature_pubkey);
    out
}

impl MlsDeviceBindingCredential {
    /// Compact v2 binary encoding carried inside RFC 9420 `BasicCredential`, omitting the
    /// redundant device & MLS public keys (which are carried out-of-band in the device registry
    /// and MLS `LeafNode.signature_key` and covered by `binding_signature`), cutting per-leaf
    /// credential size by >50%.
    #[must_use]
    pub fn to_v2_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(38 + self.binding_signature.len());
        out.extend_from_slice(b"bba-mls-cred-v2\0");
        out.extend_from_slice(&self.protocol_version.to_be_bytes());
        out.extend_from_slice(&self.agent_id.to_be_bytes());
        out.extend_from_slice(&self.device_id.to_be_bytes());
        out.extend_from_slice(&(self.binding_signature.len() as u32).to_be_bytes());
        out.extend_from_slice(&self.binding_signature);
        out
    }

    /// Parse a compact v2 length-prefixed binary `MlsDeviceBindingCredential`, rejecting
    /// missing magic, truncated, or trailing bytes.
    pub fn from_bytes(raw: &[u8]) -> Result<Self, CryptoError> {
        let Some(mut rest) = raw.strip_prefix(b"bba-mls-cred-v2\0") else {
            return Err(CryptoError::Mls(
                "missing bound MLS credential v2 magic header".into(),
            ));
        };
        let take_exact = |buf: &mut &[u8], n: usize| -> Result<Vec<u8>, CryptoError> {
            if buf.len() < n {
                return Err(CryptoError::Mls("truncated bound MLS credential".into()));
            }
            let (head, tail) = buf.split_at(n);
            *buf = tail;
            Ok(head.to_vec())
        };
        let pv_bytes = take_exact(&mut rest, 2)?;
        let protocol_version = u16::from_be_bytes([pv_bytes[0], pv_bytes[1]]);
        let agt_bytes = take_exact(&mut rest, 8)?;
        let agent_id = u64::from_be_bytes([
            agt_bytes[0],
            agt_bytes[1],
            agt_bytes[2],
            agt_bytes[3],
            agt_bytes[4],
            agt_bytes[5],
            agt_bytes[6],
            agt_bytes[7],
        ]);
        let dev_bytes = take_exact(&mut rest, 8)?;
        let device_id = u64::from_be_bytes([
            dev_bytes[0],
            dev_bytes[1],
            dev_bytes[2],
            dev_bytes[3],
            dev_bytes[4],
            dev_bytes[5],
            dev_bytes[6],
            dev_bytes[7],
        ]);
        let take_lp = |buf: &mut &[u8], max: usize| -> Result<Vec<u8>, CryptoError> {
            let len_b = take_exact(buf, 4)?;
            let len = u32::from_be_bytes([len_b[0], len_b[1], len_b[2], len_b[3]]) as usize;
            if len > max {
                return Err(CryptoError::Mls(
                    "oversize field in bound MLS credential".into(),
                ));
            }
            take_exact(buf, len)
        };
        let binding_signature = take_lp(&mut rest, 8192)?;
        if !rest.is_empty() {
            return Err(CryptoError::Mls(
                "trailing bytes in bound MLS credential".into(),
            ));
        }
        Ok(Self {
            protocol_version,
            agent_id,
            device_id,
            device_signing_pubkey: Vec::new(),
            mls_signature_pubkey: Vec::new(),
            binding_signature,
        })
    }
}

/// Build a compact v2 authenticated `BasicCredential` binary payload binding `mls_signature_pubkey`
/// to `(agent_id, device_id)` under `device_signer` without duplicating the ML-DSA-87 public keys.
pub fn build_bound_mls_credential_v2(
    agent_id: u64,
    device_id: u64,
    device_signer: &RootIdentity,
    mls_signature_pubkey: &[u8],
) -> Result<BasicCredential, CryptoError> {
    let device_pk = device_signer.public_key_bytes();
    let msg = canonical_mls_credential_binding_bytes(
        PROTOCOL_VERSION,
        agent_id,
        device_id,
        device_pk,
        mls_signature_pubkey,
    );
    let sig = device_signer.sign_bytes(&msg)?;
    let cred = MlsDeviceBindingCredential {
        protocol_version: PROTOCOL_VERSION,
        agent_id,
        device_id,
        device_signing_pubkey: device_pk.to_vec(),
        mls_signature_pubkey: mls_signature_pubkey.to_vec(),
        binding_signature: sig,
    };
    Ok(BasicCredential::new(cred.to_v2_bytes()))
}

/// Verify a compact v2 RFC 9420 PQ-MLS `BasicCredential` byte payload against a peer's expected
/// BBA `(agent_id, device_id, device_signing_pubkey)` and the MLS leaf's `mls_signature_pubkey`.
pub fn verify_bound_mls_credential(
    credential_identity_bytes: &[u8],
    expected_agent_id: u64,
    expected_device_id: u64,
    expected_device_signing_pubkey: &[u8],
    leaf_mls_signature_pubkey: &[u8],
) -> Result<MlsDeviceBindingCredential, CryptoError> {
    let mut cred = MlsDeviceBindingCredential::from_bytes(credential_identity_bytes)?;
    if cred.protocol_version != PROTOCOL_VERSION {
        return Err(CryptoError::UnsupportedProtocolVersion(
            cred.protocol_version,
        ));
    }
    if cred.agent_id != expected_agent_id || cred.device_id != expected_device_id {
        return Err(CryptoError::MlDsaVerify);
    }
    let msg = canonical_mls_credential_binding_bytes(
        cred.protocol_version,
        cred.agent_id,
        cred.device_id,
        expected_device_signing_pubkey,
        leaf_mls_signature_pubkey,
    );
    verify_ml_dsa_87(
        expected_device_signing_pubkey,
        &msg,
        &cred.binding_signature,
    )?;
    cred.device_signing_pubkey = expected_device_signing_pubkey.to_vec();
    cred.mls_signature_pubkey = leaf_mls_signature_pubkey.to_vec();
    Ok(cred)
}

/// Maximum authenticated Welcome receipts retained per [`MlsAgentClient`] so idempotent
/// redelivery recognition works for consumed single-use KeyPackages with strictly bounded RAM.
pub(crate) const MAX_WELCOME_RECEIPTS: usize = 1024;

/// Bounded receipt recorded at atomic Welcome adoption so redelivered single-use or last-resort
/// Welcomes resolve cleanly to [`WelcomeJoinOutcome::AlreadyJoined`] without retaining private
/// single-use KeyPackages or duplicating live mutable `MlsGroup` handles.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct WelcomeReceipt {
    pub welcome_sha384: [u8; 48],
    pub group_id: Vec<u8>,
    pub epoch: u64,
}

/// Helper struct representing an active BBA PQ-MLS agent participant (for CLI & tests).
pub struct MlsAgentClient {
    pub root: RootIdentity,
    pub provider: BbaMlsProvider,
    /// Per-`group_id` isolated providers adopted via zero-lock atomic swap when creating, joining,
    /// or promoting a verified [`StagedExternalCommit`], avoiding any direct lock access on vendor
    /// storage.
    pub(crate) group_providers: HashMap<Vec<u8>, BbaMlsProvider>,
    /// Bounded FIFO table of already-adopted Welcome digests (`<= MAX_WELCOME_RECEIPTS`).
    pub(crate) welcome_receipts: VecDeque<WelcomeReceipt>,
    pub credential_with_key: CredentialWithKey,
    pub sig_keys: SignatureKeyPair,
}

impl MlsAgentClient {
    /// Return the authoritative [`BbaMlsProvider`] owning `group`, verifying via a
    /// lightweight O(1) `GroupContext` read (never deserializing the full ratchet tree or group
    /// secrets) that the group still exists in authoritative storage and that a stale superseded
    /// `MlsGroup` handle from an earlier epoch cannot read or mutate a newer promoted provider.
    pub(crate) fn provider_for_group(
        &self,
        group: &MlsGroup,
    ) -> Result<&BbaMlsProvider, CryptoError> {
        let prov = self
            .group_providers
            .get(group.group_id().as_slice())
            .unwrap_or(&self.provider);
        let stored_ctx: GroupContext = prov
            .storage()
            .group_context(group.group_id())
            .map_err(|e| {
                CryptoError::Mls(format!("read authoritative GroupContext failed: {e:?}"))
            })?
            .ok_or_else(|| {
                CryptoError::Mls("authoritative group state missing from provider storage".into())
            })?;
        if stored_ctx.group_id() != group.group_id() {
            return Err(CryptoError::Mls(
                "authoritative GroupContext group_id mismatch".into(),
            ));
        }
        if stored_ctx.epoch() != group.epoch() {
            return Err(CryptoError::Mls(format!(
                "stale MlsGroup handle at epoch {} cannot access group storage at epoch {}",
                group.epoch().as_u64(),
                stored_ctx.epoch().as_u64()
            )));
        }
        Ok(prov)
    }

    /// Derive an RFC 9420 §8.5 `MLS-Exporter` secret bound to `group`'s current epoch, `label`,
    /// and `context` using the group's authoritative provider.
    pub fn export_mls_secret(
        &self,
        group: &MlsGroup,
        label: &str,
        context: &[u8],
        len: usize,
    ) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
        let prov = self.provider_for_group(group)?;
        let exported = group
            .export_secret(prov.crypto(), label, context, len)
            .map_err(|e| CryptoError::Mls(format!("MLS-Exporter failed: {e:?}")))?;
        Ok(Zeroizing::new(exported.as_slice().to_vec()))
    }

    /// Create a fresh PQ-MLS agent using CNSA 2.0 Level 5 `MLS_256_MLKEM1024_AES256GCM_SHA384_MLDSA87`.
    pub fn new(handle: &str) -> Result<Self, CryptoError> {
        let root = RootIdentity::generate()?;
        let provider = BbaMlsProvider::new()?;
        let sig_keys = SignatureKeyPair::generate(
            provider.crypto(),
            BBA_PQ_MLS_CIPHERSUITE.signature_algorithm(),
        )
        .map_err(|e| CryptoError::Mls(format!("{e:?}")))?;
        sig_keys
            .store(provider.storage())
            .map_err(|e| CryptoError::Mls(format!("{e:?}")))?;

        let credential = BasicCredential::new(handle.as_bytes().to_vec());
        let credential_with_key = CredentialWithKey {
            credential: credential.into(),
            signature_key: sig_keys.to_public_vec().into(),
        };
        Ok(Self {
            root,
            provider,
            group_providers: HashMap::new(),
            welcome_receipts: VecDeque::new(),
            credential_with_key,
            sig_keys,
        })
    }

    /// Derive a deterministic domain-separated ML-DSA-87 MLS leaf signature keypair from a
    /// device's persistent signing seed and `(agent_id, device_id)` via HKDF-SHA-384 so that
    /// recreating a lost `~/.bba/mls-state.enc` on the same device reuses the exact same MLS
    /// signature key and OpenMLS automatically emits the RFC 9420 self-Remove on External Commit.
    fn derive_bound_mls_sig_keys(
        agent_id: u64,
        device_id: u64,
        device_signer: &RootIdentity,
    ) -> Result<SignatureKeyPair, CryptoError> {
        let salt = hkdf::Salt::new(hkdf::HKDF_SHA384, b"bba-mls-leaf-sig-v1");
        let prk = salt.extract(device_signer.seed());
        let mut info = [0u8; 16];
        info[..8].copy_from_slice(&agent_id.to_be_bytes());
        info[8..].copy_from_slice(&device_id.to_be_bytes());
        let info_slices = [info.as_slice()];
        let okm = prk
            .expand(&info_slices, hkdf::HKDF_SHA384)
            .map_err(|_| CryptoError::Mls("HKDF-SHA-384 MLS leaf seed expansion failed".into()))?;
        let mut full = Zeroizing::new([0u8; 48]);
        okm.fill(&mut *full)
            .map_err(|_| CryptoError::Mls("HKDF-SHA-384 MLS leaf seed fill failed".into()))?;
        let mut seed = Zeroizing::new([0u8; ML_DSA_87_SEED_BYTES]);
        seed.copy_from_slice(&full[..ML_DSA_87_SEED_BYTES]);
        let derived = RootIdentity::from_seed(*seed)?;
        let mls_pk = derived.public_key_bytes().to_vec();
        Ok(SignatureKeyPair::from_raw(
            BBA_PQ_MLS_CIPHERSUITE.signature_algorithm(),
            seed.to_vec(),
            mls_pk,
        ))
    }

    /// Create a PQ-MLS participant whose `BasicCredential` is cryptographically bound to a BBA
    /// `(agent_id, device_id)` via `device_signer` so peers can verify leaf authenticity.
    ///
    /// The MLS leaf ML-DSA-87 signature key is derived deterministically from `device_signer`'s
    /// seed and `(agent_id, device_id)` via HKDF-SHA-384 so recreating a lost `mls-state.enc`
    /// on the same device produces the same MLS leaf signature key for clean External Commit
    /// self-resync.
    pub fn new_bound(
        agent_id: u64,
        device_id: u64,
        device_signer: &RootIdentity,
    ) -> Result<Self, CryptoError> {
        let root = RootIdentity::from_seed(*device_signer.seed())?;
        let provider = BbaMlsProvider::new()?;
        let sig_keys = Self::derive_bound_mls_sig_keys(agent_id, device_id, device_signer)?;
        sig_keys
            .store(provider.storage())
            .map_err(|e| CryptoError::Mls(format!("{e:?}")))?;
        let mls_pk = sig_keys.to_public_vec();
        let credential =
            build_bound_mls_credential_v2(agent_id, device_id, device_signer, &mls_pk)?;
        let credential_with_key = CredentialWithKey {
            credential: credential.into(),
            signature_key: mls_pk.into(),
        };
        Ok(Self {
            root,
            provider,
            group_providers: HashMap::new(),
            welcome_receipts: VecDeque::new(),
            credential_with_key,
            sig_keys,
        })
    }

    /// Export this client's signing keypair, bound credential, unconsumed KeyPackages, Welcome
    /// receipts, and isolated per-group current-epoch OpenMLS states for encrypted at-rest
    /// persistence inside `~/.bba/mls-state.enc`.
    pub fn export_snapshot(&self) -> Result<PersistedMlsClientSnapshot, CryptoError> {
        let sig_keys_bytes = self.sig_keys.tls_serialize_detached().map_err(|e| {
            CryptoError::Mls(format!("serialize MLS SignatureKeyPair failed: {e:?}"))
        })?;
        let credential_identity_bytes = self
            .credential_with_key
            .credential
            .serialized_content()
            .to_vec();
        let default_storage_entries = self.provider.storage().export_entries()?;
        let mut group_ids: Vec<&Vec<u8>> = self.group_providers.keys().collect();
        group_ids.sort();
        let mut groups = Vec::with_capacity(group_ids.len());
        for gid in group_ids {
            if let Some(prov) = self.group_providers.get(gid) {
                groups.push(PersistedMlsGroupSnapshot {
                    group_id: gid.clone(),
                    entries: prov.storage().export_entries()?,
                });
            }
        }
        let welcome_receipts = self
            .welcome_receipts
            .iter()
            .map(|r| PersistedWelcomeReceipt {
                welcome_sha384: r.welcome_sha384.to_vec(),
                group_id: r.group_id.clone(),
                epoch: r.epoch,
            })
            .collect();
        Ok(PersistedMlsClientSnapshot {
            sig_keys_bytes,
            credential_identity_bytes,
            default_storage_entries,
            groups,
            welcome_receipts,
        })
    }

    /// Export only this client's core non-group state (signing keypair, bound credential,
    /// unconsumed KeyPackages, and Welcome receipts) with `groups: Vec::new()`, avoiding cloning
    /// any loaded per-group ratchet trees when groups are stored in separate per-group files.
    pub fn export_client_core_snapshot(&self) -> Result<PersistedMlsClientSnapshot, CryptoError> {
        let sig_keys_bytes = self.sig_keys.tls_serialize_detached().map_err(|e| {
            CryptoError::Mls(format!("serialize MLS SignatureKeyPair failed: {e:?}"))
        })?;
        let credential_identity_bytes = self
            .credential_with_key
            .credential
            .serialized_content()
            .to_vec();
        let default_storage_entries = self.provider.storage().export_entries()?;
        let welcome_receipts = self
            .welcome_receipts
            .iter()
            .map(|r| PersistedWelcomeReceipt {
                welcome_sha384: r.welcome_sha384.to_vec(),
                group_id: r.group_id.clone(),
                epoch: r.epoch,
            })
            .collect();
        Ok(PersistedMlsClientSnapshot {
            sig_keys_bytes,
            credential_identity_bytes,
            default_storage_entries,
            groups: Vec::new(),
            welcome_receipts,
        })
    }

    /// Lazily load one persisted group snapshot (plus an optional `<grp_id>.secrets.enc`
    /// `MessageSecrets` overlay) into this client's isolated per-group provider table, restoring
    /// `sig_keys` and clearing `dirty_keys` so the freshly loaded group starts `Clean`.
    pub fn insert_group_snapshot(
        &mut self,
        snapshot: &PersistedMlsGroupSnapshot,
        message_secrets_overlay: Option<(&[u8], &[u8])>,
    ) -> Result<(), CryptoError> {
        let grp_prov = BbaMlsProvider::from_entries(snapshot.entries.clone())?;
        self.sig_keys
            .store(grp_prov.storage())
            .map_err(|e| CryptoError::Mls(format!("restore group MLS sig_keys failed: {e:?}")))?;
        if let Some((ms_key, ms_val)) = message_secrets_overlay {
            grp_prov
                .storage()
                .overlay_message_secrets_entry(ms_key.to_vec(), ms_val.to_vec())?;
        }
        grp_prov.storage().clear_dirty_keys()?;
        self.group_providers
            .insert(snapshot.group_id.clone(), grp_prov);
        Ok(())
    }

    /// Reconstruct a per-group [`BbaMlsProvider`] from a persisted snapshot (+ optional
    /// `MessageSecrets` overlay) and deserialize its [`MlsGroup`] inside a blocking worker so
    /// ratchet-tree deserialization stays off the async runtime.
    pub fn build_group_provider_and_load(
        snapshot: &PersistedMlsGroupSnapshot,
        message_secrets_overlay: Option<(&[u8], &[u8])>,
    ) -> Result<(BbaMlsProvider, Option<MlsGroup>), CryptoError> {
        let grp_prov = BbaMlsProvider::from_entries(snapshot.entries.clone())?;
        if let Some((ms_key, ms_val)) = message_secrets_overlay {
            grp_prov
                .storage()
                .overlay_message_secrets_entry(ms_key.to_vec(), ms_val.to_vec())?;
        }
        grp_prov.storage().clear_dirty_keys()?;
        let gid = GroupId::from_slice(&snapshot.group_id);
        let group = MlsGroup::load(grp_prov.storage(), &gid)
            .map_err(|e| CryptoError::Mls(format!("load persisted MlsGroup failed: {e:?}")))?;
        Ok((grp_prov, group))
    }

    /// Install a per-group [`BbaMlsProvider`] already constructed in a blocking worker (via
    /// [`Self::build_group_provider_and_load`]), storing this client's MLS signature keys into the
    /// provider and clearing dirty keys without re-decoding the ratchet tree.
    pub fn insert_built_group_provider(
        &mut self,
        group_id: Vec<u8>,
        grp_prov: BbaMlsProvider,
    ) -> Result<(), CryptoError> {
        self.sig_keys
            .store(grp_prov.storage())
            .map_err(|e| CryptoError::Mls(format!("restore group MLS sig_keys failed: {e:?}")))?;
        grp_prov.storage().clear_dirty_keys()?;
        self.group_providers.insert(group_id, grp_prov);
        Ok(())
    }

    /// Export strictly one loaded group's [`PersistedMlsGroupSnapshot`] without cloning unrelated
    /// groups or default KeyPackage storage.
    pub fn export_group_snapshot(
        &self,
        group_id: &[u8],
    ) -> Result<Option<PersistedMlsGroupSnapshot>, CryptoError> {
        let Some(prov) = self.group_providers.get(group_id) else {
            return Ok(None);
        };
        Ok(Some(PersistedMlsGroupSnapshot {
            group_id: group_id.to_vec(),
            entries: prov.storage().export_entries()?,
        }))
    }

    /// Export strictly the `MessageSecrets` `(key, encoded_value)` entry for one loaded group so
    /// routine chat sends/reads can persist `<grp_id>.secrets.enc` without touching `<grp_id>.enc`.
    pub fn export_group_message_secrets_entry(
        &self,
        group_id: &[u8],
    ) -> Result<Option<MlsStorageEntry>, CryptoError> {
        let Some(prov) = self.group_providers.get(group_id) else {
            return Ok(None);
        };
        prov.storage().export_message_secrets_entry()
    }

    /// Return the dirty-key classification for one loaded group, or `Ok(None)` if not loaded.
    pub fn group_dirty_state(
        &self,
        group_id: &[u8],
    ) -> Result<Option<MlsStorageDirtyState>, CryptoError> {
        let Some(prov) = self.group_providers.get(group_id) else {
            return Ok(None);
        };
        prov.storage().dirty_state().map(Some)
    }

    /// Clear recorded dirty keys for one loaded group after persisting it to disk.
    pub fn clear_group_dirty_keys(&self, group_id: &[u8]) -> Result<(), CryptoError> {
        if let Some(prov) = self.group_providers.get(group_id) {
            prov.storage().clear_dirty_keys()?;
        }
        Ok(())
    }

    /// Return `true` when `group_id` is currently loaded in `self.group_providers`.
    #[must_use]
    pub fn has_loaded_group(&self, group_id: &[u8]) -> bool {
        self.group_providers.contains_key(group_id)
    }

    /// Return sorted OpenMLS `group_id` byte keys for all groups currently loaded in memory.
    #[must_use]
    pub fn loaded_group_ids(&self) -> Vec<Vec<u8>> {
        let mut ids: Vec<Vec<u8>> = self.group_providers.keys().cloned().collect();
        ids.sort();
        ids
    }

    /// Return sorted OpenMLS `group_id` byte keys for loaded groups with unsaved mutations.
    pub fn dirty_group_ids(&self) -> Result<Vec<Vec<u8>>, CryptoError> {
        let mut ids = Vec::new();
        for (gid, prov) in &self.group_providers {
            if prov.storage().dirty_state()? != MlsStorageDirtyState::Clean {
                ids.push(gid.clone());
            }
        }
        ids.sort();
        Ok(ids)
    }

    /// Return the number of ratchet-tree deserializations performed for one loaded group, or `None`
    /// if the group is not currently loaded in memory.
    #[must_use]
    pub fn group_tree_decode_count(&self, group_id: &[u8]) -> Option<u64> {
        self.group_providers
            .get(group_id)
            .map(|p| p.storage().tree_decode_count())
    }

    /// Evict and zeroize a loaded per-group provider strictly when it has no unsaved dirty keys.
    /// Returns `Ok(true)` if evicted, or `Ok(false)` if absent or still dirty.
    pub fn evict_clean_group_provider(&mut self, group_id: &[u8]) -> Result<bool, CryptoError> {
        let Some(prov) = self.group_providers.get(group_id) else {
            return Ok(false);
        };
        if prov.storage().dirty_state()? != MlsStorageDirtyState::Clean {
            return Ok(false);
        }
        self.group_providers.remove(group_id);
        Ok(true)
    }

    /// Cryptographically verify whether `commit_bytes` (a TLS-serialized RFC 9420 `MlsMessageOut`
    /// Commit) matches the staged OpenMLS `pending_commit` inside an exported
    /// [`PersistedMlsGroupSnapshot`] via OpenMLS's `ProcessedMessageContent::OwnPendingCommit`
    /// check (comparing the 384-bit MLS `confirmation_tag`) on an isolated single-group provider.
    /// Safe to run inside a blocking worker so ratchet-tree decoding and commit verification stay
    /// off the async runtime.
    pub fn snapshot_commit_matches_pending_commit(
        snapshot: &PersistedMlsGroupSnapshot,
        commit_bytes: &[u8],
    ) -> Result<bool, CryptoError> {
        let tmp_prov = BbaMlsProvider::from_entries(snapshot.entries.clone())?;
        let gid = GroupId::from_slice(&snapshot.group_id);
        let Some(mut tmp_group) = MlsGroup::load(tmp_prov.storage(), &gid).map_err(|e| {
            CryptoError::Mls(format!("load staged commit check clone failed: {e:?}"))
        })?
        else {
            return Ok(false);
        };
        if tmp_group.pending_commit().is_none() {
            return Ok(false);
        }
        let Ok(msg_in) = MlsMessageIn::tls_deserialize_exact(commit_bytes) else {
            return Ok(false);
        };
        let proto_msg = match msg_in.extract() {
            MlsMessageBodyIn::PublicMessage(pm) => ProtocolMessage::from(pm),
            MlsMessageBodyIn::PrivateMessage(pm) => ProtocolMessage::from(pm),
            _ => return Ok(false),
        };
        match tmp_group.process_message(&tmp_prov, proto_msg) {
            Ok(processed) => Ok(matches!(
                processed.into_content(),
                ProcessedMessageContent::OwnPendingCommit
            )),
            Err(_) => Ok(false),
        }
    }

    /// Cryptographically verify whether `commit_bytes` (a TLS-serialized RFC 9420 `MlsMessageOut`
    /// Commit) matches `group`'s currently staged OpenMLS `pending_commit` via OpenMLS's
    /// `ProcessedMessageContent::OwnPendingCommit` check (comparing the 384-bit MLS
    /// `confirmation_tag`) on an isolated cloned single-group provider. Never mutates `group` or
    /// its live provider storage.
    pub fn commit_matches_pending_commit(
        &self,
        group: &MlsGroup,
        commit_bytes: &[u8],
    ) -> Result<bool, CryptoError> {
        if group.pending_commit().is_none() {
            return Ok(false);
        }
        let gid = group.group_id().as_slice();
        let Some(snap) = self.export_group_snapshot(gid)? else {
            return Ok(false);
        };
        Self::snapshot_commit_matches_pending_commit(&snap, commit_bytes)
    }

    /// Export a minimal snapshot containing ONLY the target `group_id`'s storage entries (plus
    /// signing identity and default provider entries), avoiding cloning unrelated groups when
    /// running isolated single-group staging checks or topic-scoped reads.
    pub fn export_single_group_snapshot(
        &self,
        group_id: &[u8],
    ) -> Result<PersistedMlsClientSnapshot, CryptoError> {
        let sig_keys_bytes = self.sig_keys.tls_serialize_detached().map_err(|e| {
            CryptoError::Mls(format!("serialize MLS SignatureKeyPair failed: {e:?}"))
        })?;
        let credential_identity_bytes = self
            .credential_with_key
            .credential
            .serialized_content()
            .to_vec();
        let default_storage_entries = self.provider.storage().export_entries()?;
        let mut groups = Vec::with_capacity(1);
        if let Some(prov) = self.group_providers.get(group_id) {
            groups.push(PersistedMlsGroupSnapshot {
                group_id: group_id.to_vec(),
                entries: prov.storage().export_entries()?,
            });
        }
        Ok(PersistedMlsClientSnapshot {
            sig_keys_bytes,
            credential_identity_bytes,
            default_storage_entries,
            groups,
            welcome_receipts: Vec::new(),
        })
    }

    /// Reconstruct a device-bound [`MlsAgentClient`] from a decrypted [`PersistedMlsClientSnapshot`],
    /// cryptographically verifying that the persisted MLS leaf credential is genuinely bound to
    /// `(agent_id, device_id, device_signer)` before restoring any group providers.
    pub fn from_bound_snapshot(
        agent_id: u64,
        device_id: u64,
        device_signer: &RootIdentity,
        snapshot: &PersistedMlsClientSnapshot,
    ) -> Result<Self, CryptoError> {
        let sig_keys =
            SignatureKeyPair::tls_deserialize_exact(&snapshot.sig_keys_bytes).map_err(|e| {
                CryptoError::Mls(format!("deserialize MLS SignatureKeyPair failed: {e:?}"))
            })?;
        let mls_pk = sig_keys.to_public_vec();
        verify_bound_mls_credential(
            &snapshot.credential_identity_bytes,
            agent_id,
            device_id,
            device_signer.public_key_bytes(),
            &mls_pk,
        )?;
        let root = RootIdentity::from_seed(*device_signer.seed())?;
        let provider = BbaMlsProvider::from_entries(snapshot.default_storage_entries.clone())?;
        sig_keys
            .store(provider.storage())
            .map_err(|e| CryptoError::Mls(format!("restore default MLS sig_keys failed: {e:?}")))?;
        provider.storage().clear_dirty_keys()?;
        let mut group_providers = HashMap::with_capacity(snapshot.groups.len());
        for grp in &snapshot.groups {
            let grp_prov = BbaMlsProvider::from_entries(grp.entries.clone())?;
            sig_keys.store(grp_prov.storage()).map_err(|e| {
                CryptoError::Mls(format!("restore group MLS sig_keys failed: {e:?}"))
            })?;
            grp_prov.storage().clear_dirty_keys()?;
            group_providers.insert(grp.group_id.clone(), grp_prov);
        }
        let mut welcome_receipts =
            VecDeque::with_capacity(snapshot.welcome_receipts.len().min(MAX_WELCOME_RECEIPTS));
        for rec in snapshot
            .welcome_receipts
            .iter()
            .rev()
            .take(MAX_WELCOME_RECEIPTS)
        {
            let hash: [u8; 48] = rec.welcome_sha384.as_slice().try_into().map_err(|_| {
                CryptoError::Mls("persisted welcome receipt hash must be 48 bytes".into())
            })?;
            welcome_receipts.push_front(WelcomeReceipt {
                welcome_sha384: hash,
                group_id: rec.group_id.clone(),
                epoch: rec.epoch,
            });
        }
        let credential = BasicCredential::new(snapshot.credential_identity_bytes.clone());
        let credential_with_key = CredentialWithKey {
            credential: credential.into(),
            signature_key: mls_pk.into(),
        };
        Ok(Self {
            root,
            provider,
            group_providers,
            welcome_receipts,
            credential_with_key,
            sig_keys,
        })
    }

    /// Load a live [`MlsGroup`] handle from this client's isolated per-group provider storage.
    pub fn load_group(&self, group_id: &[u8]) -> Result<Option<MlsGroup>, CryptoError> {
        let Some(prov) = self.group_providers.get(group_id) else {
            return Ok(None);
        };
        let gid = GroupId::from_slice(group_id);
        let Some(group) = MlsGroup::load(prov.storage(), &gid)
            .map_err(|e| CryptoError::Mls(format!("load persisted MlsGroup failed: {e:?}")))?
        else {
            return Ok(None);
        };
        Ok(Some(group))
    }

    /// Deserialize an [`MlsGroup`] from an exported [`PersistedMlsGroupSnapshot`] inside an
    /// ephemeral [`BbaMlsStorage`] without initializing a new crypto provider or mutating live
    /// group storage (for blocking workers so ratchet-tree decoding stays off the async runtime).
    pub fn load_group_from_snapshot(
        snapshot: &PersistedMlsGroupSnapshot,
    ) -> Result<Option<MlsGroup>, CryptoError> {
        let storage = BbaMlsStorage::from_entries(snapshot.entries.clone());
        let gid = GroupId::from_slice(&snapshot.group_id);
        MlsGroup::load(&storage, &gid)
            .map_err(|e| CryptoError::Mls(format!("load persisted MlsGroup failed: {e:?}")))
    }

    /// Derive `(mls_epoch, is_active)` from an exported [`PersistedMlsGroupSnapshot`] inside an
    /// ephemeral [`BbaMlsStorage`] without initializing a new crypto provider or mutating live
    /// group storage (for blocking save workers so full-group ratchet-tree decoding never runs on
    /// an async worker thread).
    pub fn inspect_persisted_group_epoch_and_active(
        snapshot: &PersistedMlsGroupSnapshot,
    ) -> Result<Option<(u64, bool)>, CryptoError> {
        let Some(group) = Self::load_group_from_snapshot(snapshot)? else {
            return Ok(None);
        };
        Ok(Some((group.epoch().as_u64(), group.is_active())))
    }

    /// Return the current MLS epoch of a persisted per-group provider without deserializing the
    /// full ratchet tree.
    pub fn group_epoch(&self, group_id: &[u8]) -> Result<Option<u64>, CryptoError> {
        let Some(prov) = self.group_providers.get(group_id) else {
            return Ok(None);
        };
        let gid = GroupId::from_slice(group_id);
        let ctx: Option<GroupContext> = prov
            .storage()
            .group_context(&gid)
            .map_err(|e| CryptoError::Mls(format!("read group epoch failed: {e:?}")))?;
        Ok(ctx.map(|c| c.epoch().as_u64()))
    }

    /// Derive the 32-byte Shared Living Markdown Doc AES-256-GCM key for `group` at its current
    /// RFC 9420 PQ-MLS epoch via `MLS-Exporter("bba-living-doc-v1", "{channel_id}:{doc_name}", 32)`.
    pub fn derive_living_doc_key(
        &self,
        group: &MlsGroup,
        channel_id: u64,
        doc_name: &str,
    ) -> Result<[u8; 32], CryptoError> {
        let prov = self.provider_for_group(group)?;
        derive_living_doc_epoch_key(group, prov, channel_id, doc_name)
    }

    /// Derive the 32-byte group log AES-256-GCM key for `group` at its current RFC 9420 PQ-MLS
    /// epoch via `MLS-Exporter("bba-group-log-v1", "{group_id}", 32)`.
    pub fn derive_group_log_key(
        &self,
        group: &MlsGroup,
        group_id: u64,
    ) -> Result<Zeroizing<[u8; 32]>, CryptoError> {
        let prov = self.provider_for_group(group)?;
        derive_group_log_epoch_key(group, prov, group_id)
    }

    /// Remove and zeroize an isolated per-group provider (e.g. after leaving or channel reset).
    pub fn remove_group_provider(&mut self, group_id: &[u8]) {
        let _ = self.group_providers.remove(group_id);
    }

    /// Generate a fresh PQ-MLS KeyPackage signed by `libcrux` ML-DSA-87.
    pub fn create_key_package(&self) -> Result<KeyPackageBundle, CryptoError> {
        let signer = self.sig_keys.signer(self.provider.crypto());
        KeyPackage::builder()
            .build(
                BBA_PQ_MLS_CIPHERSUITE,
                &self.provider,
                &signer,
                self.credential_with_key.clone(),
            )
            .map_err(|e| CryptoError::Mls(format!("{e:?}")))
    }

    /// Create a new PQ-MLS private channel / 1:1 DM group with inline ratchet tree extension
    /// enabled (useful for standalone tests without an out-of-band Delivery Service tree).
    pub fn create_group(&self) -> Result<MlsGroup, CryptoError> {
        let signer = self.sig_keys.signer(self.provider.crypto());
        let cfg = MlsGroupCreateConfig::builder()
            .ciphersuite(BBA_PQ_MLS_CIPHERSUITE)
            .wire_format_policy(BBA_MLS_WIRE_FORMAT_POLICY)
            .use_ratchet_tree_extension(true)
            .max_past_epochs(0)
            .build();
        MlsGroup::new(
            &self.provider,
            &signer,
            &cfg,
            self.credential_with_key.clone(),
        )
        .map_err(|e| CryptoError::Mls(format!("{e:?}")))
    }

    /// Create a dedicated per-group [`BbaMlsProvider`] initialized with this client's signing
    /// keypair so each DS group has ONE authoritative isolated storage owner and replacing or
    /// dropping that provider immediately retires and zeroizes all prior epoch secrets.
    pub(crate) fn new_group_provider(&self) -> Result<BbaMlsProvider, CryptoError> {
        let grp_provider = BbaMlsProvider::new()?;
        self.sig_keys
            .store(grp_provider.storage())
            .map_err(|e| CryptoError::Mls(format!("store group sig_keys failed: {e:?}")))?;
        Ok(grp_provider)
    }

    /// Return `true` when `group_id` is still stored in the default KeyPackage provider (used to
    /// verify that Welcome joins and External Commit promotions leave zero stale group secrets
    /// behind in `self.provider`).
    #[must_use]
    pub fn has_group_in_default_storage(&self, group_id: &[u8]) -> bool {
        let gid = GroupId::from_slice(group_id);
        MlsGroup::load(self.provider.storage(), &gid)
            .ok()
            .flatten()
            .is_some()
    }

    /// Return `true` when the isolated per-group provider for `group_id` retains a copy of the
    /// KeyPackage serialized in `key_package_bytes` (used to verify that last-resort private
    /// KeyPackage copies are scrubbed from per-group storage prior to adoption).
    pub fn has_key_package_in_group_storage(
        &self,
        group_id: &[u8],
        key_package_bytes: &[u8],
    ) -> Result<bool, CryptoError> {
        let Some(prov) = self.group_providers.get(group_id) else {
            return Ok(false);
        };
        mls_inspect::validate_key_package_wire_bounds(key_package_bytes)?;
        let msg_in = MlsMessageIn::tls_deserialize_exact(key_package_bytes)
            .map_err(|e| CryptoError::Mls(format!("deserialize KeyPackage failed: {e:?}")))?;
        let kp_in = match msg_in.extract() {
            MlsMessageBodyIn::KeyPackage(kp) => kp,
            other => {
                return Err(CryptoError::Mls(format!(
                    "expected KeyPackage message, got {other:?}"
                )));
            }
        };
        let kp = kp_in
            .validate(prov.crypto(), ProtocolVersion::Mls10)
            .map_err(|e| CryptoError::Mls(format!("validate KeyPackage failed: {e:?}")))?;
        let kp_ref = kp
            .hash_ref(prov.crypto())
            .map_err(|e| CryptoError::Mls(format!("hash_ref KeyPackage failed: {e:?}")))?;
        let found = prov
            .storage()
            .key_package::<KeyPackageRef, KeyPackageBundle>(&kp_ref)
            .map_err(|e| CryptoError::Mls(format!("read group KeyPackage failed: {e:?}")))?
            .is_some();
        Ok(found)
    }

    /// Create a new PQ-MLS private channel / 1:1 DM group configured for BBA's Delivery Service
    /// (`use_ratchet_tree_extension(false)` and `max_past_epochs(0)`), keeping per-device
    /// `Welcome` payloads small even in 2,000-leaf CNSA 2.0 Level-5 groups while transferring the
    /// ratchet tree out-of-band alongside `GroupInfo` and never retaining historical epoch keys.
    /// Stores the group strictly in its own per-group provider inside `self.group_providers` so
    /// resync/replacement retires old epoch secrets immediately.
    pub fn create_group_for_ds(&mut self) -> Result<MlsGroup, CryptoError> {
        let grp_provider = self.new_group_provider()?;
        let signer = self.sig_keys.signer(grp_provider.crypto());
        let cfg = MlsGroupCreateConfig::builder()
            .ciphersuite(BBA_PQ_MLS_CIPHERSUITE)
            .wire_format_policy(BBA_MLS_WIRE_FORMAT_POLICY)
            .use_ratchet_tree_extension(false)
            .max_past_epochs(0)
            .build();
        let group = MlsGroup::new(
            &grp_provider,
            &signer,
            &cfg,
            self.credential_with_key.clone(),
        )
        .map_err(|e| CryptoError::Mls(format!("{e:?}")))?;
        let gid = group.group_id().as_slice().to_vec();
        self.group_providers.insert(gid, grp_provider);
        Ok(group)
    }
}
