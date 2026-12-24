//! Cryptographic primitives for encrypted `Fjall` backups, AWS SigV4 S3/R2 uploads, and
//! out-of-band Root-signed device revocation log replay.
//!
//! Strictly delegates to standard audited crates (`aws-lc-rs`, `hpke-rs` + `hpke-rs-libcrux`)
//! with zero custom cryptography.

use crate::signing_primitives::{push_hdr, push_lp, push_opt_u64};
use crate::{
    CryptoError, HpkePrivateKey, HpkePublicKey, PROTOCOL_VERSION, PqHpkeBox, verify_ml_dsa_87,
};
use aws_lc_rs::aead::{AES_256_GCM, Aad, LessSafeKey, Nonce, UnboundKey};
use aws_lc_rs::digest::{self, Context, SHA256, SHA384};
use aws_lc_rs::hmac;
use bba_proto::{CipherSuiteId, WIRE_PROTOCOL_VERSION_V2};
use zeroize::Zeroizing;

/// RFC 9180 PQ-HPKE `info` domain string wrapping a per-snapshot ephemeral 32-byte backup DEK.
pub const BACKUP_DEK_HPKE_INFO: &[u8] = b"bba-backup-dek-v1";

/// SHA-256 digest via `aws-lc-rs` (used strictly for AWS SigV4 request canonicalization and
/// S3/R2 Object Lock `x-amz-checksum-sha256` payload integrity headers).
#[must_use]
pub fn sha256(data: &[u8]) -> [u8; 32] {
    let d = digest::digest(&SHA256, data);
    let mut out = [0u8; 32];
    out.copy_from_slice(d.as_ref());
    out
}

/// Keyed HMAC-SHA-256 via `aws-lc-rs` (used strictly for AWS SigV4 signing key derivation and
/// request authentication).
#[must_use]
pub fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    let k = hmac::Key::new(hmac::HMAC_SHA256, key);
    let tag = hmac::sign(&k, data);
    let mut out = [0u8; 32];
    out.copy_from_slice(tag.as_ref());
    out
}

/// Streaming SHA-384 hasher backed by `aws-lc-rs` so large encrypted backup archives are hashed
/// chunk-by-chunk without buffering the full archive in memory.
pub struct Sha384Hasher {
    ctx: Context,
}

impl Default for Sha384Hasher {
    fn default() -> Self {
        Self::new()
    }
}

impl Sha384Hasher {
    #[must_use]
    pub fn new() -> Self {
        Self {
            ctx: Context::new(&SHA384),
        }
    }

    pub fn update(&mut self, data: &[u8]) {
        self.ctx.update(data);
    }

    #[must_use]
    pub fn finish(self) -> [u8; 48] {
        let d = self.ctx.finish();
        let mut out = [0u8; 48];
        out.copy_from_slice(d.as_ref());
        out
    }
}

/// Standard AES-256-GCM seal (`aws-lc-rs`) with a caller-supplied unique 12-byte nonce.
///
/// Intended strictly for chunked AEAD streams under a fresh per-snapshot random 32-byte DEK
/// where each chunk nonce is deterministically unique (`chunk_nonce_prefix_4 || idx_u64_be`).
pub fn aes256_gcm_seal_with_nonce(
    key_32: &[u8; 32],
    nonce_bytes: &[u8; 12],
    aad: &[u8],
    plaintext: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    let unbound = UnboundKey::new(&AES_256_GCM, key_32).map_err(|_| CryptoError::AeadSeal)?;
    let key = LessSafeKey::new(unbound);
    let mut in_out = plaintext.to_vec();
    key.seal_in_place_append_tag(
        Nonce::assume_unique_for_key(*nonce_bytes),
        Aad::from(aad),
        &mut in_out,
    )
    .map_err(|_| CryptoError::AeadSeal)?;
    Ok(in_out)
}

/// Wrap a fresh per-snapshot 32-byte backup DEK to the operator's offline `MLKEM1024-P384`
/// public key using RFC 9180 PQ-HPKE (`info = b"bba-backup-dek-v1"`,
/// `aad = format!("bba:backup:v1:{snapshot_id_wire}")`).
pub fn seal_backup_dek(
    backup_hpke_pubkey: &[u8],
    snapshot_id_wire: &str,
    dek_32: &[u8; 32],
) -> Result<(Vec<u8>, Vec<u8>), CryptoError> {
    let mut hpke = PqHpkeBox::mlkem1024_p384();
    let pk = HpkePublicKey::new(backup_hpke_pubkey.to_vec());
    let aad = format!("bba:backup:v1:{snapshot_id_wire}");
    hpke.seal_oneshot(&pk, BACKUP_DEK_HPKE_INFO, aad.as_bytes(), dek_32)
}

/// Unwrap a per-snapshot 32-byte backup DEK using the operator's offline `MLKEM1024-P384`
/// private key (`info = b"bba-backup-dek-v1"`, `aad = format!("bba:backup:v1:{snapshot_id_wire}")`).
pub fn open_backup_dek(
    encapsulated_key: &[u8],
    backup_hpke_privkey: &HpkePrivateKey,
    snapshot_id_wire: &str,
    wrapped_dek: &[u8],
) -> Result<Zeroizing<[u8; 32]>, CryptoError> {
    let hpke = PqHpkeBox::mlkem1024_p384();
    let aad = format!("bba:backup:v1:{snapshot_id_wire}");
    let plain = Zeroizing::new(hpke.open_oneshot(
        encapsulated_key,
        backup_hpke_privkey,
        BACKUP_DEK_HPKE_INFO,
        aad.as_bytes(),
        wrapped_dek,
    )?);
    if plain.len() != 32 {
        return Err(CryptoError::Hpke(format!(
            "unwrapped backup DEK length must be 32 bytes, got {}",
            plain.len()
        )));
    }
    let mut out = Zeroizing::new([0u8; 32]);
    out.copy_from_slice(&plain);
    Ok(out)
}

/// Exact canonical fields bound by a server ML-DSA-87 `bba-backup-manifest-v1` signature.
pub struct BackupManifestSignInput<'a> {
    pub schema_version: u32,
    pub snapshot_id: &'a str,
    pub snapshot_ts_ms: u64,
    pub total_records: u64,
    pub chunk_count: u64,
    pub ciphertext_sha384_hex: &'a str,
    pub nonce_prefix: &'a [u8; 4],
    pub dek_cipher_suite: CipherSuiteId,
    pub dek_encapsulated_key: &'a [u8],
    pub dek_wrapped_key: &'a [u8],
    pub min_revocation_seq: u64,
    pub server_key_id: &'a str,
}

/// Build the domain-separated canonical byte sequence signed by the server's ML-DSA-87 key for
/// a backup `manifest.json`.
#[must_use]
pub fn canonical_backup_manifest_v1_bytes(input: &BackupManifestSignInput<'_>) -> Vec<u8> {
    let mut out = push_hdr(
        "bba-backup-manifest-v1",
        PROTOCOL_VERSION,
        CipherSuiteId::MlDsa87,
    );
    out.extend_from_slice(&input.schema_version.to_be_bytes());
    push_lp(&mut out, input.snapshot_id.as_bytes());
    out.extend_from_slice(&input.snapshot_ts_ms.to_be_bytes());
    out.extend_from_slice(&input.total_records.to_be_bytes());
    out.extend_from_slice(&input.chunk_count.to_be_bytes());
    push_lp(&mut out, input.ciphertext_sha384_hex.as_bytes());
    out.extend_from_slice(input.nonce_prefix);
    out.extend_from_slice(&(input.dek_cipher_suite as u16).to_be_bytes());
    push_lp(&mut out, input.dek_encapsulated_key);
    push_lp(&mut out, input.dek_wrapped_key);
    out.extend_from_slice(&input.min_revocation_seq.to_be_bytes());
    push_lp(&mut out, input.server_key_id.as_bytes());
    out
}

/// Exact canonical fields bound by a server ML-DSA-87 `bba-revocation-log-v1` attestation on
/// an out-of-band `revocations.jsonl` entry.
pub struct RevocationLogSignInput<'a> {
    pub seq: u64,
    pub prev_sha384_hex: &'a str,
    pub agent_id: &'a str,
    pub device_id: &'a str,
    pub revoked_at_ms: u64,
    pub source: &'a str,
    pub root_pubkey: &'a [u8],
    pub proof_payload: &'a [u8],
    pub root_signature: &'a [u8],
    pub server_key_id: &'a str,
}

/// Build the domain-separated canonical byte sequence signed by the server's ML-DSA-87 key for
/// a hash-chained `revocations.jsonl` entry.
#[must_use]
pub fn canonical_revocation_log_v1_bytes(input: &RevocationLogSignInput<'_>) -> Vec<u8> {
    let mut out = push_hdr(
        "bba-revocation-log-v1",
        PROTOCOL_VERSION,
        CipherSuiteId::MlDsa87,
    );
    out.extend_from_slice(&input.seq.to_be_bytes());
    push_lp(&mut out, input.prev_sha384_hex.as_bytes());
    push_lp(&mut out, input.agent_id.as_bytes());
    push_lp(&mut out, input.device_id.as_bytes());
    out.extend_from_slice(&input.revoked_at_ms.to_be_bytes());
    push_lp(&mut out, input.source.as_bytes());
    push_lp(&mut out, input.root_pubkey);
    push_lp(&mut out, input.proof_payload);
    push_lp(&mut out, input.root_signature);
    push_lp(&mut out, input.server_key_id.as_bytes());
    out
}

/// Exact canonical fields bound by a server ML-DSA-87 `bba-revocation-log-v2` attestation on
/// an out-of-band `revocations.jsonl` account-deletion lifecycle entry.
pub struct RevocationLogV2SignInput<'a> {
    pub seq: u64,
    pub prev_sha384_hex: &'a str,
    pub agent_id: &'a str,
    pub device_id: &'a str,
    pub event_ts_ms: u64,
    pub source: &'a str,
    pub root_pubkey: &'a [u8],
    pub proof_payload: &'a [u8],
    pub root_signature: &'a [u8],
    pub deletion_generation: u64,
    pub erase_ban_hash: bool,
    pub ban_hold_until_ms: Option<u64>,
    pub handle_hold_until_ms: Option<u64>,
    pub request_received_at_ms: Option<u64>,
    pub freeze_started_at_ms: Option<u64>,
    pub server_key_id: &'a str,
}

/// Build the domain-separated canonical byte sequence signed by the server's ML-DSA-87 key for
/// a `v: 2` hash-chained `revocations.jsonl` account-deletion lifecycle entry.
#[must_use]
pub fn canonical_revocation_log_v2_bytes(input: &RevocationLogV2SignInput<'_>) -> Vec<u8> {
    let mut out = push_hdr(
        "bba-revocation-log-v2",
        WIRE_PROTOCOL_VERSION_V2,
        CipherSuiteId::MlDsa87,
    );
    out.extend_from_slice(&input.seq.to_be_bytes());
    push_lp(&mut out, input.prev_sha384_hex.as_bytes());
    push_lp(&mut out, input.agent_id.as_bytes());
    push_lp(&mut out, input.device_id.as_bytes());
    out.extend_from_slice(&input.event_ts_ms.to_be_bytes());
    push_lp(&mut out, input.source.as_bytes());
    push_lp(&mut out, input.root_pubkey);
    push_lp(&mut out, input.proof_payload);
    push_lp(&mut out, input.root_signature);
    out.extend_from_slice(&input.deletion_generation.to_be_bytes());
    out.push(u8::from(input.erase_ban_hash));
    push_opt_u64(&mut out, input.ban_hold_until_ms);
    push_opt_u64(&mut out, input.handle_hold_until_ms);
    push_opt_u64(&mut out, input.request_received_at_ms);
    push_opt_u64(&mut out, input.freeze_started_at_ms);
    push_lp(&mut out, input.server_key_id.as_bytes());
    out
}

fn read_u8(cur: &mut &[u8]) -> Result<u8, CryptoError> {
    if cur.is_empty() {
        return Err(CryptoError::MlDsaVerify);
    }
    let v = cur[0];
    *cur = &cur[1..];
    Ok(v)
}

fn read_u16_be(cur: &mut &[u8]) -> Result<u16, CryptoError> {
    if cur.len() < 2 {
        return Err(CryptoError::MlDsaVerify);
    }
    let v = u16::from_be_bytes([cur[0], cur[1]]);
    *cur = &cur[2..];
    Ok(v)
}

fn read_u32_be(cur: &mut &[u8]) -> Result<u32, CryptoError> {
    if cur.len() < 4 {
        return Err(CryptoError::MlDsaVerify);
    }
    let v = u32::from_be_bytes([cur[0], cur[1], cur[2], cur[3]]);
    *cur = &cur[4..];
    Ok(v)
}

fn read_u64_be(cur: &mut &[u8]) -> Result<u64, CryptoError> {
    if cur.len() < 8 {
        return Err(CryptoError::MlDsaVerify);
    }
    let v = u64::from_be_bytes([
        cur[0], cur[1], cur[2], cur[3], cur[4], cur[5], cur[6], cur[7],
    ]);
    *cur = &cur[8..];
    Ok(v)
}

fn skip_lp(cur: &mut &[u8]) -> Result<(), CryptoError> {
    let len = read_u32_be(cur)? as usize;
    if cur.len() < len {
        return Err(CryptoError::MlDsaVerify);
    }
    *cur = &cur[len..];
    Ok(())
}

/// Strictly verify an archived Root-signed device revocation or replacement-recovery proof payload
/// during offline backup restore: confirms BOTH that `proof_payload` is a valid canonical
/// `bba-device-revoke-v1` or `bba-device-recover-replace-v2` layout naming the exact
/// `(expected_agent_id, expected_device_id)` AND that `root_signature` verifies under
/// `root_pubkey` (FIPS 204 ML-DSA-87).
pub fn verify_revocation_proof_payload(
    source: &str,
    expected_agent_id: u64,
    expected_device_id: u64,
    root_pubkey: &[u8],
    proof_payload: &[u8],
    root_signature: &[u8],
) -> Result<(), CryptoError> {
    let mut cur = proof_payload;
    match source {
        "revoke_v1" => {
            let prefix = b"bba-device-revoke-v1\0";
            if !cur.starts_with(prefix) {
                return Err(CryptoError::MlDsaVerify);
            }
            cur = &cur[prefix.len()..];
            let proto_ver = read_u16_be(&mut cur)?;
            if proto_ver != PROTOCOL_VERSION {
                return Err(CryptoError::UnsupportedProtocolVersion(proto_ver));
            }
            let suite_raw = read_u16_be(&mut cur)?;
            if suite_raw != CipherSuiteId::MlDsa87 as u16 {
                return Err(CryptoError::MlDsaVerify);
            }
            let agent_id = read_u64_be(&mut cur)?;
            let target_device_id = read_u64_be(&mut cur)?;
            let _revoked_at_ms = read_u64_be(&mut cur)?;
            if !cur.is_empty()
                || agent_id != expected_agent_id
                || target_device_id != expected_device_id
            {
                return Err(CryptoError::MlDsaVerify);
            }
        }
        "recover_replace_v2" => {
            let prefix = b"bba-device-recover-replace-v2\0";
            if !cur.starts_with(prefix) {
                return Err(CryptoError::MlDsaVerify);
            }
            cur = &cur[prefix.len()..];
            let proto_ver = read_u16_be(&mut cur)?;
            if proto_ver != WIRE_PROTOCOL_VERSION_V2 {
                return Err(CryptoError::UnsupportedProtocolVersion(proto_ver));
            }
            let suite_raw = read_u16_be(&mut cur)?;
            if suite_raw != CipherSuiteId::MlDsa87 as u16 {
                return Err(CryptoError::MlDsaVerify);
            }
            let agent_id = read_u64_be(&mut cur)?;
            skip_lp(&mut cur)?; // challenge_id
            if cur.len() < 32 {
                return Err(CryptoError::MlDsaVerify);
            }
            cur = &cur[32..]; // challenge_bytes
            skip_lp(&mut cur)?; // label
            skip_lp(&mut cur)?; // device_signing_pubkey
            let _hpke_suite = read_u16_be(&mut cur)?;
            skip_lp(&mut cur)?; // device_hpke_pubkey
            let has_revoke = read_u8(&mut cur)?;
            if has_revoke != 1 {
                return Err(CryptoError::MlDsaVerify);
            }
            let target_device_id = read_u64_be(&mut cur)?;
            if !cur.is_empty()
                || agent_id != expected_agent_id
                || target_device_id != expected_device_id
            {
                return Err(CryptoError::MlDsaVerify);
            }
        }
        _ => return Err(CryptoError::MlDsaVerify),
    }

    verify_ml_dsa_87(root_pubkey, proof_payload, root_signature)
}
