//! Canonical ML-DSA-87 signing-input builders, `MLS-Exporter` key derivation, AEAD AAD, salted
//! text digest, and padded AES-256-GCM sealing/opening helpers for the PQ-E2EE group log.

use crate::signing_primitives::{push_hdr, push_lp, push_u16, push_u32_count, push_u64};
use crate::{CryptoError, aes256_gcm_open, random_bytes};
use aws_lc_rs::aead::{AES_256_GCM, Aad, LessSafeKey, Nonce, UnboundKey};
use bba_proto::{
    CipherSuiteId, GROUP_LOG_AEAD_NONCE_BYTES, GROUP_LOG_ENTRY_NONCE_BYTES,
    GROUP_LOG_MAX_TEXT_BYTES, GROUP_LOG_PAD_BLOCK_BYTES, GROUP_LOG_SALT_BYTES,
    GROUP_LOG_TEXT_LEN_BYTES,
};
use openmls::prelude::{MlsGroup, OpenMlsProvider};
use zeroize::Zeroizing;

/// `MLS-Exporter` label for deriving a group's 32-byte AES-256-GCM log key at the current epoch.
pub const GROUP_LOG_EXPORTER_LABEL: &str = "bba-group-log-v1";

/// Derive the 32-byte AES-256-GCM key for a group's log at the group's current RFC 9420 PQ-MLS
/// epoch via `MLS-Exporter("bba-group-log-v1", "{group_id}", 32)`.
pub fn derive_group_log_epoch_key<P: OpenMlsProvider>(
    group: &MlsGroup,
    provider: &P,
    group_id: u64,
) -> Result<Zeroizing<[u8; 32]>, CryptoError> {
    let ctx = group_id.to_string();
    let exported = group
        .export_secret(
            provider.crypto(),
            GROUP_LOG_EXPORTER_LABEL,
            ctx.as_bytes(),
            32,
        )
        .map_err(|e| CryptoError::Mls(format!("MLS-Exporter failed: {e:?}")))?;
    let mut key = Zeroizing::new([0u8; 32]);
    key.copy_from_slice(exported.as_slice());
    Ok(key)
}

/// Exact AES-256-GCM AAD for a group log entry:
/// `log:<group_id>:<writer_agent_id>:<entry_nonce_hex>:epoch:<mls_epoch>`.
#[must_use]
pub fn group_log_entry_aead_aad(
    group_id: u64,
    writer_agent_id: u64,
    entry_nonce: &[u8; GROUP_LOG_ENTRY_NONCE_BYTES],
    mls_epoch: u64,
) -> Vec<u8> {
    use std::fmt::Write as _;
    let mut entry_nonce_hex = String::with_capacity(GROUP_LOG_ENTRY_NONCE_BYTES * 2);
    for b in entry_nonce {
        let _ = write!(&mut entry_nonce_hex, "{b:02x}");
    }
    format!("log:{group_id}:{writer_agent_id}:{entry_nonce_hex}:epoch:{mls_epoch}").into_bytes()
}

/// Pack a group log entry's plaintext prior to AES-256-GCM sealing:
/// `salt (32 bytes) || text_len (u32 BE) || text_utf8 || zero bytes to next multiple of 256`.
pub fn pack_group_log_plaintext(
    salt: &[u8; GROUP_LOG_SALT_BYTES],
    text: &str,
) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    if text.len() > GROUP_LOG_MAX_TEXT_BYTES {
        return Err(CryptoError::AeadSeal);
    }
    let text_len = u32::try_from(text.len()).map_err(|_| CryptoError::AeadSeal)?;
    let raw_len = GROUP_LOG_SALT_BYTES + GROUP_LOG_TEXT_LEN_BYTES + text.len();
    let padded_len = raw_len.div_ceil(GROUP_LOG_PAD_BLOCK_BYTES) * GROUP_LOG_PAD_BLOCK_BYTES;
    let mut out = Zeroizing::new(vec![0u8; padded_len]);
    out[..GROUP_LOG_SALT_BYTES].copy_from_slice(salt);
    out[GROUP_LOG_SALT_BYTES..GROUP_LOG_SALT_BYTES + GROUP_LOG_TEXT_LEN_BYTES]
        .copy_from_slice(&text_len.to_be_bytes());
    out[GROUP_LOG_SALT_BYTES + GROUP_LOG_TEXT_LEN_BYTES..raw_len].copy_from_slice(text.as_bytes());
    Ok(out)
}

/// Unpack a decrypted group log plaintext, enforcing canonical 256-byte block padding, all-zero
/// pad bytes, valid length bounds, and valid UTF-8.
pub fn unpack_group_log_plaintext(
    buf: &[u8],
) -> Result<([u8; GROUP_LOG_SALT_BYTES], String), CryptoError> {
    let header_len = GROUP_LOG_SALT_BYTES + GROUP_LOG_TEXT_LEN_BYTES;
    if buf.len() < header_len || !buf.len().is_multiple_of(GROUP_LOG_PAD_BLOCK_BYTES) {
        return Err(CryptoError::AeadOpen);
    }
    let mut salt = [0u8; GROUP_LOG_SALT_BYTES];
    salt.copy_from_slice(&buf[..GROUP_LOG_SALT_BYTES]);
    let mut len_bytes = [0u8; GROUP_LOG_TEXT_LEN_BYTES];
    len_bytes.copy_from_slice(&buf[GROUP_LOG_SALT_BYTES..header_len]);
    let text_len = u32::from_be_bytes(len_bytes) as usize;
    if text_len > GROUP_LOG_MAX_TEXT_BYTES {
        return Err(CryptoError::AeadOpen);
    }
    let Some(raw_len) = header_len.checked_add(text_len) else {
        return Err(CryptoError::AeadOpen);
    };
    if raw_len > buf.len() {
        return Err(CryptoError::AeadOpen);
    }
    let expected_padded_len =
        raw_len.div_ceil(GROUP_LOG_PAD_BLOCK_BYTES) * GROUP_LOG_PAD_BLOCK_BYTES;
    if buf.len() != expected_padded_len {
        return Err(CryptoError::AeadOpen);
    }
    if !buf[raw_len..].iter().all(|&b| b == 0) {
        return Err(CryptoError::AeadOpen);
    }
    let text = std::str::from_utf8(&buf[header_len..raw_len])
        .map_err(|_| CryptoError::AeadOpen)?
        .to_string();
    Ok((salt, text))
}

/// Seal a group log entry with an explicit 12-byte AES-256-GCM nonce under the group log epoch
/// key and canonical AAD. Callers in production should prefer [`seal_group_log_entry`] so every
/// seal uses a fresh CSPRNG nonce.
#[allow(
    clippy::too_many_arguments,
    reason = "binds epoch key, group, writer, entry nonce, MLS epoch, explicit AEAD nonce, salt, and text"
)]
pub fn seal_group_log_entry_with_nonce(
    key_32: &[u8; 32],
    group_id: u64,
    writer_agent_id: u64,
    entry_nonce: &[u8; GROUP_LOG_ENTRY_NONCE_BYTES],
    mls_epoch: u64,
    nonce: &[u8; GROUP_LOG_AEAD_NONCE_BYTES],
    salt: &[u8; GROUP_LOG_SALT_BYTES],
    text: &str,
) -> Result<Vec<u8>, CryptoError> {
    let aad = group_log_entry_aead_aad(group_id, writer_agent_id, entry_nonce, mls_epoch);
    let mut in_out = pack_group_log_plaintext(salt, text)?;
    let unbound = UnboundKey::new(&AES_256_GCM, key_32).map_err(|_| CryptoError::AeadSeal)?;
    let key = LessSafeKey::new(unbound);
    key.seal_in_place_append_tag(
        Nonce::assume_unique_for_key(*nonce),
        Aad::from(&aad),
        &mut *in_out,
    )
    .map_err(|_| CryptoError::AeadSeal)?;
    Ok(in_out.to_vec())
}

/// Seal a group log entry with a fresh CSPRNG 12-byte AES-256-GCM nonce under the group log epoch
/// key and canonical AAD.
#[allow(
    clippy::too_many_arguments,
    reason = "binds epoch key, group, writer, entry nonce, MLS epoch, salt, and text"
)]
pub fn seal_group_log_entry(
    key_32: &[u8; 32],
    group_id: u64,
    writer_agent_id: u64,
    entry_nonce: &[u8; GROUP_LOG_ENTRY_NONCE_BYTES],
    mls_epoch: u64,
    salt: &[u8; GROUP_LOG_SALT_BYTES],
    text: &str,
) -> Result<([u8; GROUP_LOG_AEAD_NONCE_BYTES], Vec<u8>), CryptoError> {
    let nonce = random_bytes::<GROUP_LOG_AEAD_NONCE_BYTES>()?;
    let ciphertext = seal_group_log_entry_with_nonce(
        key_32,
        group_id,
        writer_agent_id,
        entry_nonce,
        mls_epoch,
        &nonce,
        salt,
        text,
    )?;
    Ok((nonce, ciphertext))
}

/// Decrypt and unpack a sealed group log entry under the group log epoch key and canonical AAD.
#[allow(
    clippy::too_many_arguments,
    reason = "binds epoch key, group, writer, entry nonce, MLS epoch, AEAD nonce, and ciphertext"
)]
pub fn open_group_log_entry(
    key_32: &[u8; 32],
    group_id: u64,
    writer_agent_id: u64,
    entry_nonce: &[u8; GROUP_LOG_ENTRY_NONCE_BYTES],
    mls_epoch: u64,
    nonce: &[u8; GROUP_LOG_AEAD_NONCE_BYTES],
    ciphertext: &[u8],
) -> Result<([u8; GROUP_LOG_SALT_BYTES], String), CryptoError> {
    let aad = group_log_entry_aead_aad(group_id, writer_agent_id, entry_nonce, mls_epoch);
    let plain = Zeroizing::new(aes256_gcm_open(key_32, nonce, &aad, ciphertext)?);
    unpack_group_log_plaintext(&plain)
}

/// Borrowed field bundle for `POST /v1/groups/{id}/log` signing (`bba-group-log-add-v2`).
#[derive(Debug, Clone, Copy)]
pub struct GroupLogAddV2SignInput<'a> {
    pub suite: CipherSuiteId,
    pub agent_id: u64,
    pub group_id: u64,
    pub entry_nonce: &'a [u8; GROUP_LOG_ENTRY_NONCE_BYTES],
    pub text_digest: &'a [u8; 48],
    pub mls_epoch: u64,
    pub nonce: &'a [u8; GROUP_LOG_AEAD_NONCE_BYTES],
    pub ciphertext_sha384: &'a [u8; 48],
    pub signed_at_ms: u64,
    pub client_nonce: &'a [u8],
}

/// Full-field `protocol_version = 2` canonical signing input for appending an entry to a group's
/// log (`POST /v1/groups/{id}/log`, label `bba-group-log-add-v2`):
/// `HDR("bba-group-log-add-v2", 2, suite) || agent_id (u64 BE) || group_id (u64 BE)
/// || LP(entry_nonce) || LP(text_digest) || mls_epoch (u64 BE) || LP(nonce)
/// || LP(ciphertext_sha384) || signed_at_ms (u64 BE) || LP(client_nonce)`.
#[must_use]
pub fn canonical_group_log_add_v2_bytes(input: &GroupLogAddV2SignInput<'_>) -> Vec<u8> {
    let mut out = push_hdr("bba-group-log-add-v2", 2, input.suite);
    push_u64(&mut out, input.agent_id);
    push_u64(&mut out, input.group_id);
    push_lp(&mut out, input.entry_nonce);
    push_lp(&mut out, input.text_digest);
    push_u64(&mut out, input.mls_epoch);
    push_lp(&mut out, input.nonce);
    push_lp(&mut out, input.ciphertext_sha384);
    push_u64(&mut out, input.signed_at_ms);
    push_lp(&mut out, input.client_nonce);
    out
}

/// Borrowed field bundle for `PUT /v1/groups/{id}/log/settings` signing
/// (`bba-group-log-settings-v2`).
#[derive(Debug, Clone, Copy)]
pub struct GroupLogSettingsV2SignInput<'a> {
    pub suite: CipherSuiteId,
    pub agent_id: u64,
    pub group_id: u64,
    pub max_entry_chars: u16,
    pub signed_at_ms: u64,
    pub client_nonce: &'a [u8],
}

/// Full-field `protocol_version = 2` canonical signing input for updating a group log's maximum
/// entry length (`PUT /v1/groups/{id}/log/settings`, label `bba-group-log-settings-v2`):
/// `HDR("bba-group-log-settings-v2", 2, suite) || agent_id (u64 BE) || group_id (u64 BE)
/// || max_entry_chars (u16 BE) || signed_at_ms (u64 BE) || LP(client_nonce)`.
#[must_use]
pub fn canonical_group_log_settings_v2_bytes(input: &GroupLogSettingsV2SignInput<'_>) -> Vec<u8> {
    let mut out = push_hdr("bba-group-log-settings-v2", 2, input.suite);
    push_u64(&mut out, input.agent_id);
    push_u64(&mut out, input.group_id);
    push_u16(&mut out, input.max_entry_chars);
    push_u64(&mut out, input.signed_at_ms);
    push_lp(&mut out, input.client_nonce);
    out
}

/// Borrowed field bundle for `POST /v1/groups/{id}/log/clear` signing
/// (`bba-group-log-clear-v2`).
#[derive(Debug, Clone, Copy)]
pub struct GroupLogClearV2SignInput<'a> {
    pub suite: CipherSuiteId,
    pub agent_id: u64,
    pub group_id: u64,
    pub signed_at_ms: u64,
    pub client_nonce: &'a [u8],
}

/// Full-field `protocol_version = 2` canonical signing input for clearing a group's log
/// (`POST /v1/groups/{id}/log/clear`, label `bba-group-log-clear-v2`):
/// `HDR("bba-group-log-clear-v2", 2, suite) || agent_id (u64 BE) || group_id (u64 BE)
/// || signed_at_ms (u64 BE) || LP(client_nonce)`.
#[must_use]
pub fn canonical_group_log_clear_v2_bytes(input: &GroupLogClearV2SignInput<'_>) -> Vec<u8> {
    let mut out = push_hdr("bba-group-log-clear-v2", 2, input.suite);
    push_u64(&mut out, input.agent_id);
    push_u64(&mut out, input.group_id);
    push_u64(&mut out, input.signed_at_ms);
    push_lp(&mut out, input.client_nonce);
    out
}

/// Borrowed resealed entry item for [`canonical_group_log_reseal_v2_bytes`].
#[derive(Debug, Clone, Copy)]
pub struct GroupLogResealEntrySignItem<'a> {
    pub number: u64,
    pub nonce: &'a [u8; GROUP_LOG_AEAD_NONCE_BYTES],
    pub ciphertext: &'a [u8],
}

/// Borrowed field bundle for `PUT /v1/groups/{id}/log/sealed` signing
/// (`bba-group-log-reseal-v2`).
#[derive(Debug, Clone, Copy)]
pub struct GroupLogResealV2SignInput<'a> {
    pub suite: CipherSuiteId,
    pub agent_id: u64,
    pub group_id: u64,
    pub mls_epoch: u64,
    pub entries: &'a [GroupLogResealEntrySignItem<'a>],
    pub signed_at_ms: u64,
    pub client_nonce: &'a [u8],
}

/// Full-field `protocol_version = 2` canonical signing input for resealing group log entries
/// under a newer epoch (`PUT /v1/groups/{id}/log/sealed`, label `bba-group-log-reseal-v2`):
/// `HDR("bba-group-log-reseal-v2", 2, suite) || agent_id (u64 BE) || group_id (u64 BE)
/// || mls_epoch (u64 BE) || count (u32 BE) || (number (u64 BE) || LP(nonce) || LP(ciphertext))*
/// || signed_at_ms (u64 BE) || LP(client_nonce)`.
#[must_use]
pub fn canonical_group_log_reseal_v2_bytes(input: &GroupLogResealV2SignInput<'_>) -> Vec<u8> {
    let mut out = push_hdr("bba-group-log-reseal-v2", 2, input.suite);
    push_u64(&mut out, input.agent_id);
    push_u64(&mut out, input.group_id);
    push_u64(&mut out, input.mls_epoch);
    push_u32_count(&mut out, input.entries.len());
    for entry in input.entries {
        push_u64(&mut out, entry.number);
        push_lp(&mut out, entry.nonce);
        push_lp(&mut out, entry.ciphertext);
    }
    push_u64(&mut out, input.signed_at_ms);
    push_lp(&mut out, input.client_nonce);
    out
}
