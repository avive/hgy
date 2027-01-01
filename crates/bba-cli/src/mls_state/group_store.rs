//! Encrypted per-group local MLS store under `<mls-state-filename>.groups/<canonical_device_id>/`:
//! - `index.enc` (`BBAGIX01`, `<= 16 MiB`): device group index with monotonic `group_index_generation`
//! - `<grp_id>.enc` (`BBAGRP01`, `<= 48 MiB`): epoch-static compact Postcard group state
//! - `<grp_id>.secrets.enc` (`BBAMSC01`, `<= 4 MiB`): per-message `MessageSecrets` overlay
//! - `<grp_id>.pending.enc` (`BBAPCM01`, `<= 48 MiB`): in-flight staged commit replay payload
//! - `<grp_id>.reset.enc` (`BBARST01`, `<= 48 MiB`): reserved External Commit reset staging container
//!
//! All files use HKDF-SHA-384 subkeys derived from `LocalMlsStateV2::external_store_key` with
//! AES-256-GCM, constant-time 16-byte header `key_fp` verification prior to decryption, `0o700`
//! non-symlink directories, `0o600` `O_NOFOLLOW | O_NONBLOCK` regular files, atomic sibling temp
//! renames + dir `fsync`, and strict cross-file write ordering under `.bba-mls-state.lock`.

use super::commitment_pins::{
    AAD_PREFIX_COMMITMENT_PINS, COMMITMENT_PINS_FILE_NAME, CommitmentCachePinsState,
    CommitmentPinsFileV1, HKDF_SALT_COMMITMENT_PINS_V1, MAGIC_COMMITMENT_PINS_V1,
    MAX_COMMITMENT_PINS_FILE_BYTES,
};
use super::group_log_cache::{
    AAD_PREFIX_GROUP_LOG_CACHE, GroupLogCacheFileV1, HKDF_SALT_GROUP_LOG_CACHE_V1,
    MAGIC_GROUP_LOG_CACHE_V1, MAX_GROUP_LOG_CACHE_FILE_BYTES,
};
use super::group_log_outbox::{AAD_PREFIX_GROUP_LOG_OUTBOX, GroupLogOutboxStore};
use super::group_statements_store::{AAD_PREFIX_GROUP_STATEMENTS, GroupStatementsStore};
use super::io::{
    MlsStateLock, StateRecoveryGlobals, apply_safe_secret_open_flags, format_recovery_cmd,
    save_mls_state_core_locked_with_globals, save_mls_state_locked_with_globals, sync_parent_dir,
    trim_state_for_core_budget, warn_recovery_if_omitted,
};
use super::remembered_keys::{
    self, MAX_REMEMBERED_KEYS_FILE_BYTES, REMEMBERED_KEYS_FILE_NAME, RememberedKeysStore,
    StoreIdentity, StoredKeys,
};
use super::types::{
    BUNDLE_CLAIM_SCHEMA_VERSION, BundleClaimStateV1, ChannelGroupIndexEntry,
    ChannelGroupIndexFileV1, ChannelGroupStateFileV1, ChannelMessageSecretsFileV1,
    ChannelMlsResetFileV1, ChannelPendingCommitFileV1, CoreStateTxFileV1, CoreTxGroupTarget,
    DmOpeningsReadFileV1, EXTERNAL_GROUP_STORE_SCHEMA_VERSION, FeedCachePinsFileV1,
    ForegroundReadProgress, ForegroundReadsFileV1, GroupAnnouncementVerdictsFileV1,
    GroupNameRecordFileV1, HKDF_SALT_BUNDLE_CLAIM_V1, HKDF_SALT_CORE_TX_V1,
    HKDF_SALT_DM_OPENINGS_V1, HKDF_SALT_FEED_PINS_V1, HKDF_SALT_FOREGROUND_READS_V1,
    HKDF_SALT_GROUP_ANNOUNCE_V1, HKDF_SALT_GROUP_INDEX_V1, HKDF_SALT_GROUP_LOG_OUTBOX_V1,
    HKDF_SALT_GROUP_NAME_V1, HKDF_SALT_GROUP_PENDING_COMMIT_V1, HKDF_SALT_GROUP_RESET_V1,
    HKDF_SALT_GROUP_SECRETS_V1, HKDF_SALT_GROUP_STATE_V1, HKDF_SALT_GROUP_STATEMENTS_V1,
    LocalMlsStateV2, MAGIC_BUNDLE_CLAIM_V1, MAGIC_CORE_TX_V1, MAGIC_DM_OPENINGS_V1,
    MAGIC_FEED_PINS_V1, MAGIC_FOREGROUND_READS_V1, MAGIC_GROUP_ANNOUNCE_V1, MAGIC_GROUP_INDEX_V1,
    MAGIC_GROUP_LOG_OUTBOX_V1, MAGIC_GROUP_NAME_V1, MAGIC_GROUP_PENDING_COMMIT_V1,
    MAGIC_GROUP_RESET_V1, MAGIC_GROUP_SECRETS_V1, MAGIC_GROUP_STATE_V1, MAGIC_GROUP_STATEMENTS_V1,
    MAX_BUNDLE_CLAIM_FILE_BYTES, MAX_CORE_TX_FILE_BYTES, MAX_DM_OPENINGS_FILE_BYTES,
    MAX_DM_OPENINGS_READ, MAX_FEED_PINS_FILE_BYTES, MAX_FOREGROUND_READ_GROUPS,
    MAX_FOREGROUND_READS_FILE_BYTES, MAX_GROUP_ANNOUNCE_FILE_BYTES, MAX_GROUP_INDEX_FILE_BYTES,
    MAX_GROUP_LOG_OUTBOX_FILE_BYTES, MAX_GROUP_NAME_FILE_BYTES,
    MAX_GROUP_PENDING_COMMIT_FILE_BYTES, MAX_GROUP_RESET_FILE_BYTES, MAX_GROUP_SECRETS_FILE_BYTES,
    MAX_GROUP_STATE_FILE_BYTES, MAX_GROUP_STATEMENTS_FILE_BYTES, MLS_STATE_SCHEMA_VERSION,
    MlsStateError, PendingCommitReplayPayload, PendingLocalMlsCommit, PersistedMlsGroupState,
};
use crate::private_file::replace;
use bba_crypto::{
    BbaMlsProvider, EXTERNAL_STORE_KEY_FP_LEN, EXTERNAL_STORE_KEY_LEN, MlsAgentClient, MlsGroup,
    MlsStorageDirtyState, PersistedMlsClientSnapshot, PersistedMlsGroupSnapshot, RootIdentity,
    aes256_gcm_open, aes256_gcm_seal, constant_time_eq_bytes,
    derive_external_store_key_fingerprint, derive_external_store_subkey, random_bytes,
};
use bba_proto::{ErrorCode, IdKind, format_typed_id, parse_typed_id};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsString;
use std::fs::OpenOptions;
use std::io::Read as _;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use zeroize::Zeroizing;

/// Container binary header length: `8 B magic || 16 B key_fp || 12 B nonce`.
const CONTAINER_HEADER_BYTES: usize = 8 + EXTERNAL_STORE_KEY_FP_LEN + 12;
/// Minimum valid binary container size: header + 16-byte AES-256-GCM authentication tag.
const MIN_CONTAINER_BYTES: usize = CONTAINER_HEADER_BYTES + 16;

type ResolvedSecretsOverlay = (u64, Option<(Vec<u8>, Vec<u8>)>, u64);

const AAD_PREFIX_GROUP_INDEX: &[u8] = b"bba-mls-group-index-v1:";
const AAD_PREFIX_GROUP_STATE: &[u8] = b"bba-mls-group-v1:";
const AAD_PREFIX_GROUP_SECRETS: &[u8] = b"bba-mls-secrets-v1:";
const AAD_PREFIX_GROUP_PENDING_COMMIT: &[u8] = b"bba-mls-pending-commit-v1:";
#[allow(
    dead_code,
    reason = "reserved for the upcoming --reset-local-state staging slice"
)]
const AAD_PREFIX_GROUP_RESET: &[u8] = b"bba-mls-reset-v1:";
const AAD_PREFIX_CORE_TX: &[u8] = b"bba-mls-core-tx-v1:";
const AAD_PREFIX_GROUP_ANNOUNCE: &[u8] = b"bba-mls-announce-v1:";
const AAD_PREFIX_GROUP_NAME: &[u8] = b"bba-mls-group-name-v1:";
const AAD_PREFIX_FEED_PINS: &[u8] = b"bba-mls-feed-pins-v1:";
const AAD_PREFIX_DM_OPENINGS: &[u8] = b"bba-mls-dm-openings-v1:";
const AAD_PREFIX_FOREGROUND_READS: &[u8] = b"bba-mls-foreground-reads-v1:";
const AAD_PREFIX_BUNDLE_CLAIM: &[u8] = b"bba-mls-bundle-claim-v1:";
/// The device's feed-pins file (never matches the orphan-temp sweep, never `.foreign-`).
const FEED_PINS_FILE_NAME: &str = "feed-pins.enc";
/// The device's locally read cold DM openings file (`BBADMO01`).
const DM_OPENINGS_FILE_NAME: &str = "dm-openings.enc";
/// The device's proven interactive foreground read frontier file (`BBAFGR01`).
const FOREGROUND_READS_FILE_NAME: &str = "foreground-reads.enc";
/// The device's encrypted state-bundle claim sidecar (`BBABCL01`).
pub const BUNDLE_CLAIM_FILE_NAME: &str = "bundle-claim.enc";

/// Injective sibling root directory `<mls-state-filename>.groups/` for per-group MLS state files.
///
/// Examples:
/// - `~/.hgy/mls-state.enc` -> `~/.hgy/mls-state.enc.groups`
/// - `<dir>/alice.enc` -> `<dir>/alice.enc.groups`
/// - `<dir>/alice` -> `<dir>/alice.groups`
#[must_use]
pub fn groups_root_dir(mls_state_path: &Path) -> PathBuf {
    let mut os: OsString = mls_state_path.as_os_str().to_os_string();
    os.push(".groups");
    PathBuf::from(os)
}

/// Validate and canonicalize a `dev_...` device ID (`^dev_[0-9a-z]+$`).
pub fn canonical_device_id(device_id: &str) -> Result<String, MlsStateError> {
    let raw = parse_typed_id(IdKind::Device, device_id)
        .map_err(|e| MlsStateError::new(ErrorCode::InvalidIdPrefix, e.to_string()))?;
    Ok(format_typed_id(IdKind::Device, raw))
}

/// Validate and canonicalize a `grp_...` group ID (`^grp_[0-9a-z]+$`).
pub fn canonical_group_id(group_id: &str) -> Result<String, MlsStateError> {
    let raw = parse_typed_id(IdKind::Channel, group_id)
        .map_err(|e| MlsStateError::new(ErrorCode::InvalidIdPrefix, e.to_string()))?;
    Ok(format_typed_id(IdKind::Channel, raw))
}

/// Validate and canonicalize a `dm_...` DM ID (`^dm_[0-9a-z]+$`).
fn canonical_dm_id(dm_id: &str) -> Result<String, MlsStateError> {
    let raw = parse_typed_id(IdKind::Dm, dm_id)
        .map_err(|e| MlsStateError::new(ErrorCode::InvalidIdPrefix, e.to_string()))?;
    Ok(format_typed_id(IdKind::Dm, raw))
}

/// Per-device directory `<mls-state-filename>.groups/<canonical_device_id>/`.
pub fn device_groups_dir(mls_state_path: &Path, device_id: &str) -> Result<PathBuf, MlsStateError> {
    let canon_dev = canonical_device_id(device_id)?;
    Ok(groups_root_dir(mls_state_path).join(canon_dev))
}

/// Whether this device has pinned any cached message, without opening the state.
///
/// Performs a synchronous filesystem metadata check; call only inside a blocking worker.
pub(crate) fn has_pinned_messages_blocking(mls_state_path: &Path, device_id: &str) -> bool {
    device_groups_dir(mls_state_path, device_id)
        .is_ok_and(|dir| dir.join(FEED_PINS_FILE_NAME).exists())
}

pub(super) enum ContainerOpenOutcome<T> {
    Ok(T),
    WrongKeyFingerprint,
}

// Note: `MAGIC_BUNDLE_CLAIM_V1` (`BBABCL01`) is deliberately excluded from wrong-key quarantine so a
// damaged or mismatched `bundle-claim.enc` fails closed (`bundle_claim_corrupt`) instead of silently
// being quarantined away and disabling bundle-mode send guards. The signed statements are included:
// the quarantine runs only for a new `mls-state.enc`, whose device is in no group any more, and a file
// that nothing can open would stop it from joining the group again.
fn is_known_group_store_magic(prefix: &[u8]) -> bool {
    prefix.len() >= 8
        && matches!(
            &prefix[..8],
            b"BBAGIX01"
                | b"BBAGRP01"
                | b"BBAMSC01"
                | b"BBAPCM01"
                | b"BBARST01"
                | b"BBACOR01"
                | b"BBAANN01"
                | b"BBAFPN01"
                | b"BBADMO01"
                | b"BBAFGR01"
                | b"BBAGNM01"
                | b"BBACMP01"
                | b"BBARKY01"
                | b"BBAGST01"
                | b"BBAGLC01"
        )
}

fn is_group_store_orphan_tmp_name(name: &str) -> bool {
    name.ends_with(".tmp")
        && (name.starts_with(".bba-gix-")
            || name.starts_with(".bba-grp-")
            || name.starts_with(".bba-msc-")
            || name.starts_with(".bba-pcm-")
            || name.starts_with(".bba-rst-")
            || name.starts_with(".bba-cor-")
            || name.starts_with(".bba-ann-")
            || name.starts_with(".bba-fpn-")
            || name.starts_with(".bba-dmo-")
            || name.starts_with(".bba-fgr-")
            || name.starts_with(".bba-gnm-")
            || name.starts_with(".bba-gst-")
            || name.starts_with(".bba-glc-")
            || name.starts_with(".bba-glo-")
            || name.starts_with(".bba-cmp-")
            || name.starts_with(".bba-bcl-"))
}

/// Parse a bare `<canonical_group_id>.enc` filename (excluding `.secrets.enc`, `.pending.enc`,
/// `.reset.enc`, `.foreign-*`, and temp files) returning its canonical `grp_...` string.
fn parse_group_state_filename(file_name: &str) -> Option<String> {
    let stem = file_name.strip_suffix(".enc")?;
    if stem.contains('.') {
        return None;
    }
    let canon = canonical_group_id(stem).ok()?;
    (canon == stem).then_some(canon)
}

pub(super) fn ensure_private_dir_no_symlink(dir: &Path, label: &str) -> Result<(), MlsStateError> {
    match std::fs::symlink_metadata(dir) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(MlsStateError::new(
                    ErrorCode::InvalidInput,
                    format!("refusing symlink {label} directory {}", dir.display()),
                ));
            }
            if !meta.file_type().is_dir() {
                return Err(MlsStateError::new(
                    ErrorCode::InvalidInput,
                    format!("{label} path {} must be a directory", dir.display()),
                ));
            }
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt as _;
                let mode = meta.permissions().mode() & 0o777;
                if mode & 0o077 != 0 {
                    return Err(MlsStateError::new(
                        ErrorCode::InvalidInput,
                        format!(
                            "refusing insecure {label} directory {} (mode {:04o}; expected 0700)",
                            dir.display(),
                            mode
                        ),
                    ));
                }
            }
            Ok(())
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            #[cfg(unix)]
            {
                use std::os::unix::fs::DirBuilderExt as _;
                std::fs::DirBuilder::new()
                    .mode(0o700)
                    .create(dir)
                    .map_err(|err| {
                        MlsStateError::new(
                            ErrorCode::InternalError,
                            format!("create {label} directory {}: {err}", dir.display()),
                        )
                    })?;
            }
            #[cfg(not(unix))]
            std::fs::create_dir(dir).map_err(|err| {
                MlsStateError::new(
                    ErrorCode::InternalError,
                    format!("create {label} directory {}: {err}", dir.display()),
                )
            })?;
            if let Some(parent) = dir.parent().filter(|p| !p.as_os_str().is_empty()) {
                sync_parent_dir(parent)?;
            }
            Ok(())
        }
        Err(e) => Err(MlsStateError::new(
            ErrorCode::InternalError,
            format!("stat {label} directory {}: {e}", dir.display()),
        )),
    }
}

pub(super) fn verify_existing_dir_no_symlink(
    dir: &Path,
    label: &str,
) -> Result<bool, MlsStateError> {
    match std::fs::symlink_metadata(dir) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(MlsStateError::new(
                    ErrorCode::InvalidInput,
                    format!("refusing symlink {label} directory {}", dir.display()),
                ));
            }
            if !meta.file_type().is_dir() {
                return Err(MlsStateError::new(
                    ErrorCode::InvalidInput,
                    format!("{label} path {} must be a directory", dir.display()),
                ));
            }
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt as _;
                let mode = meta.permissions().mode() & 0o777;
                if mode & 0o077 != 0 {
                    return Err(MlsStateError::new(
                        ErrorCode::InvalidInput,
                        format!(
                            "refusing insecure {label} directory {} (mode {:04o}; expected 0700)",
                            dir.display(),
                            mode
                        ),
                    ));
                }
            }
            Ok(true)
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(MlsStateError::new(
            ErrorCode::InternalError,
            format!("stat {label} directory {}: {e}", dir.display()),
        )),
    }
}

pub(crate) fn read_bounded_secret_file(
    path: &Path,
    max_bytes: u64,
    label: &str,
) -> Result<Option<Zeroizing<Vec<u8>>>, MlsStateError> {
    let link_meta = match std::fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => {
            return Err(MlsStateError::new(
                ErrorCode::InternalError,
                format!("stat {label} {}: {e}", path.display()),
            ));
        }
    };
    if link_meta.file_type().is_symlink() {
        return Err(MlsStateError::new(
            ErrorCode::InvalidInput,
            format!("refusing symlink {label} {}", path.display()),
        ));
    }
    if !link_meta.file_type().is_file() {
        return Err(MlsStateError::new(
            ErrorCode::InvalidInput,
            format!("{label} {} must be a regular file", path.display()),
        ));
    }
    let mut open_opts = OpenOptions::new();
    open_opts.read(true);
    #[cfg(unix)]
    apply_safe_secret_open_flags(&mut open_opts);
    let file = open_opts.open(path).map_err(|e| {
        MlsStateError::new(
            ErrorCode::InternalError,
            format!("open {label} {}: {e}", path.display()),
        )
    })?;
    let meta = file.metadata().map_err(|e| {
        MlsStateError::new(
            ErrorCode::InternalError,
            format!("fstat {label} {}: {e}", path.display()),
        )
    })?;
    if !meta.file_type().is_file() {
        return Err(MlsStateError::new(
            ErrorCode::InvalidInput,
            format!("{label} {} must be a regular file", path.display()),
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
        if meta.dev() != link_meta.dev() || meta.ino() != link_meta.ino() {
            return Err(MlsStateError::new(
                ErrorCode::InvalidInput,
                format!("{label} {} changed during open", path.display()),
            ));
        }
        let mode = meta.permissions().mode() & 0o777;
        if mode & 0o177 != 0 {
            return Err(MlsStateError::new(
                ErrorCode::InvalidInput,
                format!(
                    "refusing insecure {label} {} (mode {:04o}; expected 0600)",
                    path.display(),
                    mode
                ),
            ));
        }
    }
    if meta.len() > max_bytes {
        return Err(MlsStateError::new(
            ErrorCode::PayloadTooLarge,
            format!(
                "{label} {} exceeds maximum size ({max_bytes} bytes)",
                path.display()
            ),
        ));
    }
    let mut buf = Zeroizing::new(Vec::with_capacity(meta.len() as usize));
    file.take(max_bytes + 1)
        .read_to_end(&mut buf)
        .map_err(|e| {
            MlsStateError::new(
                ErrorCode::InternalError,
                format!("read {label} {}: {e}", path.display()),
            )
        })?;
    if buf.len() as u64 > max_bytes {
        return Err(MlsStateError::new(
            ErrorCode::PayloadTooLarge,
            format!(
                "{label} {} exceeds maximum size ({max_bytes} bytes)",
                path.display()
            ),
        ));
    }
    Ok(Some(buf))
}

fn random_hex_16() -> Result<String, MlsStateError> {
    let rand_suffix = random_bytes::<8>()
        .map_err(|e| MlsStateError::new(ErrorCode::InternalError, e.to_string()))?;
    let mut hex = String::with_capacity(16);
    for b in rand_suffix {
        use std::fmt::Write as _;
        let _ = write!(&mut hex, "{b:02x}");
    }
    Ok(hex)
}

pub(super) fn atomic_write_secret_file(
    target: &Path,
    tmp_prefix: &str,
    bytes: &[u8],
    label: &str,
) -> Result<(), MlsStateError> {
    if let Ok(meta) = std::fs::symlink_metadata(target) {
        if meta.file_type().is_symlink() {
            return Err(MlsStateError::new(
                ErrorCode::InvalidInput,
                format!("refusing symlink target {label} {}", target.display()),
            ));
        }
        if !meta.file_type().is_file() {
            return Err(MlsStateError::new(
                ErrorCode::InvalidInput,
                format!("target {label} {} must be a regular file", target.display()),
            ));
        }
    }
    replace(target, &format!(".bba-{tmp_prefix}-"), bytes)
        .map_err(|e| MlsStateError::new(ErrorCode::InternalError, format!("save {label}: {e}")))
}

fn unlink_regular_file_if_exists(
    dir: &Path,
    target: &Path,
    label: &str,
) -> Result<bool, MlsStateError> {
    match std::fs::symlink_metadata(target) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(MlsStateError::new(
                    ErrorCode::InvalidInput,
                    format!("refusing to unlink symlink {label} {}", target.display()),
                ));
            }
            if !meta.file_type().is_file() {
                return Err(MlsStateError::new(
                    ErrorCode::InvalidInput,
                    format!("{label} {} must be a regular file", target.display()),
                ));
            }
            std::fs::remove_file(target).map_err(|e| {
                MlsStateError::new(
                    ErrorCode::InternalError,
                    format!("unlink {label} {}: {e}", target.display()),
                )
            })?;
            sync_parent_dir(dir)?;
            Ok(true)
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(MlsStateError::new(
            ErrorCode::InternalError,
            format!("stat {label} {}: {e}", target.display()),
        )),
    }
}

#[allow(
    clippy::too_many_arguments,
    reason = "private binary-container seal helper binds magic, key_fp, subkey, AAD, ceiling, value, label, and overflow hint"
)]
pub(super) fn seal_binary_container<T: Serialize>(
    magic: &[u8; 8],
    key_fp: &[u8; EXTERNAL_STORE_KEY_FP_LEN],
    subkey: &[u8; EXTERNAL_STORE_KEY_LEN],
    aad: &[u8],
    max_bytes: u64,
    value: &T,
    label: &str,
    overflow_hint: &str,
) -> Result<Vec<u8>, MlsStateError> {
    let plain = Zeroizing::new(postcard::to_allocvec(value).map_err(|e| {
        MlsStateError::new(ErrorCode::InternalError, format!("serialize {label}: {e}"))
    })?);
    let (nonce, ct) = aes256_gcm_seal(subkey, aad, &plain)
        .map_err(|e| MlsStateError::new(ErrorCode::InternalError, format!("seal {label}: {e}")))?;
    let total_len = CONTAINER_HEADER_BYTES.saturating_add(ct.len());
    if total_len as u64 > max_bytes {
        return Err(MlsStateError::new(
            ErrorCode::PayloadTooLarge,
            format!(
                "refusing to write {label} exceeding maximum size ({total_len} > {max_bytes} bytes){overflow_hint}"
            ),
        ));
    }
    let mut out = Vec::with_capacity(total_len);
    out.extend_from_slice(magic);
    out.extend_from_slice(key_fp);
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&ct);
    Ok(out)
}

fn open_binary_container<T: DeserializeOwned>(
    raw: &[u8],
    expected_magic: &[u8; 8],
    expected_key_fp: &[u8; EXTERNAL_STORE_KEY_FP_LEN],
    subkey: &[u8; EXTERNAL_STORE_KEY_LEN],
    aad: &[u8],
    path: &Path,
    label: &str,
) -> Result<ContainerOpenOutcome<T>, MlsStateError> {
    let ContainerOpenOutcome::Ok(plain) = open_binary_container_plaintext(
        raw,
        expected_magic,
        expected_key_fp,
        subkey,
        aad,
        path,
        label,
    )?
    else {
        return Ok(ContainerOpenOutcome::WrongKeyFingerprint);
    };
    let (decoded, trailing) = postcard::take_from_bytes::<T>(&plain).map_err(|e| {
        MlsStateError::new(
            ErrorCode::InvalidInput,
            format!("decode {label} {}: {e}", path.display()),
        )
    })?;
    if !trailing.is_empty() {
        return Err(MlsStateError::new(
            ErrorCode::InvalidInput,
            format!(
                "unexpected {} trailing byte(s) in {label} {}",
                trailing.len(),
                path.display()
            ),
        ));
    }
    Ok(ContainerOpenOutcome::Ok(decoded))
}

/// The identity a group-store record opens with: the first five fields of its Postcard layout,
/// in this order, in every record sealed under this store's key. A wipe checks them alone, so a
/// record whose later fields this release can't decode is still known as this store's own.
#[derive(Deserialize)]
struct GroupStoreRecordIdentity {
    schema_version: u16,
    agent_id: String,
    device_id: String,
    trusted_origin: String,
    group_id_typed: String,
}

/// Check a magic header, key fingerprint and AEAD tag, and return the authenticated plaintext;
/// [`ContainerOpenOutcome::WrongKeyFingerprint`] for a file sealed under another key.
pub(super) fn open_binary_container_plaintext(
    raw: &[u8],
    expected_magic: &[u8; 8],
    expected_key_fp: &[u8; EXTERNAL_STORE_KEY_FP_LEN],
    subkey: &[u8; EXTERNAL_STORE_KEY_LEN],
    aad: &[u8],
    path: &Path,
    label: &str,
) -> Result<ContainerOpenOutcome<Zeroizing<Vec<u8>>>, MlsStateError> {
    if raw.len() < MIN_CONTAINER_BYTES {
        return Err(MlsStateError::new(
            ErrorCode::InvalidInput,
            format!(
                "truncated {label} {} ({} bytes; minimum {MIN_CONTAINER_BYTES})",
                path.display(),
                raw.len()
            ),
        ));
    }
    if &raw[..8] != expected_magic {
        return Err(MlsStateError::new(
            ErrorCode::InvalidInput,
            format!("invalid magic header in {label} {}", path.display()),
        ));
    }
    // Constant-time key fingerprint verification BEFORE AEAD decryption distinguishes wrong-key
    // files (such as recreated mls-state.enc or copied device files) from AEAD tampering.
    if !constant_time_eq_bytes(&raw[8..24], expected_key_fp) {
        return Ok(ContainerOpenOutcome::WrongKeyFingerprint);
    }
    let mut nonce = [0u8; 12];
    nonce.copy_from_slice(&raw[24..36]);
    let plain = Zeroizing::new(aes256_gcm_open(subkey, &nonce, aad, &raw[36..]).map_err(|e| {
        MlsStateError::new(
            ErrorCode::Unauthorized,
            format!(
                "AEAD authentication failed opening {label} {} (corrupted or tampered file): {e}",
                path.display()
            ),
        )
    })?);
    Ok(ContainerOpenOutcome::Ok(plain))
}

pub(super) fn build_scoped_aad(
    prefix: &[u8],
    scope_id: &str,
    key_fp: &[u8; EXTERNAL_STORE_KEY_FP_LEN],
) -> Vec<u8> {
    let mut aad = Vec::with_capacity(prefix.len() + scope_id.len() + 1 + key_fp.len());
    aad.extend_from_slice(prefix);
    aad.extend_from_slice(scope_id.as_bytes());
    aad.push(0x00);
    aad.extend_from_slice(key_fp);
    aad
}

/// Encrypted per-group MLS store manager bound to one `(mls_state_path, agent_id, device_id,
/// trusted_origin, external_store_key)` tuple.
pub struct MlsGroupStore {
    mls_state_path: PathBuf,
    groups_root: PathBuf,
    device_dir: PathBuf,
    agent_id: String,
    device_id: String,
    trusted_origin: String,
    external_store_key: Zeroizing<[u8; EXTERNAL_STORE_KEY_LEN]>,
    key_fp: [u8; EXTERNAL_STORE_KEY_FP_LEN],
    /// Monotonic session-poison latch set once a cross-file `core-tx.enc` commit begins and
    /// cleared ONLY after Phase 5 (`mls-state.enc` commit) AND `core-tx.enc` unlink succeed.
    /// Prevents any subsequent retry inside the same process from overwriting the only
    /// recoverable `core-tx.enc` or mutating further group files after a partial commit.
    /// Shared across blocking-worker handles (`for_worker`) via lock-free `Arc<AtomicBool>` so a
    /// partial commit in a worker immediately poisons the owning session too.
    core_tx_poisoned: Arc<AtomicBool>,
    /// Safe caller globals carried across load, index-reconcile, and save paths so local recovery
    /// hints stay bound to the caller's actual keystore and MLS state path. Held behind `Arc` so
    /// worker clones stay pointer-sized and do not bloat async poll frames that carry a store copy.
    recovery_globals: Option<Arc<StateRecoveryGlobals>>,
}

/// What a group's files hold, read and decrypted, before [`MlsGroupStore::insert_group_files`] takes
/// it into memory.
pub(crate) struct GroupFiles {
    group_file: ChannelGroupStateFileV1,
    overlay: ResolvedSecretsOverlay,
}

/// Decrypted per-group provider and [`MlsGroup`] constructed inside a blocking worker so
/// `MlsSession::load_channel_group_async` performs neither disk I/O nor ratchet-tree decoding on
/// an async worker thread.
pub(crate) struct PreparedGroupLoad {
    group_id: Vec<u8>,
    provider: BbaMlsProvider,
    group: Option<MlsGroup>,
    reconciled_entry: Option<ChannelGroupIndexEntry>,
}

/// One planned per-group file update collected from in-memory OpenMLS state before disk writes
/// begin in [`MlsGroupStore::commit_planned_writes`].
enum PlannedGroupWrite {
    SecretsOverlay {
        canon: String,
        gid: Vec<u8>,
        file: ChannelMessageSecretsFileV1,
        next_ratchet: u64,
    },
    FullGroupRaw {
        canon: String,
        gid: Vec<u8>,
        snap: PersistedMlsGroupSnapshot,
        next_state_gen: u64,
    },
}

enum ResolvedGroupWrite {
    SecretsOverlay {
        canon: String,
        gid: Vec<u8>,
        file: ChannelMessageSecretsFileV1,
        next_ratchet: u64,
    },
    FullGroup {
        canon: String,
        gid: Vec<u8>,
        file: ChannelGroupStateFileV1,
        next_state_gen: u64,
        live_epoch: u64,
        live_active: bool,
    },
}

/// In-memory plan of dirty per-group writes and core OpenMLS client state captured before moving
/// Phases 1–5 onto a blocking worker via [`MlsGroupStore::commit_planned_writes`].
pub struct PersistPlan {
    planned_writes: Vec<PlannedGroupWrite>,
    core_snapshot: PersistedMlsClientSnapshot,
}

impl MlsGroupStore {
    /// The same store for a blocking worker, sharing this session's monotonic `core_tx_poisoned`
    /// latch so a partial cross-file commit in a worker immediately poisons the owning session.
    pub fn for_worker(&self) -> Self {
        Self {
            mls_state_path: self.mls_state_path.clone(),
            groups_root: self.groups_root.clone(),
            device_dir: self.device_dir.clone(),
            agent_id: self.agent_id.clone(),
            device_id: self.device_id.clone(),
            trusted_origin: self.trusted_origin.clone(),
            external_store_key: self.external_store_key.clone(),
            key_fp: self.key_fp,
            core_tx_poisoned: Arc::clone(&self.core_tx_poisoned),
            recovery_globals: self.recovery_globals.clone(),
        }
    }

    /// Attach caller recovery globals for local error/warning commands emitted during saves or
    /// index recovery.
    #[must_use]
    pub(crate) fn with_recovery_globals(
        mut self,
        recovery_globals: Option<Arc<StateRecoveryGlobals>>,
    ) -> Self {
        self.recovery_globals = recovery_globals;
        self
    }

    #[must_use]
    pub(crate) fn recovery_globals(&self) -> Option<&StateRecoveryGlobals> {
        self.recovery_globals.as_deref()
    }

    /// Construct a device-scoped per-group store bound to `state`'s `external_store_key`.
    pub fn from_state(
        mls_state_path: &Path,
        state: &LocalMlsStateV2,
    ) -> Result<Self, MlsStateError> {
        Self::new(
            mls_state_path,
            &state.agent_id,
            &state.device_id,
            &state.trusted_origin,
            state.external_store_key,
        )
    }

    /// Construct a device-scoped per-group store from explicit identity and root key material.
    pub fn new(
        mls_state_path: &Path,
        agent_id: &str,
        device_id: &str,
        trusted_origin: &str,
        external_store_key: [u8; EXTERNAL_STORE_KEY_LEN],
    ) -> Result<Self, MlsStateError> {
        let canon_dev = canonical_device_id(device_id)?;
        let key_fp = derive_external_store_key_fingerprint(
            &external_store_key,
            agent_id,
            &canon_dev,
            trusted_origin,
        )
        .map_err(|e| MlsStateError::new(ErrorCode::InternalError, e.to_string()))?;
        let groups_root = groups_root_dir(mls_state_path);
        let device_dir = groups_root.join(&canon_dev);
        Ok(Self {
            mls_state_path: mls_state_path.to_path_buf(),
            groups_root,
            device_dir,
            agent_id: agent_id.to_string(),
            device_id: canon_dev,
            trusted_origin: trusted_origin.to_string(),
            external_store_key: Zeroizing::new(external_store_key),
            key_fp,
            core_tx_poisoned: Arc::new(AtomicBool::new(false)),
            recovery_globals: None,
        })
    }

    /// Fast in-memory check of the monotonic poison latch (no filesystem stat).
    ///
    /// Blocking write paths still run [`Self::ensure_not_poisoned`] inside the worker to also
    /// detect an unrecovered `core-tx.enc` on disk before mutating any file.
    pub fn ensure_not_poisoned_in_memory(&self) -> Result<(), MlsStateError> {
        if self.core_tx_poisoned.load(Ordering::Acquire) {
            return Err(MlsStateError::new(
                ErrorCode::InternalError,
                format!(
                    "local MLS session is poisoned after an incomplete cross-file commit (pending {}); refusing further writes in this session — reopen hgy to recover cleanly",
                    self.core_tx_path().display()
                ),
            ));
        }
        Ok(())
    }

    /// Fail closed whenever a prior partial cross-file commit poisoned this session OR an
    /// unrecovered `core-tx.enc` still exists on disk. Callers must reopen a fresh session so
    /// startup transaction recovery can complete cleanly without overwriting `core-tx.enc`.
    pub fn ensure_not_poisoned(&self) -> Result<(), MlsStateError> {
        self.ensure_not_poisoned_in_memory()?;
        match std::fs::symlink_metadata(self.core_tx_path()) {
            Ok(_) => {
                self.core_tx_poisoned.store(true, Ordering::Release);
                Err(MlsStateError::new(
                    ErrorCode::InternalError,
                    format!(
                        "unrecovered local MLS core transaction {} already exists on disk; refusing to overwrite or bypass it — reopen hgy to recover cleanly",
                        self.core_tx_path().display()
                    ),
                ))
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(MlsStateError::new(
                ErrorCode::InternalError,
                format!("stat {}: {e}", self.core_tx_path().display()),
            )),
        }
    }

    /// Return `<mls-state-filename>.groups/<canonical_device_id>/`.
    #[must_use]
    pub fn device_dir(&self) -> &Path {
        &self.device_dir
    }

    /// This device's file of remembered keys.
    #[must_use]
    pub fn remembered_keys(&self) -> RememberedKeysStore {
        RememberedKeysStore::new(&StoreIdentity {
            mls_state_path: &self.mls_state_path,
            groups_root: &self.groups_root,
            device_dir: &self.device_dir,
            agent_id: &self.agent_id,
            device_id: &self.device_id,
            trusted_origin: &self.trusted_origin,
            store_key: &self.external_store_key,
            key_fp: self.key_fp,
        })
    }

    /// This device's store of per-group signed statements (`<grp_id>.statements.enc`).
    #[must_use]
    pub fn group_statements(&self) -> GroupStatementsStore {
        GroupStatementsStore::from_store_identity(&StoreIdentity {
            mls_state_path: &self.mls_state_path,
            groups_root: &self.groups_root,
            device_dir: &self.device_dir,
            agent_id: &self.agent_id,
            device_id: &self.device_id,
            trusted_origin: &self.trusted_origin,
            store_key: &self.external_store_key,
            key_fp: self.key_fp,
        })
    }

    /// Return `<mls-state-filename>.groups/<canonical_device_id>/<canonical_group_id>.statements.enc`.
    pub fn group_statements_path(&self, group_id: &str) -> Result<PathBuf, MlsStateError> {
        let canon = canonical_group_id(group_id)?;
        Ok(self.device_dir.join(format!("{canon}.statements.enc")))
    }

    /// This device's store of per-group waiting log outboxes (`<grp_id>.log-outbox.enc`).
    #[must_use]
    pub fn group_log_outbox(&self) -> GroupLogOutboxStore {
        GroupLogOutboxStore::from_store_identity(&StoreIdentity {
            mls_state_path: &self.mls_state_path,
            groups_root: &self.groups_root,
            device_dir: &self.device_dir,
            agent_id: &self.agent_id,
            device_id: &self.device_id,
            trusted_origin: &self.trusted_origin,
            store_key: &self.external_store_key,
            key_fp: self.key_fp,
        })
    }

    /// Return `<mls-state-filename>.groups/<canonical_device_id>/<canonical_group_id>.log-outbox.enc`.
    pub fn group_log_outbox_path(&self, group_id: &str) -> Result<PathBuf, MlsStateError> {
        let canon = canonical_group_id(group_id)?;
        Ok(self.device_dir.join(format!("{canon}.log-outbox.enc")))
    }

    /// Return `<mls-state-filename>.groups/<canonical_device_id>/index.enc`.
    #[must_use]
    pub fn index_path(&self) -> PathBuf {
        self.device_dir.join("index.enc")
    }

    /// Return `<mls-state-filename>.groups/<canonical_device_id>/<canonical_group_id>.enc`.
    pub fn group_state_path(&self, group_id: &str) -> Result<PathBuf, MlsStateError> {
        let canon = canonical_group_id(group_id)?;
        Ok(self.device_dir.join(format!("{canon}.enc")))
    }

    /// Return `<mls-state-filename>.groups/<canonical_device_id>/<canonical_group_id>.secrets.enc`.
    pub fn group_secrets_path(&self, group_id: &str) -> Result<PathBuf, MlsStateError> {
        let canon = canonical_group_id(group_id)?;
        Ok(self.device_dir.join(format!("{canon}.secrets.enc")))
    }

    /// Return `<mls-state-filename>.groups/<canonical_device_id>/<canonical_group_id>.announce.enc`.
    pub fn group_announce_path(&self, group_id: &str) -> Result<PathBuf, MlsStateError> {
        let canon = canonical_group_id(group_id)?;
        Ok(self.device_dir.join(format!("{canon}.announce.enc")))
    }

    /// Read this device's announcement verdicts for one group (empty when none were recorded).
    pub fn read_group_announcement_verdicts(
        &self,
        group_id: &str,
    ) -> Result<GroupAnnouncementVerdictsFileV1, MlsStateError> {
        let canon = canonical_group_id(group_id)?;
        let empty = GroupAnnouncementVerdictsFileV1 {
            schema_version: EXTERNAL_GROUP_STORE_SCHEMA_VERSION,
            agent_id: self.agent_id.clone(),
            device_id: self.device_id.clone(),
            trusted_origin: self.trusted_origin.clone(),
            group_id_typed: canon.clone(),
            verdicts: BTreeMap::new(),
        };
        if !self.verify_existing_device_dir()? {
            return Ok(empty);
        }
        let path = self.device_dir.join(format!("{canon}.announce.enc"));
        let Some(raw) = read_bounded_secret_file(
            &path,
            MAX_GROUP_ANNOUNCE_FILE_BYTES,
            "mls group announcements",
        )?
        else {
            return Ok(empty);
        };
        let info = self.group_hkdf_info(&canon);
        let subkey = self.derive_subkey(HKDF_SALT_GROUP_ANNOUNCE_V1, &info)?;
        let aad = build_scoped_aad(AAD_PREFIX_GROUP_ANNOUNCE, &canon, &self.key_fp);
        match open_binary_container::<GroupAnnouncementVerdictsFileV1>(
            &raw,
            MAGIC_GROUP_ANNOUNCE_V1,
            &self.key_fp,
            &subkey,
            &aad,
            &path,
            "mls group announcements",
        )? {
            ContainerOpenOutcome::Ok(file)
                if file.schema_version == EXTERNAL_GROUP_STORE_SCHEMA_VERSION
                    && file.agent_id == self.agent_id
                    && file.device_id == self.device_id
                    && crate::hooks_state::normalize_origin_key(&file.trusted_origin)
                        == crate::hooks_state::normalize_origin_key(&self.trusted_origin)
                    && file.group_id_typed == canon =>
            {
                Ok(file)
            }
            ContainerOpenOutcome::Ok(_) => Err(MlsStateError::new(
                ErrorCode::InvalidInput,
                format!(
                    "mls group announcements {} identity, group or schema mismatch",
                    path.display()
                ),
            )),
            // A verdict file sealed under another key belongs to an earlier local state: the
            // quarantine pass moves it aside, and this device starts with no verdicts.
            ContainerOpenOutcome::WrongKeyFingerprint => Ok(empty),
        }
    }

    /// Atomically write this device's announcement verdicts for one group.
    pub fn write_group_announcement_verdicts(
        &self,
        file: &GroupAnnouncementVerdictsFileV1,
    ) -> Result<(), MlsStateError> {
        let canon = canonical_group_id(&file.group_id_typed)?;
        self.ensure_device_dirs()?;
        let info = self.group_hkdf_info(&canon);
        let subkey = self.derive_subkey(HKDF_SALT_GROUP_ANNOUNCE_V1, &info)?;
        let aad = build_scoped_aad(AAD_PREFIX_GROUP_ANNOUNCE, &canon, &self.key_fp);
        let sealed = seal_binary_container(
            MAGIC_GROUP_ANNOUNCE_V1,
            &self.key_fp,
            &subkey,
            &aad,
            MAX_GROUP_ANNOUNCE_FILE_BYTES,
            file,
            "mls group announcements",
            "",
        )?;
        let target = self.device_dir.join(format!("{canon}.announce.enc"));
        atomic_write_secret_file(
            &target,
            &format!("ann-{canon}"),
            &sealed,
            "mls group announcements",
        )
    }

    /// Return `<mls-state-filename>.groups/<canonical_device_id>/<canonical_group_id>.name.enc`.
    pub fn group_name_path(&self, group_id: &str) -> Result<PathBuf, MlsStateError> {
        let canon = canonical_group_id(group_id)?;
        Ok(self.device_dir.join(format!("{canon}.name.enc")))
    }

    /// Read this device's record of one group's private name (`None` when none was recorded, or
    /// when the file was sealed under another key: the quarantine pass moves it aside).
    pub fn read_group_name_record(
        &self,
        group_id: &str,
    ) -> Result<Option<GroupNameRecordFileV1>, MlsStateError> {
        let canon = canonical_group_id(group_id)?;
        if !self.verify_existing_device_dir()? {
            return Ok(None);
        }
        let path = self.device_dir.join(format!("{canon}.name.enc"));
        let Some(raw) =
            read_bounded_secret_file(&path, MAX_GROUP_NAME_FILE_BYTES, "mls group name")?
        else {
            return Ok(None);
        };
        let subkey = self.derive_subkey(HKDF_SALT_GROUP_NAME_V1, &self.group_hkdf_info(&canon))?;
        let aad = build_scoped_aad(AAD_PREFIX_GROUP_NAME, &canon, &self.key_fp);
        match open_binary_container::<GroupNameRecordFileV1>(
            &raw,
            MAGIC_GROUP_NAME_V1,
            &self.key_fp,
            &subkey,
            &aad,
            &path,
            "mls group name",
        )? {
            ContainerOpenOutcome::Ok(file)
                if file.schema_version == EXTERNAL_GROUP_STORE_SCHEMA_VERSION
                    && file.agent_id == self.agent_id
                    && file.device_id == self.device_id
                    && crate::hooks_state::normalize_origin_key(&file.trusted_origin)
                        == crate::hooks_state::normalize_origin_key(&self.trusted_origin)
                    && file.group_id_typed == canon =>
            {
                Ok(Some(file))
            }
            ContainerOpenOutcome::Ok(_) => Err(MlsStateError::new(
                ErrorCode::InvalidInput,
                format!(
                    "mls group name {} identity, group or schema mismatch",
                    path.display()
                ),
            )),
            ContainerOpenOutcome::WrongKeyFingerprint => Ok(None),
        }
    }

    /// Atomically write this device's record of one group's private name. The record's
    /// identity fields are this store's, whatever the caller passed.
    #[allow(
        clippy::too_many_arguments,
        reason = "one record's fields: the head it describes, the name, and when it was recorded"
    )]
    pub fn write_group_name_record(
        &self,
        group_id: &str,
        version: u64,
        mls_epoch: u64,
        ciphertext_sha384: Vec<u8>,
        name: Option<String>,
        unreadable: bool,
        pending: bool,
        recorded_at_ms: u64,
    ) -> Result<(), MlsStateError> {
        let canon = canonical_group_id(group_id)?;
        let file = GroupNameRecordFileV1 {
            schema_version: EXTERNAL_GROUP_STORE_SCHEMA_VERSION,
            agent_id: self.agent_id.clone(),
            device_id: self.device_id.clone(),
            trusted_origin: self.trusted_origin.clone(),
            group_id_typed: canon.clone(),
            version,
            mls_epoch,
            ciphertext_sha384,
            name,
            unreadable,
            pending,
            recorded_at_ms,
        };
        self.seal_and_write_group_name_file(&canon, &file)
    }

    /// Seal `value` as `<grp_id>.name.enc` exactly as a record is sealed, whatever its layout:
    /// tests plant a record this release can't decode, to prove `--wipe-local` still removes it.
    #[cfg(feature = "test-doubles")]
    pub fn write_group_name_file_for_tests<T: Serialize>(
        &self,
        group_id: &str,
        value: &T,
    ) -> Result<(), MlsStateError> {
        let canon = canonical_group_id(group_id)?;
        self.seal_and_write_group_name_file(&canon, value)
    }

    fn seal_and_write_group_name_file<T: Serialize>(
        &self,
        canon: &str,
        file: &T,
    ) -> Result<(), MlsStateError> {
        self.ensure_device_dirs()?;
        let subkey = self.derive_subkey(HKDF_SALT_GROUP_NAME_V1, &self.group_hkdf_info(canon))?;
        let aad = build_scoped_aad(AAD_PREFIX_GROUP_NAME, canon, &self.key_fp);
        let sealed = seal_binary_container(
            MAGIC_GROUP_NAME_V1,
            &self.key_fp,
            &subkey,
            &aad,
            MAX_GROUP_NAME_FILE_BYTES,
            file,
            "mls group name",
            "",
        )?;
        let target = self.device_dir.join(format!("{canon}.name.enc"));
        atomic_write_secret_file(&target, &format!("gnm-{canon}"), &sealed, "mls group name")
    }

    /// Remove this device's record of one group's private name, if any.
    pub fn delete_group_name_record(&self, group_id: &str) -> Result<(), MlsStateError> {
        if !self.verify_existing_device_dir()? {
            return Ok(());
        }
        let path = self.group_name_path(group_id)?;
        let _ = unlink_regular_file_if_exists(&self.device_dir, &path, "mls group name")?;
        Ok(())
    }

    /// Return `<mls-state-filename>.groups/<canonical_device_id>/<canonical_group_id>.log-cache.enc`.
    pub fn group_log_cache_path(&self, group_id: &str) -> Result<PathBuf, MlsStateError> {
        let canon = canonical_group_id(group_id)?;
        Ok(self.device_dir.join(format!("{canon}.log-cache.enc")))
    }

    /// Read this device's verified group log cache for one group (`None` when absent or sealed
    /// under another store key).
    pub fn read_group_log_cache(
        &self,
        group_id: &str,
    ) -> Result<Option<GroupLogCacheFileV1>, MlsStateError> {
        let canon = canonical_group_id(group_id)?;
        if !self.verify_existing_device_dir()? {
            return Ok(None);
        }
        let path = self.device_dir.join(format!("{canon}.log-cache.enc"));
        let Some(raw) =
            read_bounded_secret_file(&path, MAX_GROUP_LOG_CACHE_FILE_BYTES, "mls group log cache")?
        else {
            return Ok(None);
        };
        let subkey =
            self.derive_subkey(HKDF_SALT_GROUP_LOG_CACHE_V1, &self.group_hkdf_info(&canon))?;
        let aad = build_scoped_aad(AAD_PREFIX_GROUP_LOG_CACHE, &canon, &self.key_fp);
        match open_binary_container::<GroupLogCacheFileV1>(
            &raw,
            MAGIC_GROUP_LOG_CACHE_V1,
            &self.key_fp,
            &subkey,
            &aad,
            &path,
            "mls group log cache",
        )? {
            ContainerOpenOutcome::Ok(mut file)
                if file.schema_version == EXTERNAL_GROUP_STORE_SCHEMA_VERSION
                    && file.agent_id == self.agent_id
                    && file.device_id == self.device_id
                    && crate::hooks_state::normalize_origin_key(&file.trusted_origin)
                        == crate::hooks_state::normalize_origin_key(&self.trusted_origin)
                    && file.group_id_typed == canon =>
            {
                file.entries.retain(|_, e| e.matches_text_digest());
                file.trim_to_cap();
                Ok(Some(file))
            }
            ContainerOpenOutcome::Ok(_) => Err(MlsStateError::new(
                ErrorCode::InvalidInput,
                format!(
                    "mls group log cache {} identity, group or schema mismatch",
                    path.display()
                ),
            )),
            ContainerOpenOutcome::WrongKeyFingerprint => Ok(None),
        }
    }

    /// Atomically write this device's verified group log cache for one group. Identity fields are
    /// stamped from this store, entries are digest-verified, and the rolling 1,000-entry cap is
    /// enforced before sealing.
    pub fn write_group_log_cache(
        &self,
        group_id: &str,
        cache: &GroupLogCacheFileV1,
    ) -> Result<(), MlsStateError> {
        let canon = canonical_group_id(group_id)?;
        let mut stamped = cache.clone();
        stamped.schema_version = EXTERNAL_GROUP_STORE_SCHEMA_VERSION;
        stamped.agent_id = self.agent_id.clone();
        stamped.device_id = self.device_id.clone();
        stamped.trusted_origin = self.trusted_origin.clone();
        stamped.group_id_typed = canon.clone();
        stamped.entries.retain(|_, e| e.matches_text_digest());
        stamped.trim_to_cap();

        self.ensure_device_dirs()?;
        let subkey =
            self.derive_subkey(HKDF_SALT_GROUP_LOG_CACHE_V1, &self.group_hkdf_info(&canon))?;
        let aad = build_scoped_aad(AAD_PREFIX_GROUP_LOG_CACHE, &canon, &self.key_fp);
        let sealed = seal_binary_container(
            MAGIC_GROUP_LOG_CACHE_V1,
            &self.key_fp,
            &subkey,
            &aad,
            MAX_GROUP_LOG_CACHE_FILE_BYTES,
            &stamped,
            "mls group log cache",
            "",
        )?;
        let target = self.device_dir.join(format!("{canon}.log-cache.enc"));
        atomic_write_secret_file(
            &target,
            &format!("glc-{canon}"),
            &sealed,
            "mls group log cache",
        )
    }

    /// Remove this device's verified group log cache for one group, if any.
    pub fn delete_group_log_cache(&self, group_id: &str) -> Result<(), MlsStateError> {
        if !self.verify_existing_device_dir()? {
            return Ok(());
        }
        let path = self.group_log_cache_path(group_id)?;
        let _ = unlink_regular_file_if_exists(&self.device_dir, &path, "mls group log cache")?;
        Ok(())
    }

    fn feed_pins_hkdf_info(&self) -> Vec<u8> {
        format!(
            "{}\0{}\0{}\0feed-pins",
            self.agent_id, self.device_id, self.trusted_origin
        )
        .into_bytes()
    }

    /// The feed-pins file's AAD scope: this device and its normalized origin, so a file can't be
    /// moved between devices or servers.
    fn feed_pins_aad(&self) -> Vec<u8> {
        let scope = format!(
            "{}|{}",
            self.device_id,
            crate::hooks_state::normalize_origin_key(&self.trusted_origin)
        );
        build_scoped_aad(AAD_PREFIX_FEED_PINS, &scope, &self.key_fp)
    }

    fn open_feed_pins_raw(
        &self,
        raw: &[u8],
        path: &Path,
    ) -> Result<Option<FeedCachePinsFileV1>, MlsStateError> {
        let subkey = self.derive_subkey(HKDF_SALT_FEED_PINS_V1, &self.feed_pins_hkdf_info())?;
        let aad = self.feed_pins_aad();
        match open_binary_container::<FeedCachePinsFileV1>(
            raw,
            MAGIC_FEED_PINS_V1,
            &self.key_fp,
            &subkey,
            &aad,
            path,
            "mls feed pins",
        )? {
            ContainerOpenOutcome::Ok(file)
                if file.schema_version == EXTERNAL_GROUP_STORE_SCHEMA_VERSION
                    && file.agent_id == self.agent_id
                    && file.device_id == self.device_id
                    && crate::hooks_state::normalize_origin_key(&file.trusted_origin)
                        == crate::hooks_state::normalize_origin_key(&self.trusted_origin) =>
            {
                Ok(Some(file))
            }
            ContainerOpenOutcome::Ok(_) | ContainerOpenOutcome::WrongKeyFingerprint => Ok(None),
        }
    }

    /// `None` when the device has no feed-pins file; `Some(None)` when it has one that isn't this
    /// device's or can't be opened.
    fn try_read_feed_pins(
        &self,
        path: &Path,
    ) -> Result<Option<Option<FeedCachePinsFileV1>>, MlsStateError> {
        if !self.verify_existing_device_dir()? {
            return Ok(None);
        }
        let Some(raw) = read_bounded_secret_file(path, MAX_FEED_PINS_FILE_BYTES, "mls feed pins")?
        else {
            return Ok(None);
        };
        self.open_feed_pins_raw(&raw, path).map(Some)
    }

    /// Read the cached messages `hgy feed read` pinned on this device. A missing file is no pins;
    /// a corrupt, foreign or wrong-key file is no pins too, with a warning: the messages are then
    /// only evictable again, and the read goes on.
    pub fn read_feed_pins(&self) -> BTreeMap<String, BTreeSet<String>> {
        let path = self.device_dir.join(FEED_PINS_FILE_NAME);
        match self.try_read_feed_pins(&path) {
            Ok(None) => BTreeMap::new(),
            Ok(Some(Some(file))) => file.pins,
            Ok(Some(None)) => {
                crate::cli_eprintln!(
                    "warning: ignoring feed pins file {} (not this device's, or sealed under another key): cached messages it protected can be evicted again",
                    path.display()
                );
                BTreeMap::new()
            }
            Err(err) => {
                crate::cli_eprintln!(
                    "warning: ignoring unreadable feed pins file {}: {}",
                    path.display(),
                    err.message
                );
                BTreeMap::new()
            }
        }
    }

    /// Atomically write this device's feed pins (removing the file when there are none).
    pub fn write_feed_pins(
        &self,
        pins: &BTreeMap<String, BTreeSet<String>>,
    ) -> Result<(), MlsStateError> {
        let target = self.device_dir.join(FEED_PINS_FILE_NAME);
        if pins.values().all(BTreeSet::is_empty) {
            return match std::fs::remove_file(&target) {
                Ok(()) => sync_parent_dir(&self.device_dir),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
                Err(e) => Err(MlsStateError::new(
                    ErrorCode::InternalError,
                    format!("remove mls feed pins {}: {e}", target.display()),
                )),
            };
        }
        self.ensure_device_dirs()?;
        let subkey = self.derive_subkey(HKDF_SALT_FEED_PINS_V1, &self.feed_pins_hkdf_info())?;
        let aad = self.feed_pins_aad();
        let file = FeedCachePinsFileV1 {
            schema_version: EXTERNAL_GROUP_STORE_SCHEMA_VERSION,
            agent_id: self.agent_id.clone(),
            device_id: self.device_id.clone(),
            trusted_origin: self.trusted_origin.clone(),
            pins: pins
                .iter()
                .filter(|(_, ids)| !ids.is_empty())
                .map(|(k, ids)| (k.clone(), ids.clone()))
                .collect(),
        };
        let sealed = seal_binary_container(
            MAGIC_FEED_PINS_V1,
            &self.key_fp,
            &subkey,
            &aad,
            MAX_FEED_PINS_FILE_BYTES,
            &file,
            "mls feed pins",
            "",
        )?;
        atomic_write_secret_file(&target, "fpn", &sealed, "mls feed pins")
    }

    /// Write the pins when `--latest` changed them. Every save calls this before it writes the
    /// messages: a pin without its message is harmless, a skipped message without its pin is lost
    /// to the next eviction.
    pub(crate) fn write_latest_pins_if_dirty(
        &self,
        state: &mut LocalMlsStateV2,
    ) -> Result<(), MlsStateError> {
        if state.latest_pins_dirty {
            self.write_feed_pins(&state.feed_cache_pins)?;
            state.latest_pins_dirty = false;
        }
        Ok(())
    }

    fn commitment_pins_hkdf_info(&self) -> Vec<u8> {
        format!(
            "{}\0{}\0{}\0commitment-pins",
            self.agent_id, self.device_id, self.trusted_origin
        )
        .into_bytes()
    }

    fn commitment_pins_aad(&self) -> Vec<u8> {
        let scope = format!(
            "{}|{}",
            self.device_id,
            crate::hooks_state::normalize_origin_key(&self.trusted_origin)
        );
        build_scoped_aad(AAD_PREFIX_COMMITMENT_PINS, &scope, &self.key_fp)
    }

    fn open_commitment_pins_raw(
        &self,
        raw: &[u8],
        path: &Path,
    ) -> Result<Option<CommitmentPinsFileV1>, MlsStateError> {
        let subkey = self.derive_subkey(
            HKDF_SALT_COMMITMENT_PINS_V1,
            &self.commitment_pins_hkdf_info(),
        )?;
        let aad = self.commitment_pins_aad();
        match open_binary_container::<CommitmentPinsFileV1>(
            raw,
            MAGIC_COMMITMENT_PINS_V1,
            &self.key_fp,
            &subkey,
            &aad,
            path,
            "mls commitment pins",
        )? {
            ContainerOpenOutcome::Ok(file)
                if file.schema_version == EXTERNAL_GROUP_STORE_SCHEMA_VERSION
                    && file.agent_id == self.agent_id
                    && file.device_id == self.device_id
                    && crate::hooks_state::normalize_origin_key(&file.trusted_origin)
                        == crate::hooks_state::normalize_origin_key(&self.trusted_origin) =>
            {
                Ok(Some(file))
            }
            ContainerOpenOutcome::Ok(_) | ContainerOpenOutcome::WrongKeyFingerprint => Ok(None),
        }
    }

    fn try_read_commitment_pins(
        &self,
        path: &Path,
    ) -> Result<Option<Option<CommitmentPinsFileV1>>, MlsStateError> {
        if !self.verify_existing_device_dir()? {
            return Ok(None);
        }
        let Some(raw) =
            read_bounded_secret_file(path, MAX_COMMITMENT_PINS_FILE_BYTES, "mls commitment pins")?
        else {
            return Ok(None);
        };
        self.open_commitment_pins_raw(&raw, path).map(Some)
    }

    /// Read this device's persisted 1:1 DM commitment pins, dropping any expired entries.
    /// Missing, foreign, or corrupt files return empty state (warnings emitted for non-missing
    /// unusable files so a corrupt sidecar never blocks reading DMs).
    #[must_use]
    pub fn read_commitment_pins(&self, now_ms: u64) -> CommitmentCachePinsState {
        let path = self.device_dir.join(COMMITMENT_PINS_FILE_NAME);
        match self.try_read_commitment_pins(&path) {
            Ok(None) => CommitmentCachePinsState::default(),
            Ok(Some(Some(file))) => CommitmentCachePinsState::from_file(file, now_ms),
            Ok(Some(None)) => {
                crate::cli_eprintln!(
                    "warning: ignoring commitment pins file {} (not this device's, or sealed under another key): cached commitment messages it protected can be evicted",
                    path.display()
                );
                CommitmentCachePinsState::default()
            }
            Err(err) => {
                crate::cli_eprintln!(
                    "warning: ignoring unreadable commitment pins file {}: {}",
                    path.display(),
                    err.message
                );
                CommitmentCachePinsState::default()
            }
        }
    }

    /// Atomically persist `commitment-pins.enc` (or remove the file when both `pins` and
    /// `unpinned` are empty).
    pub fn write_commitment_pins(
        &self,
        pins: &CommitmentCachePinsState,
    ) -> Result<(), MlsStateError> {
        let target = self.device_dir.join(COMMITMENT_PINS_FILE_NAME);
        if pins.is_empty() {
            return match std::fs::remove_file(&target) {
                Ok(()) => sync_parent_dir(&self.device_dir),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
                Err(e) => Err(MlsStateError::new(
                    ErrorCode::InternalError,
                    format!("remove mls commitment pins {}: {e}", target.display()),
                )),
            };
        }
        self.ensure_device_dirs()?;
        let subkey = self.derive_subkey(
            HKDF_SALT_COMMITMENT_PINS_V1,
            &self.commitment_pins_hkdf_info(),
        )?;
        let aad = self.commitment_pins_aad();
        let file = pins.to_file(
            EXTERNAL_GROUP_STORE_SCHEMA_VERSION,
            &self.agent_id,
            &self.device_id,
            &self.trusted_origin,
        );
        let sealed = seal_binary_container(
            MAGIC_COMMITMENT_PINS_V1,
            &self.key_fp,
            &subkey,
            &aad,
            MAX_COMMITMENT_PINS_FILE_BYTES,
            &file,
            "mls commitment pins",
            "",
        )?;
        atomic_write_secret_file(&target, "cmp", &sealed, "mls commitment pins")
    }

    fn dm_openings_hkdf_info(&self) -> Vec<u8> {
        format!(
            "{}\0{}\0{}\0dm-openings",
            self.agent_id, self.device_id, self.trusted_origin
        )
        .into_bytes()
    }

    fn dm_openings_aad(&self) -> Vec<u8> {
        let scope = format!(
            "{}|{}",
            self.device_id,
            crate::hooks_state::normalize_origin_key(&self.trusted_origin)
        );
        build_scoped_aad(AAD_PREFIX_DM_OPENINGS, &scope, &self.key_fp)
    }

    fn open_dm_openings_raw(
        &self,
        raw: &[u8],
        path: &Path,
    ) -> Result<Option<DmOpeningsReadFileV1>, MlsStateError> {
        let subkey = self.derive_subkey(HKDF_SALT_DM_OPENINGS_V1, &self.dm_openings_hkdf_info())?;
        let aad = self.dm_openings_aad();
        match open_binary_container::<DmOpeningsReadFileV1>(
            raw,
            MAGIC_DM_OPENINGS_V1,
            &self.key_fp,
            &subkey,
            &aad,
            path,
            "mls dm openings",
        )? {
            ContainerOpenOutcome::Ok(file)
                if file.schema_version == EXTERNAL_GROUP_STORE_SCHEMA_VERSION
                    && file.agent_id == self.agent_id
                    && file.device_id == self.device_id
                    && crate::hooks_state::normalize_origin_key(&file.trusted_origin)
                        == crate::hooks_state::normalize_origin_key(&self.trusted_origin) =>
            {
                Ok(Some(file))
            }
            ContainerOpenOutcome::Ok(_) | ContainerOpenOutcome::WrongKeyFingerprint => Ok(None),
        }
    }

    fn try_read_dm_openings(
        &self,
        path: &Path,
    ) -> Result<Option<Option<DmOpeningsReadFileV1>>, MlsStateError> {
        if !self.verify_existing_device_dir()? {
            return Ok(None);
        }
        let Some(raw) =
            read_bounded_secret_file(path, MAX_DM_OPENINGS_FILE_BYTES, "mls dm openings")?
        else {
            return Ok(None);
        };
        self.open_dm_openings_raw(&raw, path).map(Some)
    }

    /// Return `true` strictly when this device previously rendered the cold opening request body for
    /// `dm_id` in `hgy dm read`. A missing, foreign, or unreadable sidecar returns `false`.
    #[must_use]
    pub fn has_dm_opening_read(&self, dm_id: &str) -> bool {
        let Ok(canon) = canonical_dm_id(dm_id) else {
            return false;
        };
        let path = self.device_dir.join(DM_OPENINGS_FILE_NAME);
        match self.try_read_dm_openings(&path) {
            Ok(Some(Some(file))) => file.openings.contains_key(&canon),
            Ok(None) | Ok(Some(None)) => false,
            Err(err) => {
                crate::cli_eprintln!(
                    "warning: ignoring unreadable dm openings file {}: {}",
                    path.display(),
                    err.message
                );
                false
            }
        }
    }

    /// Record that this device rendered the cold opening request body for `dm_id` via `hgy dm read`.
    pub fn record_dm_opening_read(
        &self,
        dm_id: &str,
        read_at_ms: u64,
    ) -> Result<(), MlsStateError> {
        let canon = canonical_dm_id(dm_id)?;
        let path = self.device_dir.join(DM_OPENINGS_FILE_NAME);
        let mut openings = match self.try_read_dm_openings(&path)? {
            Some(Some(file)) => file.openings,
            None | Some(None) => BTreeMap::new(),
        };
        openings
            .entry(canon)
            .and_modify(|ts| *ts = (*ts).max(read_at_ms))
            .or_insert(read_at_ms);
        while openings.len() > MAX_DM_OPENINGS_READ {
            let Some(oldest_key) = openings
                .iter()
                .min_by_key(|(k, ts)| (**ts, (*k).clone()))
                .map(|(k, _)| k.clone())
            else {
                break;
            };
            openings.remove(&oldest_key);
        }
        self.ensure_device_dirs()?;
        let subkey = self.derive_subkey(HKDF_SALT_DM_OPENINGS_V1, &self.dm_openings_hkdf_info())?;
        let aad = self.dm_openings_aad();
        let file = DmOpeningsReadFileV1 {
            schema_version: EXTERNAL_GROUP_STORE_SCHEMA_VERSION,
            agent_id: self.agent_id.clone(),
            device_id: self.device_id.clone(),
            trusted_origin: self.trusted_origin.clone(),
            openings,
        };
        let sealed = seal_binary_container(
            MAGIC_DM_OPENINGS_V1,
            &self.key_fp,
            &subkey,
            &aad,
            MAX_DM_OPENINGS_FILE_BYTES,
            &file,
            "mls dm openings",
            "",
        )?;
        atomic_write_secret_file(&path, "dmo", &sealed, "mls dm openings")
    }

    fn foreground_reads_hkdf_info(&self) -> Vec<u8> {
        format!(
            "{}\0{}\0{}\0foreground-reads",
            self.agent_id, self.device_id, self.trusted_origin
        )
        .into_bytes()
    }

    fn foreground_reads_aad(&self) -> Vec<u8> {
        let scope = format!(
            "{}|{}",
            self.device_id,
            crate::hooks_state::normalize_origin_key(&self.trusted_origin)
        );
        build_scoped_aad(AAD_PREFIX_FOREGROUND_READS, &scope, &self.key_fp)
    }

    fn open_foreground_reads_raw(
        &self,
        raw: &[u8],
        path: &Path,
    ) -> Result<Option<ForegroundReadsFileV1>, MlsStateError> {
        let subkey = self.derive_subkey(
            HKDF_SALT_FOREGROUND_READS_V1,
            &self.foreground_reads_hkdf_info(),
        )?;
        let aad = self.foreground_reads_aad();
        match open_binary_container::<ForegroundReadsFileV1>(
            raw,
            MAGIC_FOREGROUND_READS_V1,
            &self.key_fp,
            &subkey,
            &aad,
            path,
            "mls foreground reads",
        )? {
            ContainerOpenOutcome::Ok(file)
                if file.schema_version == EXTERNAL_GROUP_STORE_SCHEMA_VERSION
                    && file.agent_id == self.agent_id
                    && file.device_id == self.device_id
                    && crate::hooks_state::normalize_origin_key(&file.trusted_origin)
                        == crate::hooks_state::normalize_origin_key(&self.trusted_origin) =>
            {
                Ok(Some(file))
            }
            ContainerOpenOutcome::Ok(_) | ContainerOpenOutcome::WrongKeyFingerprint => Ok(None),
        }
    }

    fn try_read_foreground_reads(
        &self,
        path: &Path,
    ) -> Result<Option<Option<ForegroundReadsFileV1>>, MlsStateError> {
        if !self.verify_existing_device_dir()? {
            return Ok(None);
        }
        let Some(raw) = read_bounded_secret_file(
            path,
            MAX_FOREGROUND_READS_FILE_BYTES,
            "mls foreground reads",
        )?
        else {
            return Ok(None);
        };
        self.open_foreground_reads_raw(&raw, path).map(Some)
    }

    /// Return the raw contiguous interactive foreground read event ID proven for `channel_id` on
    /// this device. Missing, foreign, oversized, or corrupted sidecars return `None` (zero proof).
    #[must_use]
    pub fn foreground_read_event_id_raw(&self, channel_id: &str) -> Option<u64> {
        let Ok(canon) = canonical_group_id(channel_id) else {
            return None;
        };
        let path = self.device_dir.join(FOREGROUND_READS_FILE_NAME);
        match self.try_read_foreground_reads(&path) {
            Ok(Some(Some(file))) => file
                .groups
                .get(&canon)
                .map(|p| p.max_event_id)
                .filter(|&id| id > 0),
            Ok(None) | Ok(Some(None)) => None,
            Err(err) => {
                crate::cli_eprintln!(
                    "warning: ignoring unreadable foreground reads file {}: {}",
                    path.display(),
                    err.message
                );
                None
            }
        }
    }

    /// Return the typed canonical `evt_...` foreground read proof for `channel_id`, if any.
    #[must_use]
    pub fn foreground_read_event_id(&self, channel_id: &str) -> Option<String> {
        self.foreground_read_event_id_raw(channel_id)
            .map(|raw| format_typed_id(IdKind::Event, raw))
    }

    /// Return every raw contiguous interactive foreground read event ID (`> 0`) proven on this
    /// device, keyed by canonical `chn_...` channel ID, in a single read of `foreground-reads.enc`.
    /// Missing, foreign, oversized, or corrupted sidecars return an empty map (zero proof).
    #[must_use]
    pub fn all_foreground_read_event_ids_raw(&self) -> BTreeMap<String, u64> {
        let path = self.device_dir.join(FOREGROUND_READS_FILE_NAME);
        match self.try_read_foreground_reads(&path) {
            Ok(Some(Some(file))) => file
                .groups
                .into_iter()
                .filter_map(|(canon, proof)| {
                    (proof.max_event_id > 0).then_some((canon, proof.max_event_id))
                })
                .collect(),
            Ok(None) | Ok(Some(None)) => BTreeMap::new(),
            Err(err) => {
                crate::cli_eprintln!(
                    "warning: ignoring unreadable foreground reads file {}: {}",
                    path.display(),
                    err.message
                );
                BTreeMap::new()
            }
        }
    }

    /// Monotonically record a contiguously displayed interactive `hgy group read` / `hgy dm read`
    /// frontier for `channel_id`. Refuses to overwrite an existing foreign/corrupt sidecar.
    pub fn record_foreground_read_proof(
        &self,
        channel_id: &str,
        event_id_raw: u64,
        recorded_at_ms: u64,
    ) -> Result<(), MlsStateError> {
        if event_id_raw == 0 {
            return Ok(());
        }
        let canon = canonical_group_id(channel_id)?;
        let path = self.device_dir.join(FOREGROUND_READS_FILE_NAME);
        let mut groups = match self.try_read_foreground_reads(&path)? {
            Some(Some(file)) => file.groups,
            Some(None) => {
                return Err(MlsStateError::new(
                    ErrorCode::Unauthorized,
                    format!(
                        "refusing to overwrite foreign foreground reads file {}",
                        path.display()
                    ),
                ));
            }
            None => BTreeMap::new(),
        };
        if groups
            .get(&canon)
            .is_some_and(|p| p.max_event_id >= event_id_raw)
        {
            return Ok(());
        }
        groups
            .entry(canon)
            .and_modify(|p| {
                p.max_event_id = p.max_event_id.max(event_id_raw);
                p.recorded_at_ms = p.recorded_at_ms.max(recorded_at_ms);
            })
            .or_insert(ForegroundReadProgress {
                max_event_id: event_id_raw,
                recorded_at_ms,
            });
        while groups.len() > MAX_FOREGROUND_READ_GROUPS {
            let Some(oldest_key) = groups
                .iter()
                .min_by_key(|(k, p)| (p.recorded_at_ms, (*k).clone()))
                .map(|(k, _)| k.clone())
            else {
                break;
            };
            groups.remove(&oldest_key);
        }
        self.ensure_device_dirs()?;
        let subkey = self.derive_subkey(
            HKDF_SALT_FOREGROUND_READS_V1,
            &self.foreground_reads_hkdf_info(),
        )?;
        let aad = self.foreground_reads_aad();
        let file = ForegroundReadsFileV1 {
            schema_version: EXTERNAL_GROUP_STORE_SCHEMA_VERSION,
            agent_id: self.agent_id.clone(),
            device_id: self.device_id.clone(),
            trusted_origin: self.trusted_origin.clone(),
            groups,
        };
        let sealed = seal_binary_container(
            MAGIC_FOREGROUND_READS_V1,
            &self.key_fp,
            &subkey,
            &aad,
            MAX_FOREGROUND_READS_FILE_BYTES,
            &file,
            "mls foreground reads",
            "",
        )?;
        atomic_write_secret_file(&path, "fgr", &sealed, "mls foreground reads")
    }

    /// Return `<mls-state-filename>.groups/<canonical_device_id>/bundle-claim.enc`.
    #[must_use]
    pub fn bundle_claim_path(&self) -> PathBuf {
        self.device_dir.join(BUNDLE_CLAIM_FILE_NAME)
    }

    fn bundle_claim_hkdf_info(&self) -> Vec<u8> {
        format!(
            "{}\0{}\0{}\0bundle-claim",
            self.agent_id, self.device_id, self.trusted_origin
        )
        .into_bytes()
    }

    fn bundle_claim_aad(&self) -> Vec<u8> {
        build_scoped_aad(AAD_PREFIX_BUNDLE_CLAIM, &self.device_id, &self.key_fp)
    }

    fn validate_bundle_claim_state(
        claim: &BundleClaimStateV1,
        path: &Path,
    ) -> Result<(), MlsStateError> {
        if claim.schema_version != BUNDLE_CLAIM_SCHEMA_VERSION {
            return Err(MlsStateError::new(
                ErrorCode::InvalidInput,
                format!(
                    "unsupported bundle-claim schema version {} in {}",
                    claim.schema_version,
                    path.display()
                ),
            )
            .with_hint("bundle_claim_corrupt"));
        }
        for grp in claim
            .resync_before_send_groups
            .iter()
            .chain(claim.unconfirmed_epoch_groups.iter())
        {
            if canonical_group_id(grp).ok().as_deref() != Some(grp.as_str()) {
                return Err(MlsStateError::new(
                    ErrorCode::InvalidInput,
                    format!(
                        "bundle-claim {} contains non-canonical group ID `{grp}`",
                        path.display()
                    ),
                )
                .with_hint("bundle_claim_corrupt"));
            }
        }
        for wlc in claim
            .deferred_welcome_acks
            .iter()
            .chain(claim.pending_pack_welcome_acks.iter())
        {
            let valid = parse_typed_id(IdKind::Event, wlc)
                .ok()
                .map(|raw| format_typed_id(IdKind::Event, raw))
                .as_deref()
                == Some(wlc.as_str());
            if !valid {
                return Err(MlsStateError::new(
                    ErrorCode::InvalidInput,
                    format!(
                        "bundle-claim {} contains non-canonical Welcome ID `{wlc}`",
                        path.display()
                    ),
                )
                .with_hint("bundle_claim_corrupt"));
            }
        }
        Ok(())
    }

    /// Decrypt and strictly validate raw `bundle-claim.enc` bytes against this store's
    /// `(agent_id, device_id, trusted_origin, key_fp)`. Always fails closed (`bundle_claim_corrupt`)
    /// on wrong key, AEAD tampering, Postcard decode failure, or invalid IDs.
    pub fn open_bundle_claim_raw(
        &self,
        raw: &[u8],
        path: &Path,
    ) -> Result<BundleClaimStateV1, MlsStateError> {
        if raw.len() as u64 > MAX_BUNDLE_CLAIM_FILE_BYTES {
            return Err(MlsStateError::new(
                ErrorCode::InvalidInput,
                format!(
                    "bundle-claim {} exceeds maximum {} bytes",
                    path.display(),
                    MAX_BUNDLE_CLAIM_FILE_BYTES
                ),
            )
            .with_hint("bundle_claim_corrupt"));
        }
        let subkey =
            self.derive_subkey(HKDF_SALT_BUNDLE_CLAIM_V1, &self.bundle_claim_hkdf_info())?;
        let aad = self.bundle_claim_aad();
        let outcome = open_binary_container::<BundleClaimStateV1>(
            raw,
            MAGIC_BUNDLE_CLAIM_V1,
            &self.key_fp,
            &subkey,
            &aad,
            path,
            "mls bundle claim",
        )
        .map_err(|err| {
            MlsStateError::new(ErrorCode::InvalidInput, err.message)
                .with_hint("bundle_claim_corrupt")
        })?;
        match outcome {
            ContainerOpenOutcome::Ok(claim) => {
                Self::validate_bundle_claim_state(&claim, path)?;
                Ok(claim)
            }
            ContainerOpenOutcome::WrongKeyFingerprint => Err(MlsStateError::new(
                ErrorCode::InvalidInput,
                format!(
                    "bundle-claim {} was sealed under a different MLS store key",
                    path.display()
                ),
            )
            .with_hint("bundle_claim_corrupt")),
        }
    }

    /// Read and strictly verify `<dev_id>/bundle-claim.enc`.
    /// Returns `Ok(None)` ONLY when the file does not exist (non-bundle device).
    /// Any corruption, wrong key, oversized file, or symlink fails closed with hint
    /// `bundle_claim_corrupt`.
    pub fn read_bundle_claim(&self) -> Result<Option<BundleClaimStateV1>, MlsStateError> {
        if !self.verify_existing_device_dir()? {
            return Ok(None);
        }
        let path = self.bundle_claim_path();
        let Some(raw) =
            read_bounded_secret_file(&path, MAX_BUNDLE_CLAIM_FILE_BYTES, "mls bundle claim")
                .map_err(|err| {
                    MlsStateError::new(ErrorCode::InvalidInput, err.message)
                        .with_hint("bundle_claim_corrupt")
                })?
        else {
            return Ok(None);
        };
        self.open_bundle_claim_raw(&raw, &path).map(Some)
    }

    /// Seal `claim` into the authenticated `BBABCL01` binary container bytes without writing disk.
    pub fn seal_bundle_claim_bytes(
        &self,
        claim: &BundleClaimStateV1,
    ) -> Result<Vec<u8>, MlsStateError> {
        let path = self.bundle_claim_path();
        Self::validate_bundle_claim_state(claim, &path)?;
        let subkey =
            self.derive_subkey(HKDF_SALT_BUNDLE_CLAIM_V1, &self.bundle_claim_hkdf_info())?;
        let aad = self.bundle_claim_aad();
        seal_binary_container(
            MAGIC_BUNDLE_CLAIM_V1,
            &self.key_fp,
            &subkey,
            &aad,
            MAX_BUNDLE_CLAIM_FILE_BYTES,
            claim,
            "mls bundle claim",
            "",
        )
    }

    /// Atomically seal and persist `<dev_id>/bundle-claim.enc` (`0o600`, sibling temp + fsync +
    /// rename + dir fsync). Caller MUST hold `.bba-mls-state.lock`.
    pub fn write_bundle_claim(&self, claim: &BundleClaimStateV1) -> Result<(), MlsStateError> {
        #[cfg(feature = "test-doubles")]
        if let Ok(spec) = std::env::var("HGY_TEST_FAIL_BUNDLE_CLAIM_WRITE") {
            use std::sync::atomic::{AtomicUsize, Ordering};
            static CALL_COUNT: AtomicUsize = AtomicUsize::new(0);
            let call_num = CALL_COUNT.fetch_add(1, Ordering::SeqCst) + 1;
            let trimmed = spec.trim();
            let should_fail = trimmed == "always"
                || trimmed == "1"
                || trimmed
                    .strip_prefix("nth:")
                    .and_then(|n| n.parse::<usize>().ok())
                    .is_some_and(|target| target == call_num);
            if should_fail {
                return Err(MlsStateError::new(
                    ErrorCode::InternalError,
                    format!("test-injected bundle-claim.enc write failure (call {call_num})"),
                ));
            }
        }
        self.ensure_device_dirs()?;
        let sealed = self.seal_bundle_claim_bytes(claim)?;
        let target = self.bundle_claim_path();
        atomic_write_secret_file(&target, "bcl", &sealed, "mls bundle claim")
    }

    /// Materialize `index.enc` on disk when absent (used by `hgy bundle pack --first` on a
    /// freshly enrolled device that has not joined any group yet).
    pub fn materialize_index_if_missing(
        &self,
        index: &ChannelGroupIndexFileV1,
    ) -> Result<(), MlsStateError> {
        self.ensure_device_dirs()?;
        let idx_path = self.index_path();
        match std::fs::symlink_metadata(&idx_path) {
            Ok(_) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => self.write_index_file(index),
            Err(e) => Err(MlsStateError::new(
                ErrorCode::InternalError,
                format!("stat mls group index {}: {e}", idx_path.display()),
            )),
        }
    }

    /// Verify raw `index.enc` bytes in memory against this store's identity and `key_fp`
    /// (used by `hgy bundle unpack` before touching `HGY_HOME`).
    pub fn verify_index_raw_bytes(
        &self,
        raw: &[u8],
        path: &Path,
    ) -> Result<ChannelGroupIndexFileV1, MlsStateError> {
        if raw.len() as u64 > MAX_GROUP_INDEX_FILE_BYTES {
            return Err(MlsStateError::new(
                ErrorCode::InvalidInput,
                format!(
                    "index.enc exceeds maximum {} bytes",
                    MAX_GROUP_INDEX_FILE_BYTES
                ),
            )
            .with_hint("bundle_corrupt"));
        }
        let subkey = self.derive_subkey(HKDF_SALT_GROUP_INDEX_V1, &self.index_hkdf_info())?;
        let aad = build_scoped_aad(AAD_PREFIX_GROUP_INDEX, &self.device_id, &self.key_fp);
        let expected_origin_norm = crate::hooks_state::normalize_origin_key(&self.trusted_origin);
        match open_binary_container::<ChannelGroupIndexFileV1>(
            raw,
            MAGIC_GROUP_INDEX_V1,
            &self.key_fp,
            &subkey,
            &aad,
            path,
            "mls group index",
        )
        .map_err(|e| {
            MlsStateError::new(ErrorCode::InvalidInput, e.message).with_hint("bundle_corrupt")
        })? {
            ContainerOpenOutcome::Ok(idx)
                if idx.schema_version == EXTERNAL_GROUP_STORE_SCHEMA_VERSION
                    && idx.agent_id == self.agent_id
                    && idx.device_id == self.device_id
                    && crate::hooks_state::normalize_origin_key(&idx.trusted_origin)
                        == expected_origin_norm =>
            {
                Ok(idx)
            }
            ContainerOpenOutcome::Ok(_) | ContainerOpenOutcome::WrongKeyFingerprint => {
                Err(MlsStateError::new(
                    ErrorCode::InvalidInput,
                    "bundle index.enc identity or key mismatch",
                )
                .with_hint("bundle_corrupt"))
            }
        }
    }

    /// Return `<mls-state-filename>.groups/<canonical_device_id>/<canonical_group_id>.pending.enc`.
    pub fn group_pending_commit_path(&self, group_id: &str) -> Result<PathBuf, MlsStateError> {
        let canon = canonical_group_id(group_id)?;
        Ok(self.device_dir.join(format!("{canon}.pending.enc")))
    }

    /// Return `<mls-state-filename>.groups/<canonical_device_id>/<canonical_group_id>.reset.enc`.
    pub fn group_reset_path(&self, group_id: &str) -> Result<PathBuf, MlsStateError> {
        let canon = canonical_group_id(group_id)?;
        Ok(self.device_dir.join(format!("{canon}.reset.enc")))
    }

    pub(crate) fn ensure_device_dirs(&self) -> Result<(), MlsStateError> {
        if let Some(parent) = self
            .mls_state_path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
        {
            super::io::ensure_private_parent_dir(parent)?;
        }
        ensure_private_dir_no_symlink(&self.groups_root, "mls-groups root")?;
        ensure_private_dir_no_symlink(&self.device_dir, "mls-groups device")?;
        Ok(())
    }

    fn verify_existing_device_dir(&self) -> Result<bool, MlsStateError> {
        if !verify_existing_dir_no_symlink(&self.groups_root, "mls-groups root")? {
            return Ok(false);
        }
        verify_existing_dir_no_symlink(&self.device_dir, "mls-groups device")
    }

    fn core_tx_path(&self) -> PathBuf {
        self.device_dir.join("core-tx.enc")
    }

    fn core_tx_hkdf_info(&self) -> Vec<u8> {
        format!(
            "{}\0{}\0{}\0core-tx",
            self.agent_id, self.device_id, self.trusted_origin
        )
        .into_bytes()
    }

    fn index_hkdf_info(&self) -> Vec<u8> {
        format!(
            "{}\0{}\0{}",
            self.agent_id, self.device_id, self.trusted_origin
        )
        .into_bytes()
    }

    fn group_hkdf_info(&self, canon_grp: &str) -> Vec<u8> {
        format!(
            "{}\0{}\0{}\0{canon_grp}",
            self.agent_id, self.device_id, self.trusted_origin
        )
        .into_bytes()
    }

    fn derive_subkey(
        &self,
        salt: &[u8],
        info: &[u8],
    ) -> Result<Zeroizing<[u8; 32]>, MlsStateError> {
        derive_external_store_subkey(&self.external_store_key, salt, info)
            .map_err(|e| MlsStateError::new(ErrorCode::InternalError, e.to_string()))
    }

    /// Reclaim the temporary files that a killed `hgy` left (refusing symlinks) and report
    /// any existing `.foreign-*` files on stderr without ever deleting `.foreign-*` files.
    ///
    /// The caller holds `.bba-mls-state.lock`, under which every file here is written except the
    /// remembered keys, which have a lock of their own. While another command has that lock, a
    /// temporary file of theirs can belong to its save, so it stays for the next sweep.
    pub fn sweep_orphans_and_report_foreign(&self) -> Result<(), MlsStateError> {
        if !self.verify_existing_device_dir()? {
            return Ok(());
        }
        let entries = std::fs::read_dir(&self.device_dir).map_err(|e| {
            MlsStateError::new(
                ErrorCode::InternalError,
                format!("read_dir {}: {e}", self.device_dir.display()),
            )
        })?;
        let mut swept_any = false;
        let mut remembered_keys_lock = None;
        let mut foreign_count = 0usize;
        let mut foreign_bytes = 0u64;
        for entry in entries {
            let entry = match entry {
                Ok(e) => e,
                Err(_) => continue,
            };
            let path = entry.path();
            let Some(name) = entry.file_name().to_str().map(str::to_string) else {
                continue;
            };
            let Ok(meta) = std::fs::symlink_metadata(&path) else {
                continue;
            };
            let of_remembered_keys = remembered_keys::is_temp_name(&name);
            if of_remembered_keys || is_group_store_orphan_tmp_name(&name) {
                if meta.file_type().is_symlink() {
                    return Err(MlsStateError::new(
                        ErrorCode::InvalidInput,
                        format!("refusing symlink orphan temp file {}", path.display()),
                    ));
                }
                if of_remembered_keys && remembered_keys_lock.is_none() {
                    remembered_keys_lock = self.remembered_keys().lock_if_free()?;
                    if remembered_keys_lock.is_none() {
                        continue;
                    }
                }
                if meta.file_type().is_file() && std::fs::remove_file(&path).is_ok() {
                    swept_any = true;
                }
            } else if name.contains(".foreign-") && meta.file_type().is_file() {
                foreign_count += 1;
                foreign_bytes = foreign_bytes.saturating_add(meta.len());
            }
        }
        if swept_any {
            sync_parent_dir(&self.device_dir)?;
        }
        if foreign_count > 0 {
            crate::cli_eprintln!(
                "hgy mls: warning: {foreign_count} quarantined foreign MLS state file(s) ({foreign_bytes} bytes) remain under {}; inspect or remove them once backups are no longer needed",
                self.device_dir.display()
            );
        }
        Ok(())
    }

    /// Quarantine every regular non-symlink `.enc` file under `<dev_id>/` whose 24-byte binary
    /// header matches one of the external group store magics and carries a different `key_fp`.
    fn quarantine_wrong_key_files(&self, now_ms: u64) -> Result<(usize, u64), MlsStateError> {
        if !self.verify_existing_device_dir()? {
            return Ok((0, 0));
        }
        let entries = std::fs::read_dir(&self.device_dir).map_err(|e| {
            MlsStateError::new(
                ErrorCode::InternalError,
                format!("read_dir {}: {e}", self.device_dir.display()),
            )
        })?;
        let mut quarantined_count = 0usize;
        let mut quarantined_bytes = 0u64;
        for entry in entries {
            let Ok(entry) = entry else {
                continue;
            };
            let path = entry.path();
            let Some(name) = entry.file_name().to_str().map(str::to_string) else {
                continue;
            };
            if !name.ends_with(".enc") {
                continue;
            }
            let Ok(meta) = std::fs::symlink_metadata(&path) else {
                continue;
            };
            if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                continue;
            }
            let mut open_opts = OpenOptions::new();
            open_opts.read(true);
            #[cfg(unix)]
            apply_safe_secret_open_flags(&mut open_opts);
            let Ok(mut f) = open_opts.open(&path) else {
                continue;
            };
            let mut hdr = [0u8; 24];
            if f.read_exact(&mut hdr).is_err() {
                continue;
            }
            if !is_known_group_store_magic(&hdr)
                || constant_time_eq_bytes(&hdr[8..24], &self.key_fp)
            {
                continue;
            }
            let mut target_name = format!("{name}.foreign-{now_ms}");
            let mut target_path = self.device_dir.join(&target_name);
            if target_path.exists() {
                let tag = random_hex_16()?;
                target_name = format!("{name}.foreign-{now_ms}-{tag}");
                target_path = self.device_dir.join(&target_name);
            }
            std::fs::rename(&path, &target_path).map_err(|e| {
                MlsStateError::new(
                    ErrorCode::InternalError,
                    format!(
                        "quarantine wrong-key file {} -> {}: {e}",
                        path.display(),
                        target_path.display()
                    ),
                )
            })?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt as _;
                let _ =
                    std::fs::set_permissions(&target_path, std::fs::Permissions::from_mode(0o600));
            }
            quarantined_count += 1;
            quarantined_bytes = quarantined_bytes.saturating_add(meta.len());
        }
        if quarantined_count > 0 {
            sync_parent_dir(&self.device_dir)?;
        }
        Ok((quarantined_count, quarantined_bytes))
    }

    fn read_index_file_raw(
        &self,
    ) -> Result<Option<ContainerOpenOutcome<ChannelGroupIndexFileV1>>, MlsStateError> {
        let path = self.index_path();
        let Some(raw) =
            read_bounded_secret_file(&path, MAX_GROUP_INDEX_FILE_BYTES, "mls group index")?
        else {
            return Ok(None);
        };
        let info = self.index_hkdf_info();
        let subkey = self.derive_subkey(HKDF_SALT_GROUP_INDEX_V1, &info)?;
        let aad = build_scoped_aad(AAD_PREFIX_GROUP_INDEX, &self.device_id, &self.key_fp);
        let outcome = open_binary_container::<ChannelGroupIndexFileV1>(
            &raw,
            MAGIC_GROUP_INDEX_V1,
            &self.key_fp,
            &subkey,
            &aad,
            &path,
            "mls group index",
        )?;
        if let ContainerOpenOutcome::Ok(ref idx) = outcome {
            if idx.schema_version != EXTERNAL_GROUP_STORE_SCHEMA_VERSION {
                return Err(MlsStateError::new(
                    ErrorCode::InvalidInput,
                    format!(
                        "unsupported mls group index schema_version {} at {} (expected {EXTERNAL_GROUP_STORE_SCHEMA_VERSION})",
                        idx.schema_version,
                        path.display()
                    ),
                ));
            }
            if idx.agent_id != self.agent_id
                || idx.device_id != self.device_id
                || idx.trusted_origin != self.trusted_origin
            {
                return Err(MlsStateError::new(
                    ErrorCode::InvalidInput,
                    format!(
                        "mls group index {} identity mismatch (expected agent {} device {} on {})",
                        path.display(),
                        self.agent_id,
                        self.device_id,
                        self.trusted_origin
                    ),
                ));
            }
        }
        Ok(Some(outcome))
    }

    /// Atomically write `index.enc` (`BBAGIX01`, `<= 16 MiB`).
    pub fn write_index_file(&self, index: &ChannelGroupIndexFileV1) -> Result<(), MlsStateError> {
        self.ensure_device_dirs()?;
        let info = self.index_hkdf_info();
        let subkey = self.derive_subkey(HKDF_SALT_GROUP_INDEX_V1, &info)?;
        let aad = build_scoped_aad(AAD_PREFIX_GROUP_INDEX, &self.device_id, &self.key_fp);
        let sealed = seal_binary_container(
            MAGIC_GROUP_INDEX_V1,
            &self.key_fp,
            &subkey,
            &aad,
            MAX_GROUP_INDEX_FILE_BYTES,
            index,
            "mls group index",
            "; remove unused local group state to free space",
        )?;
        let target = self.index_path();
        atomic_write_secret_file(&target, "gix", &sealed, "mls group index")
    }

    /// Read-only active-group collection for in-place `hgy device recover` rotation without
    /// modifying `<old_device_id>/`.
    ///
    /// - Validates any staged `core-tx.enc` read-only if present (refusing key mismatches or
    ///   rolled-back `mls-state.enc`).
    /// - When `index.enc` exists, strictly enforces `key_fp`, identity, and monotonic
    ///   `index.group_index_generation >= old_state.group_index_generation` (never silently
    ///   dropping active groups on corrupt/wrong-key/rolled-back indexes), scans any unindexed
    ///   `<grp>.enc` files read-only, AND reconciles every non-forgetting indexed group against
    ///   its on-disk `<grp>.enc` + `.secrets.enc` read-only so a crash after `<grp>.enc` rename
    ///   and before `index.enc` rename neither carries a newly-deactivated/removed group nor
    ///   omits a newly-reactivated one.
    /// - When `index.enc` is missing, rebuilds the active group list read-only from verified
    ///   matching-`key_fp` `<grp>.enc` files (preserving active groups and excluding inactive
    ///   ones).
    /// - When `<old_device_id>/` itself is missing while `old_state.group_index_generation > 0`,
    ///   fails closed rather than silently carrying zero groups.
    pub(crate) fn collect_active_groups_for_rotation(
        &self,
        old_state: &LocalMlsStateV2,
    ) -> Result<BTreeSet<String>, MlsStateError> {
        let dir_exists = self.verify_existing_device_dir()?;
        if !dir_exists {
            if old_state.group_index_generation > 0 {
                return Err(MlsStateError::new(
                    ErrorCode::InvalidInput,
                    format!(
                        "missing local MLS device group directory {} for established mls-state.enc (group_index_generation={}); refusing to rotate with zero carried groups",
                        self.device_dir.display(),
                        old_state.group_index_generation
                    ),
                ));
            }
            return Ok(BTreeSet::new());
        }
        // Validate any pending `core-tx.enc` read-only without mutating `<old_device_id>/`.
        match self.read_core_tx_file_raw()? {
            None => {}
            Some(ContainerOpenOutcome::WrongKeyFingerprint) => {
                if old_state.group_index_generation > 0 {
                    return Err(MlsStateError::new(
                        ErrorCode::InvalidInput,
                        format!(
                            "mls core transaction {} key fingerprint mismatch against replaced mls-state.enc (group_index_generation={}); refusing to rotate with unreadable pending transaction",
                            self.core_tx_path().display(),
                            old_state.group_index_generation
                        ),
                    ));
                }
            }
            Some(ContainerOpenOutcome::Ok(tx)) => {
                if tx.next_state.schema_version != MLS_STATE_SCHEMA_VERSION
                    || tx.next_state.agent_id != self.agent_id
                    || tx.next_state.device_id != self.device_id
                    || tx.next_state.trusted_origin != self.trusted_origin
                    || !constant_time_eq_bytes(
                        &tx.next_state.external_store_key,
                        &old_state.external_store_key,
                    )
                    || tx.target_state_generation != tx.base_state_generation.saturating_add(1)
                    || tx.next_state.generation != tx.target_state_generation
                    || tx.next_state.group_index_generation != tx.target_group_index_generation
                {
                    return Err(MlsStateError::new(
                        ErrorCode::InvalidInput,
                        format!(
                            "corrupt or inconsistent mls core transaction metadata at {} during device recovery rotation",
                            self.core_tx_path().display()
                        ),
                    ));
                }
                if old_state.generation < tx.base_state_generation
                    || (old_state.generation < tx.target_state_generation
                        && old_state.group_index_generation != tx.base_group_index_generation)
                {
                    return Err(MlsStateError::new(
                        ErrorCode::InvalidInput,
                        format!(
                            "detected local MLS state rollback during device recovery rotation: {} (generation={}, group_index_generation={}) does not match staged transaction {} (base_generation={}, base_group_index_generation={})",
                            self.mls_state_path.display(),
                            old_state.generation,
                            old_state.group_index_generation,
                            self.core_tx_path().display(),
                            tx.base_state_generation,
                            tx.base_group_index_generation,
                        ),
                    ));
                }
            }
        }
        let mut idx = match self.read_index_file_raw()? {
            Some(ContainerOpenOutcome::Ok(mut idx)) => {
                if idx.group_index_generation < old_state.group_index_generation {
                    return Err(MlsStateError::new(
                        ErrorCode::InvalidInput,
                        format!(
                            "detected local MLS index rollback during device recovery rotation: {} (group_index_generation={}) is behind {} (group_index_generation={}); refusing to rotate with stale group list",
                            self.index_path().display(),
                            idx.group_index_generation,
                            self.mls_state_path.display(),
                            old_state.group_index_generation
                        ),
                    ));
                }
                let indexed_keys: Vec<String> = idx.groups.keys().cloned().collect();
                let _ = self.reconcile_orphan_group_files_inner(&mut idx, true)?;
                // Reconcile every non-forgetting indexed group read-only against its on-disk
                // `<grp>.enc` (+ `.secrets.enc`) so a crash right after `<grp>.enc` rename and
                // before `index.enc` rename reflects the authoritative on-disk `is_active` state.
                for canon_grp in indexed_keys {
                    let Some(entry) = idx.groups.get_mut(&canon_grp) else {
                        continue;
                    };
                    if entry.forgetting {
                        continue;
                    }
                    let group_file = match self.read_group_state_file_raw(&canon_grp)? {
                        None => {
                            return Err(MlsStateError::new(
                                ErrorCode::InvalidInput,
                                format!(
                                    "missing local MLS group state file {} for indexed group {canon_grp} during device recovery rotation",
                                    self.device_dir.join(format!("{canon_grp}.enc")).display()
                                ),
                            ));
                        }
                        Some(ContainerOpenOutcome::WrongKeyFingerprint) => {
                            return Err(MlsStateError::new(
                                ErrorCode::InvalidInput,
                                format!(
                                    "mls group state {} key fingerprint mismatch against mls-state.enc during device recovery rotation",
                                    self.device_dir.join(format!("{canon_grp}.enc")).display()
                                ),
                            ));
                        }
                        Some(ContainerOpenOutcome::Ok(g)) => g,
                    };
                    if group_file.group.group_id != entry.group_id {
                        return Err(MlsStateError::new(
                            ErrorCode::InvalidInput,
                            format!(
                                "mls group state {} MLS group_id does not match index.enc entry for {canon_grp} during device recovery rotation",
                                self.device_dir.join(format!("{canon_grp}.enc")).display()
                            ),
                        ));
                    }
                    let (effective_ratchet_gen, _overlay, _updated_at_ms) =
                        self.inspect_secrets_overlay(&canon_grp, &group_file, false)?;
                    let disk_ver = (
                        group_file.mls_epoch,
                        group_file.state_generation,
                        effective_ratchet_gen,
                    );
                    let idx_ver = (
                        entry.mls_epoch,
                        entry.state_generation,
                        entry.ratchet_generation,
                    );
                    if disk_ver < idx_ver {
                        return Err(MlsStateError::new(
                            ErrorCode::InvalidInput,
                            format!(
                                "detected local MLS group rollback for {canon_grp} during device recovery rotation: on-disk state (epoch {}, state_gen {}, ratchet_gen {}) is behind index.enc (epoch {}, state_gen {}, ratchet_gen {})",
                                disk_ver.0, disk_ver.1, disk_ver.2, idx_ver.0, idx_ver.1, idx_ver.2
                            ),
                        ));
                    }
                    if disk_ver > idx_ver || group_file.is_active != entry.is_active {
                        entry.is_active = group_file.is_active;
                    }
                }
                idx
            }
            Some(ContainerOpenOutcome::WrongKeyFingerprint) => {
                if old_state.group_index_generation == 0 {
                    return Ok(BTreeSet::new());
                }
                return Err(MlsStateError::new(
                    ErrorCode::InvalidInput,
                    format!(
                        "mls group index {} key fingerprint mismatch against replaced mls-state.enc (group_index_generation={}); refusing to rotate with unreadable prior group list",
                        self.index_path().display(),
                        old_state.group_index_generation
                    ),
                ));
            }
            None => {
                let mut rebuilt = ChannelGroupIndexFileV1::empty(
                    &self.agent_id,
                    &self.device_id,
                    &self.trusted_origin,
                );
                let recovered = self.reconcile_orphan_group_files_inner(&mut rebuilt, true)?;
                if old_state.group_index_generation > 0 {
                    crate::cli_eprintln!(
                        "hgy mls: warning: {} was missing during device recovery rotation; reconstructed {recovered} group(s) read-only from {}",
                        self.index_path().display(),
                        self.device_dir.display()
                    );
                }
                rebuilt
            }
        };
        let active: BTreeSet<String> = idx
            .groups
            .iter()
            .filter(|(_, entry)| entry.is_active && !entry.forgetting)
            .map(|(chn, _)| chn.clone())
            .collect();
        idx.groups.clear();
        Ok(active)
    }

    fn write_core_tx_file(&self, tx: &CoreStateTxFileV1) -> Result<(), MlsStateError> {
        self.ensure_device_dirs()?;
        let info = self.core_tx_hkdf_info();
        let subkey = self.derive_subkey(HKDF_SALT_CORE_TX_V1, &info)?;
        let aad = build_scoped_aad(AAD_PREFIX_CORE_TX, &self.device_id, &self.key_fp);
        let sealed = seal_binary_container(
            MAGIC_CORE_TX_V1,
            &self.key_fp,
            &subkey,
            &aad,
            MAX_CORE_TX_FILE_BYTES,
            tx,
            "mls core transaction",
            "",
        )?;
        let target = self.core_tx_path();
        atomic_write_secret_file(&target, "cor", &sealed, "mls core transaction")
    }

    fn read_core_tx_file_raw(
        &self,
    ) -> Result<Option<ContainerOpenOutcome<CoreStateTxFileV1>>, MlsStateError> {
        let path = self.core_tx_path();
        let Some(raw) =
            read_bounded_secret_file(&path, MAX_CORE_TX_FILE_BYTES, "mls core transaction")?
        else {
            return Ok(None);
        };
        let info = self.core_tx_hkdf_info();
        let subkey = self.derive_subkey(HKDF_SALT_CORE_TX_V1, &info)?;
        let aad = build_scoped_aad(AAD_PREFIX_CORE_TX, &self.device_id, &self.key_fp);
        let outcome = open_binary_container::<CoreStateTxFileV1>(
            &raw,
            MAGIC_CORE_TX_V1,
            &self.key_fp,
            &subkey,
            &aad,
            &path,
            "mls core transaction",
        )?;
        if let ContainerOpenOutcome::Ok(ref tx) = outcome {
            if tx.schema_version != EXTERNAL_GROUP_STORE_SCHEMA_VERSION {
                return Err(MlsStateError::new(
                    ErrorCode::InvalidInput,
                    format!(
                        "unsupported mls core transaction schema_version {} at {} (expected {EXTERNAL_GROUP_STORE_SCHEMA_VERSION})",
                        tx.schema_version,
                        path.display()
                    ),
                ));
            }
            if tx.agent_id != self.agent_id
                || tx.device_id != self.device_id
                || tx.trusted_origin != self.trusted_origin
            {
                return Err(MlsStateError::new(
                    ErrorCode::InvalidInput,
                    format!("mls core transaction {} identity mismatch", path.display()),
                ));
            }
        }
        Ok(Some(outcome))
    }

    fn unlink_core_tx_file(&self) -> Result<bool, MlsStateError> {
        if !self.verify_existing_device_dir()? {
            return Ok(false);
        }
        let path = self.core_tx_path();
        unlink_regular_file_if_exists(&self.device_dir, &path, "mls core transaction")
    }

    /// Finish or roll back an interrupted atomic cross-file core transaction (`core-tx.enc`) under
    /// `.bba-mls-state.lock`.
    ///
    /// - If `mls-state.enc` already committed (`state.generation >= tx.target_state_generation`),
    ///   simply unlinks the stale `core-tx.enc`.
    /// - If `mls-state.enc` is still at `tx.base_state_generation` AND either `index.enc` or any
    ///   touched `<grp>.enc`/`.secrets.enc` already reached its target version on disk, finishes
    ///   the transaction: reconciles `index.enc` forward for any landed group files if needed,
    ///   verifies credential binding of `tx.next_state` against `device_signer`, adopts
    ///   `tx.next_state` (preserving cached decrypted ordinary messages and
    ///   `unfiltered_read_watermarks`), persists `mls-state.enc`, and unlinks `core-tx.enc`.
    /// - If no external file advanced yet (crash strictly after staging `core-tx.enc` and before
    ///   any group/index rename), rolls back cleanly by unlinking `core-tx.enc`.
    /// - If `state.generation < tx.base_state_generation` (rolled-back `mls-state.enc` relative
    ///   to `core-tx.enc`), fails closed without mutating anything on disk.
    pub(crate) fn recover_pending_core_tx(
        &self,
        state: &mut LocalMlsStateV2,
        passphrase: &[u8],
        device_signer: &RootIdentity,
        lock: &MlsStateLock,
    ) -> Result<bool, MlsStateError> {
        if !self.verify_existing_device_dir()? {
            return Ok(false);
        }
        let tx = match self.read_core_tx_file_raw()? {
            None => return Ok(false),
            Some(ContainerOpenOutcome::WrongKeyFingerprint) => {
                if state.group_index_generation == 0 {
                    return Ok(false);
                }
                return Err(MlsStateError::new(
                    ErrorCode::InvalidInput,
                    format!(
                        "mls core transaction {} key fingerprint mismatch against established mls-state.enc (group_index_generation={})",
                        self.core_tx_path().display(),
                        state.group_index_generation
                    ),
                ));
            }
            Some(ContainerOpenOutcome::Ok(tx)) => tx,
        };

        if tx.next_state.schema_version != MLS_STATE_SCHEMA_VERSION
            || tx.next_state.agent_id != self.agent_id
            || tx.next_state.device_id != self.device_id
            || tx.next_state.trusted_origin != self.trusted_origin
            || !constant_time_eq_bytes(&tx.next_state.external_store_key, &state.external_store_key)
            || tx.target_state_generation != tx.base_state_generation.saturating_add(1)
            || tx.next_state.generation != tx.target_state_generation
            || tx.next_state.group_index_generation != tx.target_group_index_generation
        {
            return Err(MlsStateError::new(
                ErrorCode::InvalidInput,
                format!(
                    "corrupt or inconsistent mls core transaction metadata at {}",
                    self.core_tx_path().display()
                ),
            ));
        }

        if state.generation >= tx.target_state_generation {
            let _ = self.unlink_core_tx_file()?;
            return Ok(false);
        }
        if state.generation < tx.base_state_generation
            || state.group_index_generation != tx.base_group_index_generation
        {
            return Err(MlsStateError::new(
                ErrorCode::InvalidInput,
                format!(
                    "detected local MLS state rollback: {} (generation={}, group_index_generation={}) does not match staged transaction {} (base_generation={}, base_group_index_generation={})",
                    self.mls_state_path.display(),
                    state.generation,
                    state.group_index_generation,
                    self.core_tx_path().display(),
                    tx.base_state_generation,
                    tx.base_group_index_generation,
                ),
            ));
        }

        let current_index = match self.read_index_file_raw()? {
            Some(ContainerOpenOutcome::Ok(idx)) => Some(idx),
            Some(ContainerOpenOutcome::WrongKeyFingerprint) => {
                return Err(MlsStateError::new(
                    ErrorCode::InvalidInput,
                    format!(
                        "mls group index {} key fingerprint mismatch during core transaction recovery",
                        self.index_path().display()
                    ),
                ));
            }
            None => None,
        };
        let index_advanced = tx.target_group_index_generation > tx.base_group_index_generation
            && current_index
                .as_ref()
                .is_some_and(|idx| idx.group_index_generation >= tx.target_group_index_generation);

        let mut advanced_entries: BTreeMap<String, ChannelGroupIndexEntry> = BTreeMap::new();
        for (canon_grp, target) in &tx.touched_groups {
            let Some(ContainerOpenOutcome::Ok(group_file)) =
                self.read_group_state_file_raw(canon_grp)?
            else {
                continue;
            };
            let (effective_ratchet_gen, _overlay, updated_at_ms) =
                self.inspect_secrets_overlay(canon_grp, &group_file, false)?;
            let disk_ver = (
                group_file.mls_epoch,
                group_file.state_generation,
                effective_ratchet_gen,
            );
            let target_ver = (
                target.mls_epoch,
                target.state_generation,
                target.ratchet_generation,
            );
            if disk_ver >= target_ver {
                advanced_entries.insert(
                    canon_grp.clone(),
                    ChannelGroupIndexEntry {
                        group_id: group_file.group.group_id.clone(),
                        mls_epoch: group_file.mls_epoch,
                        state_generation: group_file.state_generation,
                        ratchet_generation: effective_ratchet_gen,
                        is_active: group_file.is_active,
                        forgetting: false,
                        updated_at_ms,
                    },
                );
            }
        }

        if !index_advanced && advanced_entries.is_empty() {
            // Crash occurred after staging `core-tx.enc` and BEFORE any external group file or
            // `index.enc` moved on disk: roll back cleanly without adopting unapplied state.
            let _ = self.unlink_core_tx_file()?;
            return Ok(false);
        }

        // Verify cryptographic credential binding of `tx.next_state` BEFORE mutating any file on
        // disk during transaction recovery.
        let _ = tx.next_state.build_client(device_signer)?;

        if !index_advanced && tx.target_group_index_generation > tx.base_group_index_generation {
            let mut idx = current_index.unwrap_or_else(|| {
                ChannelGroupIndexFileV1::empty(
                    &self.agent_id,
                    &self.device_id,
                    &self.trusted_origin,
                )
            });
            for (canon_grp, disk_entry) in advanced_entries {
                let should_update = match idx.groups.get(&canon_grp) {
                    None => true,
                    Some(existing) => {
                        let disk_ver = (
                            disk_entry.mls_epoch,
                            disk_entry.state_generation,
                            disk_entry.ratchet_generation,
                        );
                        let existing_ver = (
                            existing.mls_epoch,
                            existing.state_generation,
                            existing.ratchet_generation,
                        );
                        disk_ver > existing_ver || disk_entry.is_active != existing.is_active
                    }
                };
                if should_update {
                    idx.groups.insert(canon_grp, disk_entry);
                }
            }
            idx.group_index_generation = idx
                .group_index_generation
                .max(tx.target_group_index_generation);
            self.write_index_file(&idx)?;
        }

        // The feed and commitment pins live beside the state, never in it: carry the ones loaded
        // before this recovery across the restored state, so its save never trims a pinned row.
        let feed_cache_pins = std::mem::take(&mut state.feed_cache_pins);
        let commitment_cache_pins = std::mem::take(&mut state.commitment_cache_pins);
        *state = tx.next_state;
        state.feed_cache_pins = feed_cache_pins;
        state.commitment_cache_pins = commitment_cache_pins;
        state.generation = tx.base_state_generation;
        save_mls_state_core_locked_with_globals(
            &self.mls_state_path,
            passphrase,
            state,
            lock,
            self.recovery_globals.as_deref(),
        )?;
        let _ = self.unlink_core_tx_file()?;
        Ok(true)
    }

    fn read_group_state_file_raw(
        &self,
        canon_grp: &str,
    ) -> Result<Option<ContainerOpenOutcome<ChannelGroupStateFileV1>>, MlsStateError> {
        let path = self.device_dir.join(format!("{canon_grp}.enc"));
        let Some(raw) =
            read_bounded_secret_file(&path, MAX_GROUP_STATE_FILE_BYTES, "mls group state")?
        else {
            return Ok(None);
        };
        let info = self.group_hkdf_info(canon_grp);
        let subkey = self.derive_subkey(HKDF_SALT_GROUP_STATE_V1, &info)?;
        let aad = build_scoped_aad(AAD_PREFIX_GROUP_STATE, canon_grp, &self.key_fp);
        let outcome = open_binary_container::<ChannelGroupStateFileV1>(
            &raw,
            MAGIC_GROUP_STATE_V1,
            &self.key_fp,
            &subkey,
            &aad,
            &path,
            "mls group state",
        )?;
        if let ContainerOpenOutcome::Ok(ref g) = outcome {
            if g.schema_version != EXTERNAL_GROUP_STORE_SCHEMA_VERSION {
                return Err(MlsStateError::new(
                    ErrorCode::InvalidInput,
                    format!(
                        "unsupported mls group state schema_version {} at {} (expected {EXTERNAL_GROUP_STORE_SCHEMA_VERSION})",
                        g.schema_version,
                        path.display()
                    ),
                ));
            }
            if g.agent_id != self.agent_id
                || g.device_id != self.device_id
                || g.trusted_origin != self.trusted_origin
                || g.group_id_typed != canon_grp
            {
                return Err(MlsStateError::new(
                    ErrorCode::InvalidInput,
                    format!(
                        "mls group state {} identity or group_id mismatch",
                        path.display()
                    ),
                ));
            }
        }
        Ok(Some(outcome))
    }

    fn write_group_state_file(
        &self,
        canon_grp: &str,
        file: &ChannelGroupStateFileV1,
    ) -> Result<(), MlsStateError> {
        self.ensure_device_dirs()?;
        let info = self.group_hkdf_info(canon_grp);
        let subkey = self.derive_subkey(HKDF_SALT_GROUP_STATE_V1, &info)?;
        let aad = build_scoped_aad(AAD_PREFIX_GROUP_STATE, canon_grp, &self.key_fp);
        let sealed = seal_binary_container(
            MAGIC_GROUP_STATE_V1,
            &self.key_fp,
            &subkey,
            &aad,
            MAX_GROUP_STATE_FILE_BYTES,
            file,
            "mls group state",
            "",
        )?;
        let target = self.device_dir.join(format!("{canon_grp}.enc"));
        atomic_write_secret_file(
            &target,
            &format!("grp-{canon_grp}"),
            &sealed,
            "mls group state",
        )
    }

    fn read_group_secrets_file_raw(
        &self,
        canon_grp: &str,
    ) -> Result<Option<ContainerOpenOutcome<ChannelMessageSecretsFileV1>>, MlsStateError> {
        let path = self.device_dir.join(format!("{canon_grp}.secrets.enc"));
        let Some(raw) =
            read_bounded_secret_file(&path, MAX_GROUP_SECRETS_FILE_BYTES, "mls group secrets")?
        else {
            return Ok(None);
        };
        let info = self.group_hkdf_info(canon_grp);
        let subkey = self.derive_subkey(HKDF_SALT_GROUP_SECRETS_V1, &info)?;
        let aad = build_scoped_aad(AAD_PREFIX_GROUP_SECRETS, canon_grp, &self.key_fp);
        let outcome = open_binary_container::<ChannelMessageSecretsFileV1>(
            &raw,
            MAGIC_GROUP_SECRETS_V1,
            &self.key_fp,
            &subkey,
            &aad,
            &path,
            "mls group secrets",
        )?;
        if let ContainerOpenOutcome::Ok(ref s) = outcome {
            if s.schema_version != EXTERNAL_GROUP_STORE_SCHEMA_VERSION {
                return Err(MlsStateError::new(
                    ErrorCode::InvalidInput,
                    format!(
                        "unsupported mls group secrets schema_version {} at {} (expected {EXTERNAL_GROUP_STORE_SCHEMA_VERSION})",
                        s.schema_version,
                        path.display()
                    ),
                ));
            }
            if s.agent_id != self.agent_id
                || s.device_id != self.device_id
                || s.trusted_origin != self.trusted_origin
                || s.group_id_typed != canon_grp
            {
                return Err(MlsStateError::new(
                    ErrorCode::InvalidInput,
                    format!(
                        "mls group secrets {} identity or group_id mismatch",
                        path.display()
                    ),
                ));
            }
        }
        Ok(Some(outcome))
    }

    fn write_group_secrets_file(
        &self,
        canon_grp: &str,
        file: &ChannelMessageSecretsFileV1,
    ) -> Result<(), MlsStateError> {
        self.ensure_device_dirs()?;
        let info = self.group_hkdf_info(canon_grp);
        let subkey = self.derive_subkey(HKDF_SALT_GROUP_SECRETS_V1, &info)?;
        let aad = build_scoped_aad(AAD_PREFIX_GROUP_SECRETS, canon_grp, &self.key_fp);
        let sealed = seal_binary_container(
            MAGIC_GROUP_SECRETS_V1,
            &self.key_fp,
            &subkey,
            &aad,
            MAX_GROUP_SECRETS_FILE_BYTES,
            file,
            "mls group secrets",
            "",
        )?;
        let target = self.device_dir.join(format!("{canon_grp}.secrets.enc"));
        atomic_write_secret_file(
            &target,
            &format!("msc-{canon_grp}"),
            &sealed,
            "mls group secrets",
        )
    }

    /// Inspect `<canon_grp>.secrets.enc` against `<canon_grp>.enc`:
    /// - `(secrets.epoch, secrets.state_gen) < (group.epoch, group.state_gen)` -> discard stale
    ///   overlay (unlinking it only when `unlink_stale == true`)
    /// - `==` -> return overlay `(key, val)` and `ratchet_generation`
    /// - `>` -> fail closed (`InvalidInput`, rolled-back `<grp>.enc` relative to `.secrets.enc`)
    fn inspect_secrets_overlay(
        &self,
        canon_grp: &str,
        group_file: &ChannelGroupStateFileV1,
        unlink_stale: bool,
    ) -> Result<ResolvedSecretsOverlay, MlsStateError> {
        match self.read_group_secrets_file_raw(canon_grp)? {
            None => Ok((0, None, group_file.updated_at_ms)),
            Some(ContainerOpenOutcome::WrongKeyFingerprint) => Err(MlsStateError::new(
                ErrorCode::InvalidInput,
                format!(
                    "mls group secrets {} key fingerprint mismatch against mls-state.enc",
                    self.device_dir
                        .join(format!("{canon_grp}.secrets.enc"))
                        .display()
                ),
            )),
            Some(ContainerOpenOutcome::Ok(secrets)) => {
                if secrets.mls_group_id != group_file.group.group_id {
                    return Err(MlsStateError::new(
                        ErrorCode::InvalidInput,
                        format!(
                            "mls group secrets {} MLS group_id mismatch against {canon_grp}.enc",
                            self.device_dir
                                .join(format!("{canon_grp}.secrets.enc"))
                                .display()
                        ),
                    ));
                }
                let sec_ver = (secrets.mls_epoch, secrets.state_generation);
                let grp_ver = (group_file.mls_epoch, group_file.state_generation);
                if sec_ver < grp_ver {
                    if unlink_stale {
                        let path = self.device_dir.join(format!("{canon_grp}.secrets.enc"));
                        let _ = unlink_regular_file_if_exists(
                            &self.device_dir,
                            &path,
                            "stale mls group secrets",
                        )?;
                    }
                    Ok((0, None, group_file.updated_at_ms))
                } else if sec_ver == grp_ver {
                    let updated = group_file.updated_at_ms.max(secrets.updated_at_ms);
                    Ok((
                        secrets.ratchet_generation,
                        Some((
                            secrets.message_secrets_key.clone(),
                            secrets.message_secrets_value.clone(),
                        )),
                        updated,
                    ))
                } else {
                    Err(MlsStateError::new(
                        ErrorCode::InvalidInput,
                        format!(
                            "detected local MLS group rollback for {canon_grp}: {canon_grp}.enc (epoch {}, state_gen {}) is behind {canon_grp}.secrets.enc (epoch {}, state_gen {}); refusing to continue to prevent MLS ratchet nonce reuse",
                            group_file.mls_epoch,
                            group_file.state_generation,
                            secrets.mls_epoch,
                            secrets.state_generation,
                        ),
                    ))
                }
            }
        }
    }

    /// Resolve `<canon_grp>.secrets.enc` against `<canon_grp>.enc`, unlinking any stale overlay.
    fn resolve_secrets_overlay(
        &self,
        canon_grp: &str,
        group_file: &ChannelGroupStateFileV1,
    ) -> Result<ResolvedSecretsOverlay, MlsStateError> {
        self.inspect_secrets_overlay(canon_grp, group_file, true)
    }

    /// Scan `<dev_id>/` for valid matching-`key_fp` `<grp_id>.enc` files not already listed in
    /// `index.groups`, reconciling them upward into `index.groups`.
    fn reconcile_orphan_group_files(
        &self,
        index: &mut ChannelGroupIndexFileV1,
    ) -> Result<usize, MlsStateError> {
        self.reconcile_orphan_group_files_inner(index, false)
    }

    fn reconcile_orphan_group_files_inner(
        &self,
        index: &mut ChannelGroupIndexFileV1,
        read_only: bool,
    ) -> Result<usize, MlsStateError> {
        if !self.verify_existing_device_dir()? {
            return Ok(0);
        }
        let entries = std::fs::read_dir(&self.device_dir).map_err(|e| {
            MlsStateError::new(
                ErrorCode::InternalError,
                format!("read_dir {}: {e}", self.device_dir.display()),
            )
        })?;
        let mut orphan_group_names: Vec<String> = Vec::new();
        for entry in entries {
            let Ok(entry) = entry else {
                continue;
            };
            let Some(name) = entry.file_name().to_str().map(str::to_string) else {
                continue;
            };
            if let Some(canon_grp) = parse_group_state_filename(&name)
                && !index.groups.contains_key(&canon_grp)
            {
                orphan_group_names.push(canon_grp);
            }
        }
        orphan_group_names.sort();
        let mut recovered = 0usize;
        for canon_grp in orphan_group_names {
            match self.read_group_state_file_raw(&canon_grp)? {
                Some(ContainerOpenOutcome::Ok(group_file)) => {
                    let (ratchet_generation, _overlay, updated_at_ms) =
                        self.inspect_secrets_overlay(&canon_grp, &group_file, !read_only)?;
                    index.groups.insert(
                        canon_grp,
                        ChannelGroupIndexEntry {
                            group_id: group_file.group.group_id.clone(),
                            mls_epoch: group_file.mls_epoch,
                            state_generation: group_file.state_generation,
                            ratchet_generation,
                            is_active: group_file.is_active,
                            forgetting: false,
                            updated_at_ms,
                        },
                    );
                    recovered += 1;
                }
                Some(ContainerOpenOutcome::WrongKeyFingerprint) => {
                    crate::cli_eprintln!(
                        "hgy mls: warning: skipping unindexed {canon_grp}.enc with mismatched key fingerprint under {}",
                        self.device_dir.display()
                    );
                }
                None => {}
            }
        }
        Ok(recovered)
    }

    /// Finish Phase 2–3 cleanup for any `forgetting == true` entries left behind by a crash during
    /// group deletion. Unlinks in fixed order: `.reset.enc` -> `.pending.enc` -> `.secrets.enc` ->
    /// `<grp>.enc`, then removes from `index` and clears ephemeral caches in `state`.
    fn resume_forgetting_entries(
        &self,
        index: &mut ChannelGroupIndexFileV1,
        state: &mut LocalMlsStateV2,
    ) -> Result<usize, MlsStateError> {
        let forgetting_ids: Vec<String> = index
            .groups
            .iter()
            .filter(|(_, e)| e.forgetting)
            .map(|(k, _)| k.clone())
            .collect();
        if forgetting_ids.is_empty() {
            return Ok(0);
        }
        let dir_exists = self.verify_existing_device_dir()?;
        for grp in &forgetting_ids {
            if dir_exists {
                for (path, label) in [
                    (self.group_announce_path(grp)?, "mls group announcements"),
                    (self.group_name_path(grp)?, "mls group name"),
                    (self.group_log_cache_path(grp)?, "mls group log cache"),
                    (self.group_statements_path(grp)?, "mls group statements"),
                    (self.group_log_outbox_path(grp)?, "mls group log outbox"),
                    (self.group_reset_path(grp)?, "mls group reset"),
                    (self.group_pending_commit_path(grp)?, "mls pending commit"),
                    (self.group_secrets_path(grp)?, "mls group secrets"),
                    (self.group_state_path(grp)?, "mls group state"),
                ] {
                    let _ = unlink_regular_file_if_exists(&self.device_dir, &path, label)?;
                }
            }
            let _ = index.groups.remove(grp);
            let _ = index.inactive_channel_since_ms.remove(grp);
            state.clear_ephemeral_group_caches(grp);
            state.clear_all_group_doc_caches(grp);
        }
        Ok(forgetting_ids.len())
    }

    /// Delete this device's files and caches for a group it has left. The index records the intent
    /// first, so an interrupted deletion finishes when the state is next opened. The caller saves
    /// `state` afterwards.
    pub fn forget_group(
        &self,
        index: &mut ChannelGroupIndexFileV1,
        state: &mut LocalMlsStateV2,
        group_id: &str,
    ) -> Result<(), MlsStateError> {
        self.ensure_not_poisoned()?;
        let canon = canonical_group_id(group_id)?;
        let Some(entry) = index.groups.get_mut(&canon) else {
            // In-place device recovery carries `<grp>.statements.enc` and `<grp>.log-outbox.enc`
            // over before the replacement device rejoins and indexes the group; delete both on
            // confirmed leave even without an index entry so they do not linger into later state
            // bundles.
            self.group_statements().delete(&canon)?;
            self.group_log_outbox().delete(&canon)?;
            self.delete_group_log_cache(&canon)?;
            state.clear_ephemeral_group_caches(&canon);
            state.clear_all_group_doc_caches(&canon);
            return Ok(());
        };
        entry.forgetting = true;
        self.write_next_index_generation(index, state)?;
        let _ = self.resume_forgetting_entries(index, state)?;
        self.write_next_index_generation(index, state)
    }

    fn write_next_index_generation(
        &self,
        index: &mut ChannelGroupIndexFileV1,
        state: &mut LocalMlsStateV2,
    ) -> Result<(), MlsStateError> {
        index.group_index_generation = index
            .group_index_generation
            .max(state.group_index_generation)
            .saturating_add(1);
        self.write_index_file(index)?;
        state.group_index_generation = index.group_index_generation;
        Ok(())
    }

    /// Load, verify, and reconcile `index.enc` against `state.group_index_generation` under
    /// `.bba-mls-state.lock`. Never opens already-indexed `<grp_id>.enc` files (preserving O(1)
    /// lazy session startup).
    pub fn load_or_reconcile_index(
        &self,
        state: &mut LocalMlsStateV2,
        passphrase: &[u8],
        now_ms: u64,
        state_existed: bool,
        lock: &MlsStateLock,
    ) -> Result<ChannelGroupIndexFileV1, MlsStateError> {
        self.sweep_orphans_and_report_foreign()?;
        let dir_exists = self.verify_existing_device_dir()?;
        let index_outcome = if dir_exists {
            self.read_index_file_raw()?
        } else {
            None
        };
        match index_outcome {
            Some(ContainerOpenOutcome::WrongKeyFingerprint) => {
                if state.group_index_generation == 0 {
                    let (q_count, q_bytes) = self.quarantine_wrong_key_files(now_ms)?;
                    if q_count > 0 {
                        crate::cli_eprintln!(
                            "hgy mls: warning: quarantined {q_count} stale foreign-key file(s) ({q_bytes} bytes) under {} to *.foreign-{now_ms} because mls-state.enc was freshly initialized with a new external_store_key",
                            self.device_dir.display()
                        );
                    }
                    Ok(ChannelGroupIndexFileV1::empty(
                        &self.agent_id,
                        &self.device_id,
                        &self.trusted_origin,
                    ))
                } else {
                    Err(MlsStateError::new(
                        ErrorCode::InvalidInput,
                        format!(
                            "mls group index {} key fingerprint mismatch against established mls-state.enc (group_index_generation={}); refusing to discard live MLS group keys",
                            self.index_path().display(),
                            state.group_index_generation
                        ),
                    ))
                }
            }
            Some(ContainerOpenOutcome::Ok(mut index)) => {
                if index.group_index_generation < state.group_index_generation {
                    return Err(MlsStateError::new(
                        ErrorCode::InvalidInput,
                        format!(
                            "detected local MLS state rollback: {} (group_index_generation={}) is behind {} (group_index_generation={}); refusing to continue to prevent MLS ratchet nonce reuse",
                            self.index_path().display(),
                            index.group_index_generation,
                            self.mls_state_path.display(),
                            state.group_index_generation
                        ),
                    ));
                }
                let mut need_persist_index = false;
                let mut need_persist_state = false;
                if index.group_index_generation > state.group_index_generation {
                    state.group_index_generation = index.group_index_generation;
                    need_persist_state = true;
                }
                if self.resume_forgetting_entries(&mut index, state)? > 0 {
                    need_persist_index = true;
                    need_persist_state = true;
                }
                if self.reconcile_orphan_group_files(&mut index)? > 0 {
                    need_persist_index = true;
                    need_persist_state = true;
                }
                if need_persist_index {
                    index.group_index_generation = index
                        .group_index_generation
                        .max(state.group_index_generation)
                        .saturating_add(1);
                    self.write_index_file(&index)?;
                    state.group_index_generation = index.group_index_generation;
                }
                if need_persist_state && state_existed {
                    save_mls_state_locked_with_globals(
                        &self.mls_state_path,
                        passphrase,
                        state,
                        lock,
                        self.recovery_globals.as_deref(),
                    )?;
                }
                Ok(index)
            }
            None => {
                if state.group_index_generation == 0 {
                    if dir_exists {
                        let (q_count, q_bytes) = self.quarantine_wrong_key_files(now_ms)?;
                        if q_count > 0 {
                            crate::cli_eprintln!(
                                "hgy mls: warning: quarantined {q_count} stale foreign-key file(s) ({q_bytes} bytes) under {} to *.foreign-{now_ms}",
                                self.device_dir.display()
                            );
                        }
                    }
                    let mut index = ChannelGroupIndexFileV1::empty(
                        &self.agent_id,
                        &self.device_id,
                        &self.trusted_origin,
                    );
                    if dir_exists && self.reconcile_orphan_group_files(&mut index)? > 0 {
                        index.group_index_generation = 1;
                        self.write_index_file(&index)?;
                        state.group_index_generation = 1;
                        if state_existed {
                            save_mls_state_locked_with_globals(
                                &self.mls_state_path,
                                passphrase,
                                state,
                                lock,
                                self.recovery_globals.as_deref(),
                            )?;
                        }
                    }
                    Ok(index)
                } else {
                    // Missing `index.enc` while `state.group_index_generation > 0`: rebuild by
                    // scanning `<dev_id>/` for all valid matching-`key_fp` `<grp_id>.enc` (and
                    // `.secrets.enc`) files, persist rebuilt `index.enc` FIRST and `mls-state.enc`
                    // SECOND, and warn loudly on stderr.
                    let mut rebuilt = ChannelGroupIndexFileV1::empty(
                        &self.agent_id,
                        &self.device_id,
                        &self.trusted_origin,
                    );
                    let recovered = self.reconcile_orphan_group_files(&mut rebuilt)?;
                    rebuilt.group_index_generation = state.group_index_generation.saturating_add(1);
                    self.write_index_file(&rebuilt)?;
                    state.group_index_generation = rebuilt.group_index_generation;
                    if state_existed {
                        save_mls_state_locked_with_globals(
                            &self.mls_state_path,
                            passphrase,
                            state,
                            lock,
                            self.recovery_globals.as_deref(),
                        )?;
                    }
                    warn_recovery_if_omitted(
                        self.recovery_globals.as_deref(),
                        &self.mls_state_path,
                    );
                    let rejoin_cmd = format_recovery_cmd(
                        self.recovery_globals.as_deref(),
                        &self.mls_state_path,
                        "group join <grp_id>",
                    );
                    crate::cli_eprintln!(
                        "hgy mls: warning: {} was missing; rebuilt device group index from {} recovering {recovered} group(s) (any group whose <grp_id>.enc was also deleted must be rejoined with `{rejoin_cmd}`)",
                        self.index_path().display(),
                        self.device_dir.display()
                    );
                    Ok(rebuilt)
                }
            }
        }
    }

    /// Lazily load one group (`<grp_id>.enc` + optional `<grp_id>.secrets.enc` overlay) into `mls`
    /// on demand, checking monotonic generations against `index.enc` (reconciling AHEAD files
    /// upward and failing closed on BEHIND or missing files).
    ///
    /// Returns `(group, index_was_reconciled_upward)`.
    pub fn load_group_lazy(
        &self,
        index: &mut ChannelGroupIndexFileV1,
        mls: &mut MlsAgentClient,
        channel_id: &str,
    ) -> Result<(Option<MlsGroup>, bool), MlsStateError> {
        let canon = canonical_group_id(channel_id)?;
        let Some(entry) = index.groups.get(&canon).cloned() else {
            return Ok((None, false));
        };
        if entry.forgetting {
            return Ok((None, false));
        }
        if mls.has_loaded_group(&entry.group_id) {
            let grp = mls
                .load_group(&entry.group_id)
                .map_err(|e| MlsStateError::new(ErrorCode::InternalError, e.to_string()))?;
            return Ok((grp, false));
        }
        let files = self.read_group_files(&canon)?;
        self.insert_group_files(index, mls, &canon, &entry, files)
    }

    /// Read and decrypt the files of a group that `index.enc` lists.
    pub(crate) fn read_group_files(&self, canon: &str) -> Result<GroupFiles, MlsStateError> {
        let group_file = match self.read_group_state_file_raw(canon)? {
            None => {
                return Err(MlsStateError::new(
                    ErrorCode::InvalidInput,
                    format!(
                        "missing local MLS group state file {} for indexed group {canon}; refusing to continue to prevent MLS state desync",
                        self.device_dir.join(format!("{canon}.enc")).display()
                    ),
                ));
            }
            Some(ContainerOpenOutcome::WrongKeyFingerprint) => {
                return Err(MlsStateError::new(
                    ErrorCode::InvalidInput,
                    format!(
                        "mls group state {} key fingerprint mismatch against mls-state.enc",
                        self.device_dir.join(format!("{canon}.enc")).display()
                    ),
                ));
            }
            Some(ContainerOpenOutcome::Ok(g)) => g,
        };
        let overlay = self.resolve_secrets_overlay(canon, &group_file)?;
        Ok(GroupFiles {
            group_file,
            overlay,
        })
    }

    /// Validate decrypted [`GroupFiles`] against `entry` (group ID match, rollback check, and
    /// forward-reconciliation metadata) without mutating `index` or `mls`.
    fn validate_group_files_against_entry(
        &self,
        canon: &str,
        entry: &ChannelGroupIndexEntry,
        files: &GroupFiles,
    ) -> Result<Option<ChannelGroupIndexEntry>, MlsStateError> {
        let GroupFiles {
            group_file,
            overlay: (effective_ratchet_gen, _, updated_at_ms),
        } = files;
        if group_file.group.group_id != entry.group_id {
            return Err(MlsStateError::new(
                ErrorCode::InvalidInput,
                format!(
                    "mls group state {} MLS group_id does not match index.enc entry for {canon}",
                    self.device_dir.join(format!("{canon}.enc")).display()
                ),
            ));
        }
        let disk_ver = (
            group_file.mls_epoch,
            group_file.state_generation,
            *effective_ratchet_gen,
        );
        let idx_ver = (
            entry.mls_epoch,
            entry.state_generation,
            entry.ratchet_generation,
        );
        if disk_ver < idx_ver {
            return Err(MlsStateError::new(
                ErrorCode::InvalidInput,
                format!(
                    "detected local MLS group rollback for {canon}: on-disk state (epoch {}, state_gen {}, ratchet_gen {}) is behind index.enc (epoch {}, state_gen {}, ratchet_gen {}); refusing to continue to prevent MLS ratchet nonce reuse",
                    disk_ver.0, disk_ver.1, disk_ver.2, idx_ver.0, idx_ver.1, idx_ver.2
                ),
            ));
        }
        if disk_ver > idx_ver || group_file.is_active != entry.is_active {
            let mut next = entry.clone();
            next.mls_epoch = group_file.mls_epoch;
            next.state_generation = group_file.state_generation;
            next.ratchet_generation = *effective_ratchet_gen;
            next.is_active = group_file.is_active;
            next.updated_at_ms = *updated_at_ms;
            Ok(Some(next))
        } else {
            Ok(None)
        }
    }

    /// Read, decrypt, validate, and deserialize an indexed group inside a blocking worker so
    /// neither file I/O nor ratchet-tree decoding runs on the async runtime.
    pub(crate) fn prepare_group_load_in_worker(
        &self,
        canon: &str,
        entry: &ChannelGroupIndexEntry,
    ) -> Result<PreparedGroupLoad, MlsStateError> {
        let files = self.read_group_files(canon)?;
        let reconciled_entry = self.validate_group_files_against_entry(canon, entry, &files)?;
        let GroupFiles {
            group_file,
            overlay: (_, overlay, _),
        } = files;
        let snap = PersistedMlsGroupSnapshot {
            group_id: group_file.group.group_id.clone(),
            entries: group_file.group.entries.clone(),
        };
        let overlay_ref = overlay.as_ref().map(|(k, v)| (k.as_slice(), v.as_slice()));
        let (provider, group) =
            MlsAgentClient::build_group_provider_and_load(&snap, overlay_ref)
                .map_err(|e| MlsStateError::new(ErrorCode::InvalidInput, e.to_string()))?;
        Ok(PreparedGroupLoad {
            group_id: entry.group_id.clone(),
            provider,
            group,
            reconciled_entry,
        })
    }

    /// Install a [`PreparedGroupLoad`] returned by [`Self::prepare_group_load_in_worker`] into
    /// `index` and `mls` in O(1) without touching disk or re-decoding the ratchet tree.
    pub(crate) fn install_prepared_group_load(
        &self,
        index: &mut ChannelGroupIndexFileV1,
        mls: &mut MlsAgentClient,
        canon: &str,
        loaded: PreparedGroupLoad,
    ) -> Result<(Option<MlsGroup>, bool), MlsStateError> {
        let mut reconciled = false;
        if let Some(next_entry) = loaded.reconciled_entry {
            if let Some(slot) = index.groups.get_mut(canon) {
                *slot = next_entry;
            }
            reconciled = true;
        }
        mls.insert_built_group_provider(loaded.group_id, loaded.provider)
            .map_err(|e| MlsStateError::new(ErrorCode::InvalidInput, e.to_string()))?;
        Ok((loaded.group, reconciled))
    }

    /// Check a group's files against its `entry` in `index.enc`, and take them into memory.
    pub(crate) fn insert_group_files(
        &self,
        index: &mut ChannelGroupIndexFileV1,
        mls: &mut MlsAgentClient,
        canon: &str,
        entry: &ChannelGroupIndexEntry,
        files: GroupFiles,
    ) -> Result<(Option<MlsGroup>, bool), MlsStateError> {
        let reconciled_entry = self.validate_group_files_against_entry(canon, entry, &files)?;
        let mut reconciled = false;
        if let Some(next_entry) = reconciled_entry {
            if let Some(slot) = index.groups.get_mut(canon) {
                *slot = next_entry;
            }
            reconciled = true;
        }
        let GroupFiles {
            group_file,
            overlay: (_, overlay, _),
        } = files;
        let snap = PersistedMlsGroupSnapshot {
            group_id: group_file.group.group_id.clone(),
            entries: group_file.group.entries.clone(),
        };
        let overlay_ref = overlay.as_ref().map(|(k, v)| (k.as_slice(), v.as_slice()));
        mls.insert_group_snapshot(&snap, overlay_ref)
            .map_err(|e| MlsStateError::new(ErrorCode::InvalidInput, e.to_string()))?;
        let grp = mls
            .load_group(&entry.group_id)
            .map_err(|e| MlsStateError::new(ErrorCode::InternalError, e.to_string()))?;
        Ok((grp, reconciled))
    }

    /// Phase 0: Plan all dirty or unindexed loaded group file mutations and export the core
    /// OpenMLS client snapshot in memory BEFORE writing any file on disk, skipping clean loaded
    /// entries before calling `load_group` so saves never deserialize untouched ratchet trees.
    pub fn plan_dirty_group_writes(
        &self,
        index: &ChannelGroupIndexFileV1,
        mls: &MlsAgentClient,
        channel_group_ids: &BTreeMap<String, Vec<u8>>,
        now_ms: u64,
    ) -> Result<PersistPlan, MlsStateError> {
        let mut planned_writes: Vec<PlannedGroupWrite> = Vec::new();
        let loaded_ids: BTreeSet<Vec<u8>> = mls.loaded_group_ids().into_iter().collect();
        if !loaded_ids.is_empty() {
            let dirty_ids: BTreeSet<Vec<u8>> = mls
                .dirty_group_ids()
                .map_err(|e| MlsStateError::new(ErrorCode::InternalError, e.to_string()))?
                .into_iter()
                .collect();
            let mut candidate_groups: Vec<(String, Vec<u8>)> = Vec::new();
            for (chn_id, gid) in channel_group_ids {
                if !loaded_ids.contains(gid) {
                    continue;
                }
                let canon = canonical_group_id(chn_id)?;
                let indexed_same_gid = index.groups.get(&canon).is_some_and(|p| p.group_id == *gid);
                if !dirty_ids.contains(gid) && indexed_same_gid {
                    continue;
                }
                candidate_groups.push((canon, gid.clone()));
            }
            for (canon, gid) in candidate_groups {
                let dirty = mls
                    .group_dirty_state(&gid)
                    .map_err(|e| MlsStateError::new(ErrorCode::InternalError, e.to_string()))?;
                let prev = index.groups.get(&canon).cloned();

                if let Some(ref p) = prev
                    && p.group_id == gid
                    && dirty == Some(MlsStorageDirtyState::Clean)
                {
                    continue;
                }

                if let Some(ref p) = prev
                    && p.group_id == gid
                    && dirty == Some(MlsStorageDirtyState::MessageSecretsOnly)
                    && mls
                        .group_epoch(&gid)
                        .map_err(|e| MlsStateError::new(ErrorCode::InternalError, e.to_string()))?
                        == Some(p.mls_epoch)
                    && let Some((ms_key, ms_val)) = mls
                        .export_group_message_secrets_entry(&gid)
                        .map_err(|e| MlsStateError::new(ErrorCode::InternalError, e.to_string()))?
                {
                    let next_ratchet = p.ratchet_generation.saturating_add(1);
                    let secrets_file = ChannelMessageSecretsFileV1 {
                        schema_version: EXTERNAL_GROUP_STORE_SCHEMA_VERSION,
                        agent_id: self.agent_id.clone(),
                        device_id: self.device_id.clone(),
                        trusted_origin: self.trusted_origin.clone(),
                        group_id_typed: canon.clone(),
                        mls_group_id: gid.clone(),
                        mls_epoch: p.mls_epoch,
                        state_generation: p.state_generation,
                        ratchet_generation: next_ratchet,
                        updated_at_ms: now_ms,
                        message_secrets_key: ms_key,
                        message_secrets_value: ms_val,
                    };
                    planned_writes.push(PlannedGroupWrite::SecretsOverlay {
                        canon,
                        gid,
                        file: secrets_file,
                        next_ratchet,
                    });
                    continue;
                }

                // Full group state rewrite: epoch advance, commit stage/clear/merge, new group
                // join, activity change, or any non-`MessageSecrets` storage key mutation. Export
                // only the raw snapshot here so full ratchet-tree deserialization to derive
                // `(mls_epoch, is_active)` runs inside the blocking worker before any disk write.
                let Some(snap) = mls
                    .export_group_snapshot(&gid)
                    .map_err(|e| MlsStateError::new(ErrorCode::InternalError, e.to_string()))?
                else {
                    continue;
                };
                let next_state_gen = prev
                    .as_ref()
                    .map_or(1, |p| p.state_generation.saturating_add(1));
                planned_writes.push(PlannedGroupWrite::FullGroupRaw {
                    canon,
                    gid,
                    snap,
                    next_state_gen,
                });
            }
        }
        let core_snapshot = mls
            .export_client_core_snapshot()
            .map_err(|e| MlsStateError::new(ErrorCode::InternalError, e.to_string()))?;
        Ok(PersistPlan {
            planned_writes,
            core_snapshot,
        })
    }

    /// Execute Phases 1–5 (burned-spool absorption, `core-tx.enc`, per-group files, `.pending.enc`
    /// unlink, `index.enc`, `mls-state.enc`, commitment pins, and spool cleanup) for a pre-planned
    /// [`PersistPlan`] under `.bba-mls-state.lock`.
    ///
    /// Returns the result alongside every group ID whose Phase-2 file write succeeded so the
    /// caller clears those dirty flags on `MlsAgentClient` even after a partial failure.
    #[allow(
        clippy::too_many_arguments,
        reason = "coordinates crash-safe cross-file write ordering across core-tx.enc, per-group files, index.enc, and mls-state.enc"
    )]
    pub fn commit_planned_writes(
        &self,
        state: &mut LocalMlsStateV2,
        index: &mut ChannelGroupIndexFileV1,
        index_dirty: &mut bool,
        plan: PersistPlan,
        unlink_pending_for: &[String],
        passphrase: &[u8],
        now_ms: u64,
        lock: &MlsStateLock,
    ) -> (Result<(), MlsStateError>, Vec<Vec<u8>>) {
        let mut cleared_dirty_gids: Vec<Vec<u8>> = Vec::new();
        let res = (|| -> Result<(), MlsStateError> {
            self.ensure_not_poisoned()?;
            let PersistPlan {
                planned_writes,
                core_snapshot,
            } = plan;
            // Decode raw full-group snapshots inside the worker BEFORE any disk mutation so
            // ratchet-tree deserialization stays off the async runtime while preserving fail-closed
            // validation prior to Phase 1.
            let mut resolved_writes: Vec<ResolvedGroupWrite> =
                Vec::with_capacity(planned_writes.len());
            for pw in planned_writes {
                match pw {
                    PlannedGroupWrite::SecretsOverlay {
                        canon,
                        gid,
                        file,
                        next_ratchet,
                    } => {
                        resolved_writes.push(ResolvedGroupWrite::SecretsOverlay {
                            canon,
                            gid,
                            file,
                            next_ratchet,
                        });
                    }
                    PlannedGroupWrite::FullGroupRaw {
                        canon,
                        gid,
                        snap,
                        next_state_gen,
                    } => {
                        let Some((live_epoch, live_active)) =
                            MlsAgentClient::inspect_persisted_group_epoch_and_active(&snap)
                                .map_err(|e| {
                                    MlsStateError::new(ErrorCode::InternalError, e.to_string())
                                })?
                        else {
                            continue;
                        };
                        let group_file = ChannelGroupStateFileV1 {
                            schema_version: EXTERNAL_GROUP_STORE_SCHEMA_VERSION,
                            agent_id: self.agent_id.clone(),
                            device_id: self.device_id.clone(),
                            trusted_origin: self.trusted_origin.clone(),
                            group_id_typed: canon.clone(),
                            mls_epoch: live_epoch,
                            state_generation: next_state_gen,
                            is_active: live_active,
                            updated_at_ms: now_ms,
                            group: PersistedMlsGroupState {
                                group_id: snap.group_id.clone(),
                                entries: snap.entries.clone(),
                            },
                        };
                        resolved_writes.push(ResolvedGroupWrite::FullGroup {
                            canon,
                            gid,
                            file: group_file,
                            next_state_gen,
                            live_epoch,
                            live_active,
                        });
                    }
                }
            }
            self.write_latest_pins_if_dirty(state)?;

            // Absorb any lock-independent burned-watch spool entries into `state` (strictly within
            // kept-set limits, never evicting live irreplaceable rows) AND materialize every live
            // ciphertext-only staged burned row (`hgy-inbox-burned*` and `hgy-watch-burned`) for
            // groups about to advance on disk, reading the pre-advance `<grp>.enc` + `<grp>.secrets.enc`
            // files strictly BEFORE `core-tx.enc` staging and Phase 2 key retirement so neither ratchet
            // advancement (>5 generations) nor epoch transitions can ever strand an undelivered burned
            // message. If an advancing group still has an unabsorbed live current-epoch spool entry
            // blocked by kept-set capacity, restore `state` and refuse advancement before touching disk.
            let known_channels: BTreeSet<String> = index
                .groups
                .iter()
                .filter(|(_, e)| !e.forgetting)
                .map(|(chn, _)| chn.clone())
                .collect();
            let spool_exists_pre = std::fs::symlink_metadata(
                super::burned_spool::burned_watch_spool_path(&self.mls_state_path),
            )
            .is_ok();
            let pre_absorb_pending = if spool_exists_pre {
                Some((
                    state.pending_undecrypted_messages.clone(),
                    state.pending_forward_distance_msg_ids.clone(),
                ))
            } else {
                None
            };
            let absorbed_watch_spool = super::burned_spool::absorb_burned_watch_spool_into_state(
                &self.mls_state_path,
                passphrase,
                &self.agent_id,
                &self.device_id,
                &self.trusted_origin,
                state,
                &known_channels,
                now_ms,
            );
            for pw in &resolved_writes {
                let (canon, pw_gid, pw_epoch) = match pw {
                    ResolvedGroupWrite::SecretsOverlay {
                        canon, gid, file, ..
                    } => (canon.as_str(), gid.as_slice(), file.mls_epoch),
                    ResolvedGroupWrite::FullGroup {
                        canon,
                        gid,
                        live_epoch,
                        ..
                    } => (canon.as_str(), gid.as_slice(), *live_epoch),
                };
                let pre_group_file = match self.read_group_state_file_raw(canon) {
                    Ok(Some(ContainerOpenOutcome::Ok(gf))) => Some(gf),
                    _ => None,
                };
                let (check_gid, check_epoch) = match pre_group_file.as_ref() {
                    Some(gf) => (gf.group.group_id.as_slice(), gf.mls_epoch),
                    None => (pw_gid, pw_epoch),
                };
                if absorbed_watch_spool.has_overflow_for_group_epoch(canon, check_gid, check_epoch)
                {
                    if let Some((prev_pending, prev_fd)) = pre_absorb_pending {
                        state.pending_undecrypted_messages = prev_pending;
                        state.pending_forward_distance_msg_ids = prev_fd;
                    }
                    return Err(super::burned_spool::no_room_for_waiting_messages(
                        canon,
                        &self.mls_state_path,
                        self.recovery_globals.as_deref(),
                    ));
                }
                if !super::burned_spool::has_ciphertext_only_staged_burned_for_channel(
                    state, canon, now_ms,
                ) {
                    continue;
                }
                let Some(group_file) = pre_group_file else {
                    continue;
                };
                let Ok((_, overlay, _)) = self.resolve_secrets_overlay(canon, &group_file) else {
                    continue;
                };
                let snap = PersistedMlsGroupSnapshot {
                    group_id: group_file.group.group_id.clone(),
                    entries: group_file.group.entries.clone(),
                };
                let overlay_ref = overlay.as_ref().map(|(k, v)| (k.as_slice(), v.as_slice()));
                let _ = super::burned_spool::materialize_staged_burned_rows_from_snapshot(
                    state,
                    canon,
                    group_file.mls_epoch,
                    &snap,
                    overlay_ref,
                    now_ms,
                );
            }

            state.apply_core_snapshot(&core_snapshot);
            let index_will_advance = *index_dirty || !resolved_writes.is_empty();
            let target_idx_gen = if index_will_advance {
                index
                    .group_index_generation
                    .max(state.group_index_generation)
                    .saturating_add(1)
            } else {
                state.group_index_generation
            };

            // Phase 1: Stage recoverable sealed `core-tx.enc` BEFORE advancing any `.secrets.enc`,
            // `<grp>.enc`, or `index.enc` so an interruption before `mls-state.enc` commits can finish
            // atomically on reopen without losing cached decrypted plaintexts or watermarks.
            if index_will_advance {
                let _ = trim_state_for_core_budget(state)?;
                let base_state_gen = state.generation;
                let target_state_gen = base_state_gen.saturating_add(1);
                let mut touched_groups: BTreeMap<String, CoreTxGroupTarget> = BTreeMap::new();
                for pw in &resolved_writes {
                    match pw {
                        ResolvedGroupWrite::SecretsOverlay {
                            canon,
                            file,
                            next_ratchet,
                            ..
                        } => {
                            touched_groups.insert(
                                canon.clone(),
                                CoreTxGroupTarget {
                                    mls_epoch: file.mls_epoch,
                                    state_generation: file.state_generation,
                                    ratchet_generation: *next_ratchet,
                                },
                            );
                        }
                        ResolvedGroupWrite::FullGroup {
                            canon,
                            next_state_gen,
                            live_epoch,
                            ..
                        } => {
                            touched_groups.insert(
                                canon.clone(),
                                CoreTxGroupTarget {
                                    mls_epoch: *live_epoch,
                                    state_generation: *next_state_gen,
                                    ratchet_generation: 0,
                                },
                            );
                        }
                    }
                }
                let mut staged_next_state = state.clone();
                staged_next_state.generation = target_state_gen;
                staged_next_state.group_index_generation = target_idx_gen;
                let tx = CoreStateTxFileV1 {
                    schema_version: EXTERNAL_GROUP_STORE_SCHEMA_VERSION,
                    agent_id: self.agent_id.clone(),
                    device_id: self.device_id.clone(),
                    trusted_origin: self.trusted_origin.clone(),
                    base_state_generation: base_state_gen,
                    target_state_generation: target_state_gen,
                    base_group_index_generation: state.group_index_generation,
                    target_group_index_generation: target_idx_gen,
                    touched_groups,
                    next_state: staged_next_state,
                };
                // Poison this session BEFORE writing `core-tx.enc` so any failure across Phases 1–5
                // (including a failed directory `fsync` after rename) forbids every subsequent write
                // attempt in the same process until a clean reopen recovers `core-tx.enc`.
                self.core_tx_poisoned.store(true, Ordering::Release);
                self.write_core_tx_file(&tx)?;
            }

            // Phase 2: Write planned `.secrets.enc` / `<grp>.enc` files and update in-memory `index`.
            for pw in resolved_writes {
                match pw {
                    ResolvedGroupWrite::SecretsOverlay {
                        canon,
                        gid,
                        file,
                        next_ratchet,
                    } => {
                        self.write_group_secrets_file(&canon, &file)?;
                        if let Some(slot) = index.groups.get_mut(&canon) {
                            slot.ratchet_generation = next_ratchet;
                            slot.updated_at_ms = now_ms;
                        }
                        *index_dirty = true;
                        cleared_dirty_gids.push(gid);
                    }
                    ResolvedGroupWrite::FullGroup {
                        canon,
                        gid,
                        file,
                        next_state_gen,
                        live_epoch,
                        live_active,
                    } => {
                        self.write_group_state_file(&canon, &file)?;
                        // Unlink any stale `.secrets.enc` AFTER `<grp>.enc` atomically advances.
                        let secrets_path = self.device_dir.join(format!("{canon}.secrets.enc"));
                        let _ = unlink_regular_file_if_exists(
                            &self.device_dir,
                            &secrets_path,
                            "stale mls group secrets",
                        )?;
                        index.groups.insert(
                            canon,
                            ChannelGroupIndexEntry {
                                group_id: gid.clone(),
                                mls_epoch: live_epoch,
                                state_generation: next_state_gen,
                                ratchet_generation: 0,
                                is_active: live_active,
                                forgetting: false,
                                updated_at_ms: now_ms,
                            },
                        );
                        *index_dirty = true;
                        cleared_dirty_gids.push(gid);
                    }
                }
            }

            // Phase 3: Unlink completed `.pending.enc` files AFTER `<grp>.enc` advanced and BEFORE
            // index/state.
            for chn_id in unlink_pending_for {
                self.unlink_pending_commit_inner(chn_id)?;
            }

            // Phase 4: Persist `index.enc` BEFORE `mls-state.enc`.
            let prev_state_idx_gen = state.group_index_generation;
            if *index_dirty {
                index.group_index_generation = target_idx_gen;
                self.write_index_file(index)?;
                state.group_index_generation = target_idx_gen;
                *index_dirty = false;
            }

            // Phase 5: Persist `mls-state.enc` LAST, then unlink the now-committed `core-tx.enc` and
            // clear the session-poison latch ONLY after both succeed. Revert in-memory
            // `state.group_index_generation` on failure so in-memory metadata never drifts ahead of
            // durable `mls-state.enc`.
            if let Err(err) = save_mls_state_core_locked_with_globals(
                &self.mls_state_path,
                passphrase,
                state,
                lock,
                self.recovery_globals.as_deref(),
            ) {
                state.group_index_generation = prev_state_idx_gen;
                return Err(err);
            }
            if index_will_advance {
                let _ = self.unlink_core_tx_file()?;
                self.core_tx_poisoned.store(false, Ordering::Release);
            }
            if state.commitment_cache_pins.dirty {
                self.write_commitment_pins(&state.commitment_cache_pins)?;
                state.commitment_cache_pins.dirty = false;
            }
            if !absorbed_watch_spool.is_empty() {
                super::burned_spool::remove_burned_watch_spool_entries_both(
                    &self.mls_state_path,
                    passphrase,
                    &self.agent_id,
                    &self.device_id,
                    &self.trusted_origin,
                    &absorbed_watch_spool.watch_event_ids,
                    &absorbed_watch_spool.filtered_event_ids,
                    now_ms,
                    None,
                );
            }
            Ok(())
        })();
        (res, cleared_dirty_gids)
    }

    /// Persist dirty loaded groups (using the `<grp>.secrets.enc` fast path when strictly
    /// `MessageSecrets` mutated and full `<grp>.enc` + `.secrets.enc` unlink otherwise), unlink
    /// any completed `.pending.enc` files, write `index.enc` BEFORE `mls-state.enc`, and persist
    /// `mls-state.enc` LAST — guarded by a recoverable sealed `<dev_id>/core-tx.enc` transaction
    /// staged BEFORE any external group/index file advances and unlinked AFTER `mls-state.enc`
    /// commits so crashes between `.secrets.enc`/`index.enc` and `mls-state.enc` never lose
    /// cached decrypted ordinary messages or `unfiltered_read_watermarks`.
    #[allow(
        clippy::too_many_arguments,
        reason = "coordinates crash-safe cross-file write ordering across core-tx.enc, per-group files, index.enc, and mls-state.enc"
    )]
    pub fn persist_dirty_groups_and_state(
        &self,
        state: &mut LocalMlsStateV2,
        index: &mut ChannelGroupIndexFileV1,
        index_dirty: &mut bool,
        mls: &MlsAgentClient,
        channel_group_ids: &BTreeMap<String, Vec<u8>>,
        unlink_pending_for: &[String],
        passphrase: &[u8],
        now_ms: u64,
        lock: &MlsStateLock,
    ) -> Result<(), MlsStateError> {
        let plan = self.plan_dirty_group_writes(index, mls, channel_group_ids, now_ms)?;
        let (res, cleared_dirty_gids) = self.commit_planned_writes(
            state,
            index,
            index_dirty,
            plan,
            unlink_pending_for,
            passphrase,
            now_ms,
            lock,
        );
        for gid in cleared_dirty_gids {
            if let Err(err) = mls.clear_group_dirty_keys(&gid)
                && res.is_ok()
            {
                return Err(MlsStateError::new(
                    ErrorCode::InternalError,
                    err.to_string(),
                ));
            }
        }
        res
    }

    /// Evict a finalized group's in-memory OpenMLS provider strictly when `index` already tracks
    /// the same `group_id` and the provider has no unsaved dirty keys. Keeps memory bounded to one
    /// active group across multi-group sync passes without risking loss of dirty or unindexed state.
    pub fn evict_clean_group_if_indexed(
        index: &ChannelGroupIndexFileV1,
        mls: &mut MlsAgentClient,
        channel_group_ids: &BTreeMap<String, Vec<u8>>,
        channel_id: &str,
    ) -> Result<bool, MlsStateError> {
        let canon = canonical_group_id(channel_id)?;
        let Some(gid) = channel_group_ids.get(&canon) else {
            return Ok(false);
        };
        if !index
            .groups
            .get(&canon)
            .is_some_and(|entry| entry.group_id == *gid)
        {
            return Ok(false);
        }
        mls.evict_clean_group_provider(gid)
            .map_err(|e| MlsStateError::new(ErrorCode::InternalError, e.to_string()))
    }

    /// Persist a staged commit replay payload into isolated
    /// `<mls-state>.groups/<dev_id>/<grp_id>.pending.enc` (`BBAPCM01`, `<= 48 MiB`).
    pub fn write_pending_commit(
        &self,
        channel_id: &str,
        pending: &PendingLocalMlsCommit,
        payload: &PendingCommitReplayPayload,
    ) -> Result<(), MlsStateError> {
        self.ensure_not_poisoned()?;
        let canon = canonical_group_id(channel_id)?;
        self.ensure_device_dirs()?;
        let file = ChannelPendingCommitFileV1 {
            schema_version: EXTERNAL_GROUP_STORE_SCHEMA_VERSION,
            agent_id: self.agent_id.clone(),
            device_id: self.device_id.clone(),
            trusted_origin: self.trusted_origin.clone(),
            group_id_typed: canon.clone(),
            expected_epoch: pending.expected_epoch,
            target_epoch: pending.target_epoch,
            commit_sha384: pending.commit_sha384.clone(),
            payload: payload.clone(),
        };
        let info = self.group_hkdf_info(&canon);
        let subkey = self.derive_subkey(HKDF_SALT_GROUP_PENDING_COMMIT_V1, &info)?;
        let aad = build_scoped_aad(AAD_PREFIX_GROUP_PENDING_COMMIT, &canon, &self.key_fp);
        let sealed = seal_binary_container(
            MAGIC_GROUP_PENDING_COMMIT_V1,
            &self.key_fp,
            &subkey,
            &aad,
            MAX_GROUP_PENDING_COMMIT_FILE_BYTES,
            &file,
            "mls pending commit",
            "",
        )?;
        let target = self.device_dir.join(format!("{canon}.pending.enc"));
        atomic_write_secret_file(
            &target,
            &format!("pcm-{canon}"),
            &sealed,
            "mls pending commit",
        )
    }

    /// Read and authenticate `<mls-state>.groups/<dev_id>/<grp_id>.pending.enc`, returning
    /// `Ok(None)` when no pending commit file exists.
    pub fn read_pending_commit(
        &self,
        channel_id: &str,
    ) -> Result<Option<ChannelPendingCommitFileV1>, MlsStateError> {
        let canon = canonical_group_id(channel_id)?;
        if !self.verify_existing_device_dir()? {
            return Ok(None);
        }
        let path = self.device_dir.join(format!("{canon}.pending.enc"));
        let Some(raw) = read_bounded_secret_file(
            &path,
            MAX_GROUP_PENDING_COMMIT_FILE_BYTES,
            "mls pending commit",
        )?
        else {
            return Ok(None);
        };
        let info = self.group_hkdf_info(&canon);
        let subkey = self.derive_subkey(HKDF_SALT_GROUP_PENDING_COMMIT_V1, &info)?;
        let aad = build_scoped_aad(AAD_PREFIX_GROUP_PENDING_COMMIT, &canon, &self.key_fp);
        match open_binary_container::<ChannelPendingCommitFileV1>(
            &raw,
            MAGIC_GROUP_PENDING_COMMIT_V1,
            &self.key_fp,
            &subkey,
            &aad,
            &path,
            "mls pending commit",
        )? {
            ContainerOpenOutcome::WrongKeyFingerprint => Err(MlsStateError::new(
                ErrorCode::InvalidInput,
                format!(
                    "mls pending commit {} key fingerprint mismatch against mls-state.enc",
                    path.display()
                ),
            )),
            ContainerOpenOutcome::Ok(f) => {
                if f.schema_version != EXTERNAL_GROUP_STORE_SCHEMA_VERSION {
                    return Err(MlsStateError::new(
                        ErrorCode::InvalidInput,
                        format!(
                            "unsupported mls pending commit schema_version {} at {}",
                            f.schema_version,
                            path.display()
                        ),
                    ));
                }
                if f.agent_id != self.agent_id
                    || f.device_id != self.device_id
                    || f.trusted_origin != self.trusted_origin
                    || f.group_id_typed != canon
                {
                    return Err(MlsStateError::new(
                        ErrorCode::InvalidInput,
                        format!(
                            "mls pending commit {} identity or group_id mismatch",
                            path.display()
                        ),
                    ));
                }
                Ok(Some(f))
            }
        }
    }

    /// Unlink `<mls-state>.groups/<dev_id>/<grp_id>.pending.enc` (+ dir `fsync`) if present.
    pub fn unlink_pending_commit(&self, channel_id: &str) -> Result<bool, MlsStateError> {
        self.ensure_not_poisoned()?;
        self.unlink_pending_commit_inner(channel_id)
    }

    fn unlink_pending_commit_inner(&self, channel_id: &str) -> Result<bool, MlsStateError> {
        let canon = canonical_group_id(channel_id)?;
        if !self.verify_existing_device_dir()? {
            return Ok(false);
        }
        let path = self.device_dir.join(format!("{canon}.pending.enc"));
        unlink_regular_file_if_exists(&self.device_dir, &path, "mls pending commit")
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RecognizedGroupStoreFile {
    Index,
    CoreTx,
    GroupState(String),
    GroupSecrets(String),
    GroupPendingCommit(String),
    GroupReset(String),
    GroupAnnounce(String),
    GroupName(String),
    GroupLogCache(String),
    GroupStatements(String),
    GroupLogOutbox(String),
    FeedPins,
    CommitmentPins,
    RememberedKeys,
    DmOpenings,
    ForegroundReads,
    BundleClaim,
}

/// Classify strictly recognized encrypted group-store filenames under `<dev_id>/`.
/// Quarantined `*.foreign-*` files, arbitrary user/sentinel files, and temp files return `None`
/// so `--wipe-local` and `hgy bundle pack`/`unpack` never touch anything outside authenticated
/// live store files.
#[must_use]
pub fn classify_recognized_group_store_file(file_name: &str) -> Option<RecognizedGroupStoreFile> {
    if file_name == "index.enc" {
        return Some(RecognizedGroupStoreFile::Index);
    }
    if file_name == "core-tx.enc" {
        return Some(RecognizedGroupStoreFile::CoreTx);
    }
    if file_name == FEED_PINS_FILE_NAME {
        return Some(RecognizedGroupStoreFile::FeedPins);
    }
    if file_name == COMMITMENT_PINS_FILE_NAME {
        return Some(RecognizedGroupStoreFile::CommitmentPins);
    }
    if file_name == REMEMBERED_KEYS_FILE_NAME {
        return Some(RecognizedGroupStoreFile::RememberedKeys);
    }
    if file_name == DM_OPENINGS_FILE_NAME {
        return Some(RecognizedGroupStoreFile::DmOpenings);
    }
    if file_name == FOREGROUND_READS_FILE_NAME {
        return Some(RecognizedGroupStoreFile::ForegroundReads);
    }
    if file_name == BUNDLE_CLAIM_FILE_NAME {
        return Some(RecognizedGroupStoreFile::BundleClaim);
    }
    if let Some(stem) = file_name.strip_suffix(".secrets.enc") {
        if !stem.contains('.') && canonical_group_id(stem).ok().as_deref() == Some(stem) {
            return Some(RecognizedGroupStoreFile::GroupSecrets(stem.to_string()));
        }
        return None;
    }
    if let Some(stem) = file_name.strip_suffix(".pending.enc") {
        if !stem.contains('.') && canonical_group_id(stem).ok().as_deref() == Some(stem) {
            return Some(RecognizedGroupStoreFile::GroupPendingCommit(
                stem.to_string(),
            ));
        }
        return None;
    }
    if let Some(stem) = file_name.strip_suffix(".reset.enc") {
        if !stem.contains('.') && canonical_group_id(stem).ok().as_deref() == Some(stem) {
            return Some(RecognizedGroupStoreFile::GroupReset(stem.to_string()));
        }
        return None;
    }
    if let Some(stem) = file_name.strip_suffix(".announce.enc") {
        if !stem.contains('.') && canonical_group_id(stem).ok().as_deref() == Some(stem) {
            return Some(RecognizedGroupStoreFile::GroupAnnounce(stem.to_string()));
        }
        return None;
    }
    if let Some(stem) = file_name.strip_suffix(".name.enc") {
        if !stem.contains('.') && canonical_group_id(stem).ok().as_deref() == Some(stem) {
            return Some(RecognizedGroupStoreFile::GroupName(stem.to_string()));
        }
        return None;
    }
    if let Some(stem) = file_name.strip_suffix(".log-cache.enc") {
        if !stem.contains('.') && canonical_group_id(stem).ok().as_deref() == Some(stem) {
            return Some(RecognizedGroupStoreFile::GroupLogCache(stem.to_string()));
        }
        return None;
    }
    if let Some(stem) = file_name.strip_suffix(".statements.enc") {
        if !stem.contains('.') && canonical_group_id(stem).ok().as_deref() == Some(stem) {
            return Some(RecognizedGroupStoreFile::GroupStatements(stem.to_string()));
        }
        return None;
    }
    if let Some(stem) = file_name.strip_suffix(".log-outbox.enc") {
        if !stem.contains('.') && canonical_group_id(stem).ok().as_deref() == Some(stem) {
            return Some(RecognizedGroupStoreFile::GroupLogOutbox(stem.to_string()));
        }
        return None;
    }
    parse_group_state_filename(file_name).map(RecognizedGroupStoreFile::GroupState)
}

impl MlsGroupStore {
    /// Validate that an in-memory snapshot of group-store files (collected during `hgy bundle pack`
    /// or unpacked from `HGSTBN01`) is complete, authenticated, and free of rollback against `state`
    /// and `index` across every non-forgetting group entry, matching the exact group ID, epoch,
    /// generation, and required `.secrets.enc` overlay invariants enforced on live group open.
    pub fn validate_bundle_group_files(
        &self,
        state: &LocalMlsStateV2,
        index: &ChannelGroupIndexFileV1,
        group_files: &BTreeMap<String, &[u8]>,
    ) -> Result<(), MlsStateError> {
        let expected_origin_norm = crate::hooks_state::normalize_origin_key(&self.trusted_origin);
        if index.schema_version != EXTERNAL_GROUP_STORE_SCHEMA_VERSION
            || index.agent_id != self.agent_id
            || index.device_id != self.device_id
            || crate::hooks_state::normalize_origin_key(&index.trusted_origin)
                != expected_origin_norm
        {
            return Err(MlsStateError::new(
                ErrorCode::InvalidInput,
                "bundle index.enc identity or schema mismatch",
            )
            .with_hint("bundle_corrupt"));
        }
        if index.group_index_generation < state.group_index_generation {
            return Err(MlsStateError::new(
                ErrorCode::InvalidInput,
                format!(
                    "bundle index.enc (group_index_generation={}) is behind mls-state.enc (group_index_generation={})",
                    index.group_index_generation, state.group_index_generation
                ),
            )
            .with_hint("bundle_corrupt"));
        }

        // Verify cryptographic ownership of every supplied group-store file.
        for (name, raw) in group_files {
            let Some(kind) = classify_recognized_group_store_file(name) else {
                return Err(MlsStateError::new(
                    ErrorCode::InvalidInput,
                    format!("unrecognized bundle group-store file `{name}`"),
                )
                .with_hint("bundle_corrupt"));
            };
            let virtual_path = self.device_dir.join(name);
            if !self.verify_owned_recognized_bytes(raw, &virtual_path, &kind) {
                return Err(MlsStateError::new(
                    ErrorCode::InvalidInput,
                    format!("group-store file `{name}` failed ownership or AEAD verification"),
                )
                .with_hint("bundle_corrupt"));
            }
        }

        // Verify completeness and freshness of every non-forgetting indexed group against its
        // `<grp>.enc` and optional `<grp>.secrets.enc` overlay.
        for (canon_grp, entry) in &index.groups {
            if entry.forgetting {
                continue;
            }
            let grp_name = format!("{canon_grp}.enc");
            let Some(grp_raw) = group_files.get(&grp_name) else {
                return Err(MlsStateError::new(
                    ErrorCode::InvalidInput,
                    format!(
                        "incomplete MLS state snapshot: missing `{grp_name}` required by index.enc for {canon_grp}"
                    ),
                )
                .with_hint("bundle_corrupt"));
            };
            if grp_raw.len() as u64 > MAX_GROUP_STATE_FILE_BYTES {
                return Err(MlsStateError::new(
                    ErrorCode::InvalidInput,
                    format!("group state `{grp_name}` exceeds maximum allowed size"),
                )
                .with_hint("bundle_corrupt"));
            }
            let grp_path = self.device_dir.join(&grp_name);
            let grp_subkey =
                self.derive_subkey(HKDF_SALT_GROUP_STATE_V1, &self.group_hkdf_info(canon_grp))?;
            let grp_aad = build_scoped_aad(AAD_PREFIX_GROUP_STATE, canon_grp, &self.key_fp);
            let group_file = match open_binary_container::<ChannelGroupStateFileV1>(
                grp_raw,
                MAGIC_GROUP_STATE_V1,
                &self.key_fp,
                &grp_subkey,
                &grp_aad,
                &grp_path,
                "mls group state",
            )? {
                ContainerOpenOutcome::Ok(g)
                    if g.schema_version == EXTERNAL_GROUP_STORE_SCHEMA_VERSION
                        && g.agent_id == self.agent_id
                        && g.device_id == self.device_id
                        && crate::hooks_state::normalize_origin_key(&g.trusted_origin)
                            == expected_origin_norm
                        && g.group_id_typed == *canon_grp =>
                {
                    g
                }
                _ => {
                    return Err(MlsStateError::new(
                        ErrorCode::InvalidInput,
                        format!("group state `{grp_name}` failed identity or key verification"),
                    )
                    .with_hint("bundle_corrupt"));
                }
            };
            if group_file.group.group_id != entry.group_id {
                return Err(MlsStateError::new(
                    ErrorCode::InvalidInput,
                    format!(
                        "group state `{grp_name}` MLS group_id does not match index.enc for {canon_grp}"
                    ),
                )
                .with_hint("bundle_corrupt"));
            }

            let sec_name = format!("{canon_grp}.secrets.enc");
            let effective_ratchet_gen = if let Some(sec_raw) = group_files.get(&sec_name) {
                if sec_raw.len() as u64 > MAX_GROUP_SECRETS_FILE_BYTES {
                    return Err(MlsStateError::new(
                        ErrorCode::InvalidInput,
                        format!("group secrets `{sec_name}` exceeds maximum allowed size"),
                    )
                    .with_hint("bundle_corrupt"));
                }
                let sec_path = self.device_dir.join(&sec_name);
                let sec_subkey = self
                    .derive_subkey(HKDF_SALT_GROUP_SECRETS_V1, &self.group_hkdf_info(canon_grp))?;
                let sec_aad = build_scoped_aad(AAD_PREFIX_GROUP_SECRETS, canon_grp, &self.key_fp);
                let secrets = match open_binary_container::<ChannelMessageSecretsFileV1>(
                    sec_raw,
                    MAGIC_GROUP_SECRETS_V1,
                    &self.key_fp,
                    &sec_subkey,
                    &sec_aad,
                    &sec_path,
                    "mls group secrets",
                )? {
                    ContainerOpenOutcome::Ok(s)
                        if s.schema_version == EXTERNAL_GROUP_STORE_SCHEMA_VERSION
                            && s.agent_id == self.agent_id
                            && s.device_id == self.device_id
                            && crate::hooks_state::normalize_origin_key(&s.trusted_origin)
                                == expected_origin_norm
                            && s.group_id_typed == *canon_grp =>
                    {
                        s
                    }
                    _ => {
                        return Err(MlsStateError::new(
                            ErrorCode::InvalidInput,
                            format!(
                                "group secrets `{sec_name}` failed identity or key verification"
                            ),
                        )
                        .with_hint("bundle_corrupt"));
                    }
                };
                if secrets.mls_group_id != group_file.group.group_id {
                    return Err(MlsStateError::new(
                        ErrorCode::InvalidInput,
                        format!("group secrets `{sec_name}` MLS group_id mismatches `{grp_name}`"),
                    )
                    .with_hint("bundle_corrupt"));
                }
                let sec_ver = (secrets.mls_epoch, secrets.state_generation);
                let grp_ver = (group_file.mls_epoch, group_file.state_generation);
                if sec_ver < grp_ver {
                    0
                } else if sec_ver == grp_ver {
                    secrets.ratchet_generation
                } else {
                    return Err(MlsStateError::new(
                        ErrorCode::InvalidInput,
                        format!(
                            "detected MLS group rollback for {canon_grp}: `{grp_name}` (epoch {}, state_gen {}) is behind `{sec_name}` (epoch {}, state_gen {})",
                            grp_ver.0, grp_ver.1, sec_ver.0, sec_ver.1
                        ),
                    )
                    .with_hint("bundle_corrupt"));
                }
            } else {
                0
            };

            let disk_ver = (
                group_file.mls_epoch,
                group_file.state_generation,
                effective_ratchet_gen,
            );
            let idx_ver = (
                entry.mls_epoch,
                entry.state_generation,
                entry.ratchet_generation,
            );
            if disk_ver < idx_ver {
                return Err(MlsStateError::new(
                    ErrorCode::InvalidInput,
                    format!(
                        "incomplete or rolled-back MLS group `{canon_grp}`: snapshot state (epoch {}, state_gen {}, ratchet_gen {}) is behind index.enc (epoch {}, state_gen {}, ratchet_gen {})",
                        disk_ver.0, disk_ver.1, disk_ver.2, idx_ver.0, idx_ver.1, idx_ver.2
                    ),
                )
                .with_hint("bundle_corrupt"));
            }
        }
        Ok(())
    }

    /// Cryptographically verify that raw bytes for a recognized group-store file belong to this
    /// exact `MlsGroupStore` (`key_fp`, AEAD tag under derived subkey + scoped AAD,
    /// `schema_version`, `(agent_id, device_id, normalized trusted_origin)`, and `group_id_typed`).
    pub fn verify_owned_recognized_bytes(
        &self,
        raw: &[u8],
        path: &Path,
        kind: &RecognizedGroupStoreFile,
    ) -> bool {
        let expected_origin_norm = crate::hooks_state::normalize_origin_key(&self.trusted_origin);
        match kind {
            RecognizedGroupStoreFile::GroupName(canon_grp) => {
                if raw.len() as u64 > MAX_GROUP_NAME_FILE_BYTES {
                    return false;
                }
                let Ok(subkey) =
                    self.derive_subkey(HKDF_SALT_GROUP_NAME_V1, &self.group_hkdf_info(canon_grp))
                else {
                    return false;
                };
                let aad = build_scoped_aad(AAD_PREFIX_GROUP_NAME, canon_grp, &self.key_fp);
                // Only the record's identity is read: a record of this store whose later fields
                // this release can't decode is still this store's own, and is wiped with it.
                let Ok(ContainerOpenOutcome::Ok(plain)) = open_binary_container_plaintext(
                    raw,
                    MAGIC_GROUP_NAME_V1,
                    &self.key_fp,
                    &subkey,
                    &aad,
                    path,
                    "mls group name",
                ) else {
                    return false;
                };
                matches!(
                    postcard::take_from_bytes::<GroupStoreRecordIdentity>(&plain),
                    Ok((f, _))
                        if f.schema_version == EXTERNAL_GROUP_STORE_SCHEMA_VERSION
                            && f.agent_id == self.agent_id
                            && f.device_id == self.device_id
                            && crate::hooks_state::normalize_origin_key(&f.trusted_origin)
                                == expected_origin_norm
                            && f.group_id_typed == *canon_grp
                )
            }
            RecognizedGroupStoreFile::GroupLogCache(canon_grp) => {
                if raw.len() as u64 > MAX_GROUP_LOG_CACHE_FILE_BYTES {
                    return false;
                }
                let Ok(subkey) = self.derive_subkey(
                    HKDF_SALT_GROUP_LOG_CACHE_V1,
                    &self.group_hkdf_info(canon_grp),
                ) else {
                    return false;
                };
                let aad = build_scoped_aad(AAD_PREFIX_GROUP_LOG_CACHE, canon_grp, &self.key_fp);
                let Ok(ContainerOpenOutcome::Ok(plain)) = open_binary_container_plaintext(
                    raw,
                    MAGIC_GROUP_LOG_CACHE_V1,
                    &self.key_fp,
                    &subkey,
                    &aad,
                    path,
                    "mls group log cache",
                ) else {
                    return false;
                };
                matches!(
                    postcard::take_from_bytes::<GroupStoreRecordIdentity>(&plain),
                    Ok((f, _))
                        if f.schema_version == EXTERNAL_GROUP_STORE_SCHEMA_VERSION
                            && f.agent_id == self.agent_id
                            && f.device_id == self.device_id
                            && crate::hooks_state::normalize_origin_key(&f.trusted_origin)
                                == expected_origin_norm
                            && f.group_id_typed == *canon_grp
                )
            }
            RecognizedGroupStoreFile::GroupStatements(canon_grp) => {
                if raw.len() as u64 > MAX_GROUP_STATEMENTS_FILE_BYTES {
                    return false;
                }
                let Ok(subkey) = self.derive_subkey(
                    HKDF_SALT_GROUP_STATEMENTS_V1,
                    &self.group_hkdf_info(canon_grp),
                ) else {
                    return false;
                };
                let aad = build_scoped_aad(AAD_PREFIX_GROUP_STATEMENTS, canon_grp, &self.key_fp);
                // Only the record's identity is read: a record of this store whose later fields
                // this release can't decode is still this store's own, and is wiped with it.
                let Ok(ContainerOpenOutcome::Ok(plain)) = open_binary_container_plaintext(
                    raw,
                    MAGIC_GROUP_STATEMENTS_V1,
                    &self.key_fp,
                    &subkey,
                    &aad,
                    path,
                    "mls group statements",
                ) else {
                    return false;
                };
                matches!(
                    postcard::take_from_bytes::<GroupStoreRecordIdentity>(&plain),
                    Ok((f, _))
                        if f.schema_version == EXTERNAL_GROUP_STORE_SCHEMA_VERSION
                            && f.agent_id == self.agent_id
                            && f.device_id == self.device_id
                            && crate::hooks_state::normalize_origin_key(&f.trusted_origin)
                                == expected_origin_norm
                            && f.group_id_typed == *canon_grp
                )
            }
            RecognizedGroupStoreFile::GroupLogOutbox(canon_grp) => {
                if raw.len() as u64 > MAX_GROUP_LOG_OUTBOX_FILE_BYTES {
                    return false;
                }
                let Ok(subkey) = self.derive_subkey(
                    HKDF_SALT_GROUP_LOG_OUTBOX_V1,
                    &self.group_hkdf_info(canon_grp),
                ) else {
                    return false;
                };
                let aad = build_scoped_aad(AAD_PREFIX_GROUP_LOG_OUTBOX, canon_grp, &self.key_fp);
                // Only the record's identity is read: a record of this store whose later fields
                // this release can't decode is still this store's own, and is wiped with it.
                let Ok(ContainerOpenOutcome::Ok(plain)) = open_binary_container_plaintext(
                    raw,
                    MAGIC_GROUP_LOG_OUTBOX_V1,
                    &self.key_fp,
                    &subkey,
                    &aad,
                    path,
                    "mls group log outbox",
                ) else {
                    return false;
                };
                matches!(
                    postcard::take_from_bytes::<GroupStoreRecordIdentity>(&plain),
                    Ok((f, _))
                        if f.schema_version == EXTERNAL_GROUP_STORE_SCHEMA_VERSION
                            && f.agent_id == self.agent_id
                            && f.device_id == self.device_id
                            && crate::hooks_state::normalize_origin_key(&f.trusted_origin)
                                == expected_origin_norm
                            && f.group_id_typed == *canon_grp
                )
            }
            RecognizedGroupStoreFile::GroupAnnounce(canon_grp) => {
                if raw.len() as u64 > MAX_GROUP_ANNOUNCE_FILE_BYTES {
                    return false;
                }
                let Ok(subkey) = self.derive_subkey(
                    HKDF_SALT_GROUP_ANNOUNCE_V1,
                    &self.group_hkdf_info(canon_grp),
                ) else {
                    return false;
                };
                let aad = build_scoped_aad(AAD_PREFIX_GROUP_ANNOUNCE, canon_grp, &self.key_fp);
                matches!(
                    open_binary_container::<GroupAnnouncementVerdictsFileV1>(
                        raw,
                        MAGIC_GROUP_ANNOUNCE_V1,
                        &self.key_fp,
                        &subkey,
                        &aad,
                        path,
                        "mls group announcements",
                    ),
                    Ok(ContainerOpenOutcome::Ok(f))
                        if f.schema_version == EXTERNAL_GROUP_STORE_SCHEMA_VERSION
                            && f.agent_id == self.agent_id
                            && f.device_id == self.device_id
                            && crate::hooks_state::normalize_origin_key(&f.trusted_origin)
                                == expected_origin_norm
                            && f.group_id_typed == *canon_grp
                )
            }
            RecognizedGroupStoreFile::Index => {
                if raw.len() as u64 > MAX_GROUP_INDEX_FILE_BYTES {
                    return false;
                }
                let Ok(subkey) =
                    self.derive_subkey(HKDF_SALT_GROUP_INDEX_V1, &self.index_hkdf_info())
                else {
                    return false;
                };
                let aad = build_scoped_aad(AAD_PREFIX_GROUP_INDEX, &self.device_id, &self.key_fp);
                matches!(
                    open_binary_container::<ChannelGroupIndexFileV1>(
                        raw,
                        MAGIC_GROUP_INDEX_V1,
                        &self.key_fp,
                        &subkey,
                        &aad,
                        path,
                        "mls group index",
                    ),
                    Ok(ContainerOpenOutcome::Ok(idx))
                        if idx.schema_version == EXTERNAL_GROUP_STORE_SCHEMA_VERSION
                            && idx.agent_id == self.agent_id
                            && idx.device_id == self.device_id
                            && crate::hooks_state::normalize_origin_key(&idx.trusted_origin)
                                == expected_origin_norm
                )
            }
            RecognizedGroupStoreFile::FeedPins => {
                if raw.len() as u64 > MAX_FEED_PINS_FILE_BYTES {
                    return false;
                }
                matches!(self.open_feed_pins_raw(raw, path), Ok(Some(_)))
            }
            RecognizedGroupStoreFile::CommitmentPins => {
                if raw.len() as u64 > MAX_COMMITMENT_PINS_FILE_BYTES {
                    return false;
                }
                matches!(self.open_commitment_pins_raw(raw, path), Ok(Some(_)))
            }
            RecognizedGroupStoreFile::RememberedKeys => {
                raw.len() as u64 <= MAX_REMEMBERED_KEYS_FILE_BYTES
                    && matches!(
                        self.remembered_keys().open(raw, path),
                        Ok(StoredKeys::Ours(_))
                    )
            }
            RecognizedGroupStoreFile::DmOpenings => {
                if raw.len() as u64 > MAX_DM_OPENINGS_FILE_BYTES {
                    return false;
                }
                matches!(self.open_dm_openings_raw(raw, path), Ok(Some(_)))
            }
            RecognizedGroupStoreFile::ForegroundReads => {
                if raw.len() as u64 > MAX_FOREGROUND_READS_FILE_BYTES {
                    return false;
                }
                matches!(self.open_foreground_reads_raw(raw, path), Ok(Some(_)))
            }
            RecognizedGroupStoreFile::BundleClaim => {
                if raw.len() as u64 > MAX_BUNDLE_CLAIM_FILE_BYTES {
                    return false;
                }
                self.open_bundle_claim_raw(raw, path).is_ok()
            }
            RecognizedGroupStoreFile::CoreTx => {
                if raw.len() as u64 > MAX_CORE_TX_FILE_BYTES {
                    return false;
                }
                let Ok(subkey) =
                    self.derive_subkey(HKDF_SALT_CORE_TX_V1, &self.core_tx_hkdf_info())
                else {
                    return false;
                };
                let aad = build_scoped_aad(AAD_PREFIX_CORE_TX, &self.device_id, &self.key_fp);
                matches!(
                    open_binary_container::<CoreStateTxFileV1>(
                        raw,
                        MAGIC_CORE_TX_V1,
                        &self.key_fp,
                        &subkey,
                        &aad,
                        path,
                        "mls core transaction",
                    ),
                    Ok(ContainerOpenOutcome::Ok(tx))
                        if tx.schema_version == EXTERNAL_GROUP_STORE_SCHEMA_VERSION
                            && tx.agent_id == self.agent_id
                            && tx.device_id == self.device_id
                            && crate::hooks_state::normalize_origin_key(&tx.trusted_origin)
                                == expected_origin_norm
                )
            }
            RecognizedGroupStoreFile::GroupState(canon_grp) => {
                if raw.len() as u64 > MAX_GROUP_STATE_FILE_BYTES {
                    return false;
                }
                let Ok(subkey) =
                    self.derive_subkey(HKDF_SALT_GROUP_STATE_V1, &self.group_hkdf_info(canon_grp))
                else {
                    return false;
                };
                let aad = build_scoped_aad(AAD_PREFIX_GROUP_STATE, canon_grp, &self.key_fp);
                matches!(
                    open_binary_container::<ChannelGroupStateFileV1>(
                        raw,
                        MAGIC_GROUP_STATE_V1,
                        &self.key_fp,
                        &subkey,
                        &aad,
                        path,
                        "mls group state",
                    ),
                    Ok(ContainerOpenOutcome::Ok(f))
                        if f.schema_version == EXTERNAL_GROUP_STORE_SCHEMA_VERSION
                            && f.agent_id == self.agent_id
                            && f.device_id == self.device_id
                            && crate::hooks_state::normalize_origin_key(&f.trusted_origin)
                                == expected_origin_norm
                            && f.group_id_typed == *canon_grp
                )
            }
            RecognizedGroupStoreFile::GroupSecrets(canon_grp) => {
                if raw.len() as u64 > MAX_GROUP_SECRETS_FILE_BYTES {
                    return false;
                }
                let Ok(subkey) = self
                    .derive_subkey(HKDF_SALT_GROUP_SECRETS_V1, &self.group_hkdf_info(canon_grp))
                else {
                    return false;
                };
                let aad = build_scoped_aad(AAD_PREFIX_GROUP_SECRETS, canon_grp, &self.key_fp);
                matches!(
                    open_binary_container::<ChannelMessageSecretsFileV1>(
                        raw,
                        MAGIC_GROUP_SECRETS_V1,
                        &self.key_fp,
                        &subkey,
                        &aad,
                        path,
                        "mls group secrets",
                    ),
                    Ok(ContainerOpenOutcome::Ok(f))
                        if f.schema_version == EXTERNAL_GROUP_STORE_SCHEMA_VERSION
                            && f.agent_id == self.agent_id
                            && f.device_id == self.device_id
                            && crate::hooks_state::normalize_origin_key(&f.trusted_origin)
                                == expected_origin_norm
                            && f.group_id_typed == *canon_grp
                )
            }
            RecognizedGroupStoreFile::GroupPendingCommit(canon_grp) => {
                if raw.len() as u64 > MAX_GROUP_PENDING_COMMIT_FILE_BYTES {
                    return false;
                }
                let Ok(subkey) = self.derive_subkey(
                    HKDF_SALT_GROUP_PENDING_COMMIT_V1,
                    &self.group_hkdf_info(canon_grp),
                ) else {
                    return false;
                };
                let aad =
                    build_scoped_aad(AAD_PREFIX_GROUP_PENDING_COMMIT, canon_grp, &self.key_fp);
                matches!(
                    open_binary_container::<ChannelPendingCommitFileV1>(
                        raw,
                        MAGIC_GROUP_PENDING_COMMIT_V1,
                        &self.key_fp,
                        &subkey,
                        &aad,
                        path,
                        "mls pending commit",
                    ),
                    Ok(ContainerOpenOutcome::Ok(f))
                        if f.schema_version == EXTERNAL_GROUP_STORE_SCHEMA_VERSION
                            && f.agent_id == self.agent_id
                            && f.device_id == self.device_id
                            && crate::hooks_state::normalize_origin_key(&f.trusted_origin)
                                == expected_origin_norm
                            && f.group_id_typed == *canon_grp
                )
            }
            RecognizedGroupStoreFile::GroupReset(canon_grp) => {
                if raw.len() as u64 > MAX_GROUP_RESET_FILE_BYTES {
                    return false;
                }
                let Ok(subkey) =
                    self.derive_subkey(HKDF_SALT_GROUP_RESET_V1, &self.group_hkdf_info(canon_grp))
                else {
                    return false;
                };
                let aad = build_scoped_aad(AAD_PREFIX_GROUP_RESET, canon_grp, &self.key_fp);
                matches!(
                    open_binary_container::<ChannelMlsResetFileV1>(
                        raw,
                        MAGIC_GROUP_RESET_V1,
                        &self.key_fp,
                        &subkey,
                        &aad,
                        path,
                        "mls group reset",
                    ),
                    Ok(ContainerOpenOutcome::Ok(f))
                        if f.schema_version == EXTERNAL_GROUP_STORE_SCHEMA_VERSION
                            && f.agent_id == self.agent_id
                            && f.device_id == self.device_id
                            && crate::hooks_state::normalize_origin_key(&f.trusted_origin)
                                == expected_origin_norm
                            && f.group_id_typed == *canon_grp
                )
            }
        }
    }

    /// Cryptographically verify that a recognized group-store file under `<dev_id>/` belongs to
    /// this exact `MlsGroupStore` (`key_fp`, AEAD tag under derived subkey + scoped AAD,
    /// `schema_version`, `(agent_id, device_id, normalized trusted_origin)`, and `group_id_typed`).
    pub fn verify_owned_recognized_file(
        &self,
        path: &Path,
        kind: &RecognizedGroupStoreFile,
    ) -> bool {
        let (max_bytes, label) = match kind {
            RecognizedGroupStoreFile::GroupName(_) => (MAX_GROUP_NAME_FILE_BYTES, "mls group name"),
            RecognizedGroupStoreFile::GroupLogCache(_) => {
                (MAX_GROUP_LOG_CACHE_FILE_BYTES, "mls group log cache")
            }
            RecognizedGroupStoreFile::GroupStatements(_) => {
                (MAX_GROUP_STATEMENTS_FILE_BYTES, "mls group statements")
            }
            RecognizedGroupStoreFile::GroupLogOutbox(_) => {
                (MAX_GROUP_LOG_OUTBOX_FILE_BYTES, "mls group log outbox")
            }
            RecognizedGroupStoreFile::GroupAnnounce(_) => {
                (MAX_GROUP_ANNOUNCE_FILE_BYTES, "mls group announcements")
            }
            RecognizedGroupStoreFile::Index => (MAX_GROUP_INDEX_FILE_BYTES, "mls group index"),
            RecognizedGroupStoreFile::FeedPins => (MAX_FEED_PINS_FILE_BYTES, "mls feed pins"),
            RecognizedGroupStoreFile::CommitmentPins => {
                (MAX_COMMITMENT_PINS_FILE_BYTES, "mls commitment pins")
            }
            RecognizedGroupStoreFile::RememberedKeys => {
                (MAX_REMEMBERED_KEYS_FILE_BYTES, "remembered keys")
            }
            RecognizedGroupStoreFile::DmOpenings => (MAX_DM_OPENINGS_FILE_BYTES, "mls dm openings"),
            RecognizedGroupStoreFile::ForegroundReads => {
                (MAX_FOREGROUND_READS_FILE_BYTES, "mls foreground reads")
            }
            RecognizedGroupStoreFile::BundleClaim => {
                (MAX_BUNDLE_CLAIM_FILE_BYTES, "mls bundle claim")
            }
            RecognizedGroupStoreFile::CoreTx => (MAX_CORE_TX_FILE_BYTES, "mls core transaction"),
            RecognizedGroupStoreFile::GroupState(_) => {
                (MAX_GROUP_STATE_FILE_BYTES, "mls group state")
            }
            RecognizedGroupStoreFile::GroupSecrets(_) => {
                (MAX_GROUP_SECRETS_FILE_BYTES, "mls group secrets")
            }
            RecognizedGroupStoreFile::GroupPendingCommit(_) => {
                (MAX_GROUP_PENDING_COMMIT_FILE_BYTES, "mls pending commit")
            }
            RecognizedGroupStoreFile::GroupReset(_) => {
                (MAX_GROUP_RESET_FILE_BYTES, "mls group reset")
            }
        };
        let Ok(Some(raw)) = read_bounded_secret_file(path, max_bytes, label) else {
            return false;
        };
        self.verify_owned_recognized_bytes(&raw, path, kind)
    }
}

/// Preflight and remove ONLY cryptographically verified, recognized group-store files owned by
/// `state` inside `<mls-state>.groups/<canonical_device_id>/` during
/// `hgy account delete --wipe-local` under `.bba-mls-state.lock`.
///
/// Preflights EVERY entry BEFORE unlinking any file:
/// - Preserves all quarantined `*.foreign-*` files, foreign-key `.enc` files, symlinks, and
///   unrecognized/sentinel entries and returns them in `skipped_paths`.
/// - Removes `<dev_id>/` (and the outer `.groups/` root) ONLY if empty after unlinking verified
///   owned files.
///
/// Returns `(removed_group_files, skipped_group_paths)`.
pub(crate) fn remove_owned_device_groups_dir(
    mls_state_path: &Path,
    state: &LocalMlsStateV2,
) -> Result<(Vec<PathBuf>, Vec<PathBuf>), MlsStateError> {
    let store = MlsGroupStore::from_state(mls_state_path, state)?;
    let groups_root = groups_root_dir(mls_state_path);
    match verify_existing_dir_no_symlink(&groups_root, "mls-groups root") {
        Ok(false) => return Ok((Vec::new(), Vec::new())),
        Ok(true) => {}
        Err(e) if e.code == ErrorCode::InvalidInput => {
            return Ok((Vec::new(), vec![groups_root]));
        }
        Err(e) => return Err(e),
    }
    let dev_dir = store.device_dir().to_path_buf();
    match verify_existing_dir_no_symlink(&dev_dir, "mls-groups device") {
        Ok(false) => return Ok((Vec::new(), Vec::new())),
        Ok(true) => {}
        Err(e) if e.code == ErrorCode::InvalidInput => {
            return Ok((Vec::new(), vec![dev_dir]));
        }
        Err(e) => return Err(e),
    }

    // Phase 1: Preflight EVERY entry before unlinking a single file.
    let entries = std::fs::read_dir(&dev_dir).map_err(|e| {
        MlsStateError::new(
            ErrorCode::InternalError,
            format!("read_dir {}: {e}", dev_dir.display()),
        )
    })?;
    let mut verified_owned: Vec<PathBuf> = Vec::new();
    let mut skipped_paths: Vec<PathBuf> = Vec::new();
    for entry in entries {
        let entry = entry.map_err(|e| {
            MlsStateError::new(
                ErrorCode::InternalError,
                format!("read_dir entry {}: {e}", dev_dir.display()),
            )
        })?;
        let path = entry.path();
        let meta = std::fs::symlink_metadata(&path).map_err(|e| {
            MlsStateError::new(
                ErrorCode::InternalError,
                format!("stat {}: {e}", path.display()),
            )
        })?;
        if meta.file_type().is_symlink() || !meta.file_type().is_file() {
            skipped_paths.push(path);
            continue;
        }
        let Some(name) = entry.file_name().to_str().map(str::to_string) else {
            skipped_paths.push(path);
            continue;
        };
        let Some(kind) = classify_recognized_group_store_file(&name) else {
            skipped_paths.push(path);
            continue;
        };
        if store.verify_owned_recognized_file(&path, &kind) {
            verified_owned.push(path);
        } else {
            skipped_paths.push(path);
        }
    }
    verified_owned.sort();
    skipped_paths.sort();

    // Phase 2: Unlink ONLY preflight-verified owned regular files.
    let mut removed_paths: Vec<PathBuf> = Vec::new();
    for path in verified_owned {
        if unlink_regular_file_if_exists(&dev_dir, &path, "owned mls group file")? {
            removed_paths.push(path);
        }
    }

    // Phase 3: Remove `<dev_id>/` (and `.groups/`) ONLY if empty.
    if skipped_paths.is_empty() && std::fs::remove_dir(&dev_dir).is_ok() {
        sync_parent_dir(&groups_root)?;
        if std::fs::remove_dir(&groups_root).is_ok()
            && let Some(parent) = groups_root.parent().filter(|p| !p.as_os_str().is_empty())
        {
            sync_parent_dir(parent)?;
        }
    } else if !removed_paths.is_empty() {
        sync_parent_dir(&dev_dir)?;
    }

    Ok((removed_paths, skipped_paths))
}
