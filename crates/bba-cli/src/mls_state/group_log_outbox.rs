//! Encrypted per-group FIFO log outbox (`<mls-state>.groups/<dev_id>/<grp_id>.log-outbox.enc`,
//! `BBAGLO01`), sealed under an HKDF-SHA-384 subkey of `LocalMlsStateV2::external_store_key` with
//! AES-256-GCM and AAD bound to `(group_id, key_fp)`.
//!
//! Security and durability invariants:
//! - Kept apart from `mls-state.enc` so older `hgy` releases read their state unchanged.
//! - Every read, enqueue, drain, and removal runs under `.bba-mls-state.lock` (the caller's
//!   `MlsSession` or explicit `MlsStateLock`), independent of `core-tx.enc`/`index.enc`.
//! - Fails closed (`group_log_outbox_corrupt` / `group_log_outbox_newer_version`) on any
//!   corruption, truncation, wrong key fingerprint, AEAD tampering, identity/group mismatch,
//!   oversized file, symlink, duplicate entry nonce, or newer schema version. Never silently
//!   treats a damaged file as empty (which would drop waiting log entries).
//! - Unlinks `<grp_id>.log-outbox.enc` as soon as the last waiting entry leaves, so groups with
//!   nothing waiting carry zero extra files on disk.
//! - Included in `HGSTBN01` state bundles (`BundleSlotV1::GroupStoreFile`) and carried over on
//!   in-place device recovery so waiting entries preserve their `entry_nonce`s across ephemeral
//!   hosts and device rotations.

use super::group_store::{
    ContainerOpenOutcome, RecognizedGroupStoreFile, atomic_write_secret_file, build_scoped_aad,
    canonical_device_id, canonical_group_id, classify_recognized_group_store_file,
    ensure_private_dir_no_symlink, groups_root_dir, open_binary_container_plaintext,
    read_bounded_secret_file, seal_binary_container, verify_existing_dir_no_symlink,
};
use super::io::sync_parent_dir;
use super::remembered_keys::StoreIdentity;
use super::types::{
    EXTERNAL_GROUP_STORE_SCHEMA_VERSION, HKDF_SALT_GROUP_LOG_OUTBOX_V1, LocalMlsStateV2,
    MAGIC_GROUP_LOG_OUTBOX_V1, MAX_GROUP_LOG_OUTBOX_ENTRIES, MAX_GROUP_LOG_OUTBOX_ENTRY_BYTES,
    MAX_GROUP_LOG_OUTBOX_FILE_BYTES, MAX_GROUP_LOG_OUTBOX_MERGED_ENTRIES, MlsStateError,
};
pub use super::types::{GroupLogOutboxEntry, GroupLogOutboxFileV1};
use crate::hooks_state::normalize_origin_key;
use bba_crypto::{
    EXTERNAL_STORE_KEY_FP_LEN, EXTERNAL_STORE_KEY_LEN, derive_external_store_key_fingerprint,
    derive_external_store_subkey,
};
use bba_proto::ErrorCode;
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use zeroize::Zeroizing;

/// AAD prefix scoping `<grp_id>.log-outbox.enc` to one canonical group and store key fingerprint.
pub(super) const AAD_PREFIX_GROUP_LOG_OUTBOX: &[u8] = b"bba-mls-group-log-outbox-v1:";

/// Error hint returned when `<grp_id>.log-outbox.enc` is corrupt, tampered, oversized, or bound
/// to a different key or identity.
pub const HINT_GROUP_LOG_OUTBOX_CORRUPT: &str = "group_log_outbox_corrupt";

/// Error hint returned when `<grp_id>.log-outbox.enc` carries a newer schema version than this
/// `hgy` knows.
pub const HINT_GROUP_LOG_OUTBOX_NEWER_VERSION: &str = "group_log_outbox_newer_version";

/// Error hint returned when `<grp_id>.log-outbox.enc` already holds the maximum number of waiting
/// log entries (`MAX_GROUP_LOG_OUTBOX_ENTRIES`).
pub const HINT_GROUP_LOG_OUTBOX_FULL: &str = "group_log_outbox_full";

const LABEL: &str = "mls group log outbox";

/// Maximum number of per-group log outbox sidecars scanned or carried over in one pass.
const MAX_GROUP_LOG_OUTBOX_GROUPS: usize = 4_096;

/// O(1) fast-path check for whether `<mls-state>.groups/<dev_id>/<grp_id>.log-outbox.enc` exists
/// without opening `mls-state.enc` or running Argon2id.
///
/// Refuses symlinks on the directory chain or target file. Callers that observe `Ok(true)` must
/// acquire `.bba-mls-state.lock` (or open `MlsSession`) before reading or mutating the outbox.
pub fn has_group_log_outbox_fast(
    mls_state_path: &Path,
    device_id: &str,
    group_id: &str,
) -> Result<bool, MlsStateError> {
    let canon_dev = canonical_device_id(device_id)?;
    let canon_grp = canonical_group_id(group_id)?;
    let groups_root = groups_root_dir(mls_state_path);
    if !verify_existing_dir_no_symlink(&groups_root, "mls groups root")? {
        return Ok(false);
    }
    let device_dir = groups_root.join(&canon_dev);
    if !verify_existing_dir_no_symlink(&device_dir, "mls device groups")? {
        return Ok(false);
    }
    let path = device_dir.join(format!("{canon_grp}.log-outbox.enc"));
    match std::fs::symlink_metadata(&path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(MlsStateError::new(
            ErrorCode::InternalError,
            format!("stat {LABEL} {}: {e}", path.display()),
        )),
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                return Err(MlsStateError::new(
                    ErrorCode::InvalidInput,
                    format!("refusing non-regular {LABEL} {}", path.display()),
                )
                .with_hint(HINT_GROUP_LOG_OUTBOX_CORRUPT));
            }
            Ok(true)
        }
    }
}

/// Fast-path directory scan returning canonical group IDs that have a waiting
/// `<grp_id>.log-outbox.enc` file under `<mls-state>.groups/<dev_id>/`, without unlocking
/// `mls-state.enc` when none exist.
pub fn list_group_log_outbox_ids_fast(
    mls_state_path: &Path,
    device_id: &str,
) -> Result<Vec<String>, MlsStateError> {
    let canon_dev = canonical_device_id(device_id)?;
    let groups_root = groups_root_dir(mls_state_path);
    if !verify_existing_dir_no_symlink(&groups_root, "mls groups root")? {
        return Ok(Vec::new());
    }
    let device_dir = groups_root.join(&canon_dev);
    if !verify_existing_dir_no_symlink(&device_dir, "mls device groups")? {
        return Ok(Vec::new());
    }
    scan_outbox_group_ids_in_dir(&device_dir)
}

/// Fast-path check for whether ANY device directory under `<mls-state>.groups/` holds a waiting
/// `<grp_id>.log-outbox.enc` file, without unlocking `keystore.json` or `mls-state.enc`.
///
/// Used by `hgy group <subcommand>` paths that do not already hold an unlocked keystore so the
/// common empty-outbox case incurs no Argon2id derivation. Callers that observe `Ok(true)` open
/// `Ctx` and `MlsSession` (acquiring `.bba-mls-state.lock`) and verify strictly under their own
/// enrolled `device_id`.
pub fn any_device_has_group_log_outbox_fast(
    mls_state_path: &Path,
    group_id: &str,
) -> Result<bool, MlsStateError> {
    let canon_grp = canonical_group_id(group_id)?;
    let groups_root = groups_root_dir(mls_state_path);
    if !verify_existing_dir_no_symlink(&groups_root, "mls groups root")? {
        return Ok(false);
    }
    let filename = format!("{canon_grp}.log-outbox.enc");
    let entries = std::fs::read_dir(&groups_root).map_err(|e| {
        MlsStateError::new(
            ErrorCode::InternalError,
            format!("read_dir {}: {e}", groups_root.display()),
        )
    })?;
    for entry in entries {
        let Ok(entry) = entry else {
            continue;
        };
        let dev_dir = entry.path();
        let Ok(meta) = std::fs::symlink_metadata(&dev_dir) else {
            continue;
        };
        if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
            continue;
        }
        let candidate = dev_dir.join(&filename);
        if let Ok(cmeta) = std::fs::symlink_metadata(&candidate)
            && !cmeta.file_type().is_symlink()
            && cmeta.file_type().is_file()
        {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Fast-path check for whether ANY device directory under `<mls-state>.groups/` holds at least
/// one waiting `*.log-outbox.enc` file, without unlocking `keystore.json` or `mls-state.enc`.
pub fn any_device_has_any_group_log_outbox_fast(
    mls_state_path: &Path,
) -> Result<bool, MlsStateError> {
    let groups_root = groups_root_dir(mls_state_path);
    if !verify_existing_dir_no_symlink(&groups_root, "mls groups root")? {
        return Ok(false);
    }
    let entries = std::fs::read_dir(&groups_root).map_err(|e| {
        MlsStateError::new(
            ErrorCode::InternalError,
            format!("read_dir {}: {e}", groups_root.display()),
        )
    })?;
    for entry in entries {
        let Ok(entry) = entry else {
            continue;
        };
        let dev_dir = entry.path();
        let Ok(meta) = std::fs::symlink_metadata(&dev_dir) else {
            continue;
        };
        if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
            continue;
        }
        if !scan_outbox_group_ids_in_dir(&dev_dir)?.is_empty() {
            return Ok(true);
        }
    }
    Ok(false)
}

fn scan_outbox_group_ids_in_dir(device_dir: &Path) -> Result<Vec<String>, MlsStateError> {
    let entries = std::fs::read_dir(device_dir).map_err(|e| {
        MlsStateError::new(
            ErrorCode::InternalError,
            format!("read_dir {}: {e}", device_dir.display()),
        )
    })?;
    let mut group_ids: BTreeSet<String> = BTreeSet::new();
    for entry in entries {
        let entry = entry.map_err(|e| {
            MlsStateError::new(
                ErrorCode::InternalError,
                format!("read_dir entry {}: {e}", device_dir.display()),
            )
        })?;
        let path = entry.path();
        let Ok(meta) = std::fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.file_type().is_symlink() || !meta.file_type().is_file() {
            continue;
        }
        let Some(name) = entry.file_name().to_str().map(str::to_string) else {
            continue;
        };
        if let Some(RecognizedGroupStoreFile::GroupLogOutbox(canon_grp)) =
            classify_recognized_group_store_file(&name)
        {
            if group_ids.len() >= MAX_GROUP_LOG_OUTBOX_GROUPS {
                break;
            }
            group_ids.insert(canon_grp);
        }
    }
    Ok(group_ids.into_iter().collect())
}

/// Carry over every verified non-empty `<grp_id>.log-outbox.enc` sidecar from the replaced
/// device's store into the replacement device's store during in-place device recovery, re-sealing
/// each under the replacement device's `external_store_key` and `(device_id, key_fp)` while
/// preserving every queued entry's `entry_nonce` and FIFO order.
///
/// A single damaged or newer-version sidecar is skipped with a stderr warning so it never blocks
/// recovery or prevents carrying over other groups' waiting entries.
pub(super) fn carry_over_all(
    old: &GroupLogOutboxStore,
    new: &GroupLogOutboxStore,
) -> Result<usize, MlsStateError> {
    let group_ids = old.list_group_ids()?;
    let mut carried = 0usize;
    for canon_grp in group_ids {
        match old.read(&canon_grp) {
            Ok(Some(file)) => {
                if file.entries.is_empty() {
                    continue;
                }
                if let Err(err) = new.write_entries(&canon_grp, &file.entries) {
                    crate::cli_eprintln!(
                        "hgy mls: warning: could not carry over group log outbox for {canon_grp} during device recovery: {}",
                        err.message
                    );
                } else {
                    carried = carried.saturating_add(1);
                }
            }
            Ok(None) => {}
            Err(err) => {
                crate::cli_eprintln!(
                    "hgy mls: warning: skipping unreadable group log outbox for {canon_grp} during device recovery: {}",
                    err.message
                );
            }
        }
    }
    Ok(carried)
}

/// Device-scoped reader/writer for `<mls-state>.groups/<dev_id>/<grp_id>.log-outbox.enc`.
#[derive(Clone)]
pub struct GroupLogOutboxStore {
    groups_root: PathBuf,
    device_dir: PathBuf,
    agent_id: String,
    device_id: String,
    trusted_origin: String,
    external_store_key: Zeroizing<[u8; EXTERNAL_STORE_KEY_LEN]>,
    key_fp: [u8; EXTERNAL_STORE_KEY_FP_LEN],
}

impl GroupLogOutboxStore {
    /// Construct a store from an already-validated [`StoreIdentity`].
    pub(super) fn from_store_identity(identity: &StoreIdentity<'_>) -> Self {
        Self::from_parts(
            identity.groups_root.to_path_buf(),
            identity.device_dir.to_path_buf(),
            identity.agent_id.to_string(),
            identity.device_id.to_string(),
            identity.trusted_origin.to_string(),
            identity.store_key.clone(),
            identity.key_fp,
        )
    }

    pub(super) fn from_parts(
        groups_root: PathBuf,
        device_dir: PathBuf,
        agent_id: String,
        device_id: String,
        trusted_origin: String,
        external_store_key: Zeroizing<[u8; EXTERNAL_STORE_KEY_LEN]>,
        key_fp: [u8; EXTERNAL_STORE_KEY_FP_LEN],
    ) -> Self {
        Self {
            groups_root,
            device_dir,
            agent_id,
            device_id,
            trusted_origin,
            external_store_key,
            key_fp,
        }
    }

    /// Construct a store bound to `state`'s `external_store_key` and identity.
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

    /// Construct a store from explicit device identity and external store key material.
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
            groups_root,
            device_dir,
            agent_id: agent_id.to_string(),
            device_id: canon_dev,
            trusted_origin: trusted_origin.to_string(),
            external_store_key: Zeroizing::new(external_store_key),
            key_fp,
        })
    }

    /// Return `<mls-state>.groups/<canonical_device_id>/<canonical_group_id>.log-outbox.enc`.
    pub fn path(&self, group_id: &str) -> Result<PathBuf, MlsStateError> {
        let canon = canonical_group_id(group_id)?;
        Ok(self.device_dir.join(format!("{canon}.log-outbox.enc")))
    }

    /// List canonical group IDs that have a `<grp_id>.log-outbox.enc` file in this device's store
    /// directory (sorted ascending, bounded at [`MAX_GROUP_LOG_OUTBOX_GROUPS`]).
    pub fn list_group_ids(&self) -> Result<Vec<String>, MlsStateError> {
        if !self.verify_existing_device_dir()? {
            return Ok(Vec::new());
        }
        scan_outbox_group_ids_in_dir(&self.device_dir)
    }

    fn group_hkdf_info(&self, canon_grp: &str) -> Vec<u8> {
        format!(
            "{}\0{}\0{}\0{canon_grp}",
            self.agent_id, self.device_id, self.trusted_origin
        )
        .into_bytes()
    }

    fn derive_subkey(&self, canon_grp: &str) -> Result<Zeroizing<[u8; 32]>, MlsStateError> {
        derive_external_store_subkey(
            &self.external_store_key,
            HKDF_SALT_GROUP_LOG_OUTBOX_V1,
            &self.group_hkdf_info(canon_grp),
        )
        .map_err(|e| MlsStateError::new(ErrorCode::InternalError, e.to_string()))
    }

    fn verify_existing_device_dir(&self) -> Result<bool, MlsStateError> {
        if !verify_existing_dir_no_symlink(&self.groups_root, "mls groups root")? {
            return Ok(false);
        }
        verify_existing_dir_no_symlink(&self.device_dir, "mls device groups")
    }

    fn ensure_device_dirs(&self) -> Result<(), MlsStateError> {
        ensure_private_dir_no_symlink(&self.groups_root, "mls groups root")?;
        ensure_private_dir_no_symlink(&self.device_dir, "mls device groups")
    }

    /// Read and strictly verify `<grp_id>.log-outbox.enc`.
    ///
    /// Returns `Ok(None)` ONLY when the device directory or file does not exist.
    /// Any corruption, wrong key fingerprint, AEAD tampering, identity/group mismatch,
    /// oversized file, symlink, invalid entry, or newer schema version fails closed.
    pub fn read(&self, group_id: &str) -> Result<Option<GroupLogOutboxFileV1>, MlsStateError> {
        let canon = canonical_group_id(group_id)?;
        if !self.verify_existing_device_dir()? {
            return Ok(None);
        }
        let path = self.device_dir.join(format!("{canon}.log-outbox.enc"));
        let Some(raw) = read_bounded_secret_file(&path, MAX_GROUP_LOG_OUTBOX_FILE_BYTES, LABEL)
            .map_err(|err| {
                MlsStateError::new(err.code, err.message).with_hint(HINT_GROUP_LOG_OUTBOX_CORRUPT)
            })?
        else {
            return Ok(None);
        };
        self.open_raw(&raw, &path, &canon).map(Some)
    }

    /// Read waiting entries for `group_id` in FIFO order (empty when no outbox file exists).
    pub fn read_entries(&self, group_id: &str) -> Result<Vec<GroupLogOutboxEntry>, MlsStateError> {
        Ok(self.read(group_id)?.map_or_else(Vec::new, |f| f.entries))
    }

    /// Decrypt and strictly validate raw `<grp_id>.log-outbox.enc` bytes against this store's
    /// `(agent_id, device_id, trusted_origin, key_fp)` and `canon_grp`.
    pub fn open_raw(
        &self,
        raw: &[u8],
        path: &Path,
        canon_grp: &str,
    ) -> Result<GroupLogOutboxFileV1, MlsStateError> {
        if raw.len() as u64 > MAX_GROUP_LOG_OUTBOX_FILE_BYTES {
            return Err(MlsStateError::new(
                ErrorCode::InvalidInput,
                format!(
                    "{LABEL} {} exceeds maximum {MAX_GROUP_LOG_OUTBOX_FILE_BYTES} bytes",
                    path.display()
                ),
            )
            .with_hint(HINT_GROUP_LOG_OUTBOX_CORRUPT));
        }
        let subkey = self.derive_subkey(canon_grp)?;
        let aad = build_scoped_aad(AAD_PREFIX_GROUP_LOG_OUTBOX, canon_grp, &self.key_fp);
        let outcome = open_binary_container_plaintext(
            raw,
            MAGIC_GROUP_LOG_OUTBOX_V1,
            &self.key_fp,
            &subkey,
            &aad,
            path,
            LABEL,
        )
        .map_err(|err| {
            MlsStateError::new(ErrorCode::InvalidInput, err.message)
                .with_hint(HINT_GROUP_LOG_OUTBOX_CORRUPT)
        })?;
        let plain = match outcome {
            ContainerOpenOutcome::Ok(plain) => plain,
            ContainerOpenOutcome::WrongKeyFingerprint => {
                return Err(MlsStateError::new(
                    ErrorCode::InvalidInput,
                    format!(
                        "{LABEL} {} was sealed under a different MLS store key",
                        path.display()
                    ),
                )
                .with_hint(HINT_GROUP_LOG_OUTBOX_CORRUPT));
            }
        };

        // Check `schema_version` first so a file written by a newer `hgy` produces a clear
        // version error rather than a generic decode error, and is never overwritten.
        let (schema_version, _) = postcard::take_from_bytes::<u16>(&plain).map_err(|e| {
            MlsStateError::new(
                ErrorCode::InvalidInput,
                format!("decode {LABEL} {} schema version: {e}", path.display()),
            )
            .with_hint(HINT_GROUP_LOG_OUTBOX_CORRUPT)
        })?;
        if schema_version > EXTERNAL_GROUP_STORE_SCHEMA_VERSION {
            return Err(MlsStateError::new(
                ErrorCode::InvalidInput,
                format!(
                    "{LABEL} {} was written by a newer hgy (schema version {schema_version}); update hgy before opening this group",
                    path.display()
                ),
            )
            .with_hint(HINT_GROUP_LOG_OUTBOX_NEWER_VERSION));
        }
        if schema_version != EXTERNAL_GROUP_STORE_SCHEMA_VERSION {
            return Err(MlsStateError::new(
                ErrorCode::InvalidInput,
                format!(
                    "{LABEL} {} has unsupported schema version {schema_version}",
                    path.display()
                ),
            )
            .with_hint(HINT_GROUP_LOG_OUTBOX_CORRUPT));
        }

        let (file, trailing) =
            postcard::take_from_bytes::<GroupLogOutboxFileV1>(&plain).map_err(|e| {
                MlsStateError::new(
                    ErrorCode::InvalidInput,
                    format!("decode {LABEL} {}: {e}", path.display()),
                )
                .with_hint(HINT_GROUP_LOG_OUTBOX_CORRUPT)
            })?;
        if !trailing.is_empty() {
            return Err(MlsStateError::new(
                ErrorCode::InvalidInput,
                format!(
                    "unexpected {} trailing byte(s) in {LABEL} {}",
                    trailing.len(),
                    path.display()
                ),
            )
            .with_hint(HINT_GROUP_LOG_OUTBOX_CORRUPT));
        }
        if file.agent_id != self.agent_id
            || file.device_id != self.device_id
            || normalize_origin_key(&file.trusted_origin)
                != normalize_origin_key(&self.trusted_origin)
            || file.group_id_typed != canon_grp
        {
            return Err(MlsStateError::new(
                ErrorCode::InvalidInput,
                format!(
                    "{LABEL} {} identity, origin, or group mismatch",
                    path.display()
                ),
            )
            .with_hint(HINT_GROUP_LOG_OUTBOX_CORRUPT));
        }
        Self::validate_entries(&file.entries, path)?;
        Ok(file)
    }

    fn validate_entry(entry: &GroupLogOutboxEntry, path: &Path) -> Result<(), MlsStateError> {
        if entry.text.is_empty() {
            return Err(MlsStateError::new(
                ErrorCode::InvalidInput,
                format!("{LABEL} {} contains an empty log entry", path.display()),
            )
            .with_hint(HINT_GROUP_LOG_OUTBOX_CORRUPT));
        }
        if entry.text.len() > MAX_GROUP_LOG_OUTBOX_ENTRY_BYTES {
            return Err(MlsStateError::new(
                ErrorCode::InvalidInput,
                format!(
                    "{LABEL} {} entry text ({} bytes) exceeds maximum {MAX_GROUP_LOG_OUTBOX_ENTRY_BYTES} bytes",
                    path.display(),
                    entry.text.len()
                ),
            )
            .with_hint(HINT_GROUP_LOG_OUTBOX_CORRUPT));
        }
        Ok(())
    }

    fn validate_entries(entries: &[GroupLogOutboxEntry], path: &Path) -> Result<(), MlsStateError> {
        if entries.len() > MAX_GROUP_LOG_OUTBOX_MERGED_ENTRIES {
            return Err(MlsStateError::new(
                ErrorCode::InvalidInput,
                format!(
                    "{LABEL} {} holds {} entries (maximum {MAX_GROUP_LOG_OUTBOX_MERGED_ENTRIES})",
                    path.display(),
                    entries.len()
                ),
            )
            .with_hint(HINT_GROUP_LOG_OUTBOX_CORRUPT));
        }
        let mut seen_nonces: BTreeSet<[u8; 16]> = BTreeSet::new();
        for entry in entries {
            Self::validate_entry(entry, path)?;
            if !seen_nonces.insert(entry.entry_nonce) {
                return Err(MlsStateError::new(
                    ErrorCode::InvalidInput,
                    format!("{LABEL} {} contains duplicate entry_nonce", path.display()),
                )
                .with_hint(HINT_GROUP_LOG_OUTBOX_CORRUPT));
            }
        }
        Ok(())
    }

    /// Validate and AEAD-seal `entries` into raw `BBAGLO01` container bytes under this store's
    /// key and identity without touching disk (used when staging merged outboxes during
    /// `hgy bundle unpack`).
    pub fn seal_entries_bytes(
        &self,
        group_id: &str,
        entries: &[GroupLogOutboxEntry],
    ) -> Result<Vec<u8>, MlsStateError> {
        let canon = canonical_group_id(group_id)?;
        let target = self.device_dir.join(format!("{canon}.log-outbox.enc"));
        Self::validate_entries(entries, &target)?;
        let file = GroupLogOutboxFileV1 {
            schema_version: EXTERNAL_GROUP_STORE_SCHEMA_VERSION,
            agent_id: self.agent_id.clone(),
            device_id: self.device_id.clone(),
            trusted_origin: self.trusted_origin.clone(),
            group_id_typed: canon.clone(),
            entries: entries.to_vec(),
        };
        let subkey = self.derive_subkey(&canon)?;
        let aad = build_scoped_aad(AAD_PREFIX_GROUP_LOG_OUTBOX, &canon, &self.key_fp);
        seal_binary_container(
            MAGIC_GROUP_LOG_OUTBOX_V1,
            &self.key_fp,
            &subkey,
            &aad,
            MAX_GROUP_LOG_OUTBOX_FILE_BYTES,
            &file,
            LABEL,
            "",
        )
    }

    /// Atomically seal and persist `entries` in FIFO order for `group_id`.
    ///
    /// When `entries` is empty, removes `<grp_id>.log-outbox.enc` instead of keeping an empty
    /// file on disk.
    pub fn write_entries(
        &self,
        group_id: &str,
        entries: &[GroupLogOutboxEntry],
    ) -> Result<(), MlsStateError> {
        let canon = canonical_group_id(group_id)?;
        if entries.is_empty() {
            return self.delete(&canon);
        }
        let sealed = self.seal_entries_bytes(&canon, entries)?;
        self.ensure_device_dirs()?;
        let target = self.device_dir.join(format!("{canon}.log-outbox.enc"));
        atomic_write_secret_file(&target, &format!("glo-{canon}"), &sealed, LABEL)
    }

    /// Append one waiting entry at the tail of `group_id`'s FIFO outbox and persist it durably
    /// before any network send.
    ///
    /// Fails closed with [`HINT_GROUP_LOG_OUTBOX_FULL`] without dropping any existing entry when
    /// the group's outbox already holds [`MAX_GROUP_LOG_OUTBOX_ENTRIES`] entries.
    pub fn enqueue(
        &self,
        group_id: &str,
        entry: GroupLogOutboxEntry,
    ) -> Result<usize, MlsStateError> {
        let canon = canonical_group_id(group_id)?;
        let target = self.device_dir.join(format!("{canon}.log-outbox.enc"));
        Self::validate_entry(&entry, &target)?;
        let mut entries = self.read_entries(&canon)?;
        if entries.len() >= MAX_GROUP_LOG_OUTBOX_ENTRIES {
            return Err(MlsStateError::new(
                ErrorCode::InvalidInput,
                format!(
                    "the log outbox for {canon} is full ({MAX_GROUP_LOG_OUTBOX_ENTRIES} waiting entries); wait until earlier entries send before adding more"
                ),
            )
            .with_hint(HINT_GROUP_LOG_OUTBOX_FULL));
        }
        if entries.iter().any(|e| e.entry_nonce == entry.entry_nonce) {
            return Err(MlsStateError::new(
                ErrorCode::InvalidInput,
                format!(
                    "refusing to enqueue duplicate entry_nonce into {LABEL} {}",
                    target.display()
                ),
            )
            .with_hint(HINT_GROUP_LOG_OUTBOX_CORRUPT));
        }
        entries.push(entry);
        self.write_entries(&canon, &entries)?;
        Ok(entries.len())
    }

    /// Remove the waiting entry matching `entry_nonce`, preserving FIFO order of all remaining
    /// entries, and unlink `<grp_id>.log-outbox.enc` once the queue becomes empty.
    ///
    /// Returns `Ok(true)` when an entry was removed, `Ok(false)` when no entry matched.
    pub fn remove_by_nonce(
        &self,
        group_id: &str,
        entry_nonce: &[u8; 16],
    ) -> Result<bool, MlsStateError> {
        let canon = canonical_group_id(group_id)?;
        let mut entries = self.read_entries(&canon)?;
        let before = entries.len();
        entries.retain(|e| &e.entry_nonce != entry_nonce);
        if entries.len() == before {
            return Ok(false);
        }
        self.write_entries(&canon, &entries)?;
        Ok(true)
    }

    /// Remove `<grp_id>.log-outbox.enc` if present (refusing symlinks and non-regular files).
    pub fn delete(&self, group_id: &str) -> Result<(), MlsStateError> {
        if !self.verify_existing_device_dir()? {
            return Ok(());
        }
        let path = self.path(group_id)?;
        match std::fs::symlink_metadata(&path) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(MlsStateError::new(
                ErrorCode::InternalError,
                format!("stat {LABEL} {}: {e}", path.display()),
            )),
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                    return Err(MlsStateError::new(
                        ErrorCode::InvalidInput,
                        format!("refusing to remove non-regular {LABEL} {}", path.display()),
                    ));
                }
                std::fs::remove_file(&path).map_err(|e| {
                    MlsStateError::new(
                        ErrorCode::InternalError,
                        format!("remove {LABEL} {}: {e}", path.display()),
                    )
                })?;
                sync_parent_dir(&self.device_dir)
            }
        }
    }
}
