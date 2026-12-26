//! Encrypted per-group signed-statement sidecar (`<mls-state>.groups/<dev_id>/<grp_id>.statements.enc`,
//! `BBAGST01`), sealed under an HKDF-SHA-384 subkey of `LocalMlsStateV2::external_store_key` with
//! AES-256-GCM and AAD bound to `(group_id, key_fp)`.
//!
//! Security invariants:
//! - Kept apart from `mls-state.enc` so `0.1.20` Postcard state opens unchanged.
//! - Fails closed (`group_statements_corrupt` / `group_statements_newer_version`) on any
//!   corruption, truncation, wrong key fingerprint, AEAD tampering, identity/group mismatch,
//!   oversized file, symlink, or newer schema version. Never silently treats a damaged file as
//!   missing (which would drop `roles_in_force` or a group's mark).
//! - Only a missing file (`ENOENT`) returns `Ok(None)`.

use super::group_store::{
    ContainerOpenOutcome, atomic_write_secret_file, build_scoped_aad, canonical_device_id,
    canonical_group_id, ensure_private_dir_no_symlink, groups_root_dir,
    open_binary_container_plaintext, read_bounded_secret_file, seal_binary_container,
    verify_existing_dir_no_symlink,
};
use super::io::sync_parent_dir;
use super::types::{
    EXTERNAL_GROUP_STORE_SCHEMA_VERSION, GroupStatementsFileV1, HKDF_SALT_GROUP_STATEMENTS_V1,
    LocalMlsStateV2, MAGIC_GROUP_STATEMENTS_V1, MAX_GROUP_STATEMENTS_FILE_BYTES, MlsStateError,
};
use crate::hooks_state::normalize_origin_key;
use bba_crypto::{
    EXTERNAL_STORE_KEY_FP_LEN, EXTERNAL_STORE_KEY_LEN, MAX_GROUP_STATEMENTS_BYTES,
    decode_group_statements, derive_external_store_key_fingerprint, derive_external_store_subkey,
};
use bba_proto::ErrorCode;
#[cfg(feature = "test-doubles")]
use serde::Serialize;
use std::path::{Path, PathBuf};
use zeroize::Zeroizing;

/// AAD prefix scoping `<grp_id>.statements.enc` to one canonical group and store key fingerprint.
pub(super) const AAD_PREFIX_GROUP_STATEMENTS: &[u8] = b"bba-mls-group-statements-v1:";

/// Error hint returned when `<grp_id>.statements.enc` is corrupt, tampered, oversized, or
/// bound to a different key or identity.
pub const HINT_GROUP_STATEMENTS_CORRUPT: &str = "group_statements_corrupt";

/// Error hint returned when `<grp_id>.statements.enc` carries a newer schema version than this
/// `hgy` knows.
pub const HINT_GROUP_STATEMENTS_NEWER_VERSION: &str = "group_statements_newer_version";

const LABEL: &str = "mls group statements";

/// Device-scoped reader/writer for `<mls-state>.groups/<dev_id>/<grp_id>.statements.enc`.
#[derive(Clone)]
pub struct GroupStatementsStore {
    groups_root: PathBuf,
    device_dir: PathBuf,
    agent_id: String,
    device_id: String,
    trusted_origin: String,
    external_store_key: Zeroizing<[u8; EXTERNAL_STORE_KEY_LEN]>,
    key_fp: [u8; EXTERNAL_STORE_KEY_FP_LEN],
}

impl GroupStatementsStore {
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

    /// Return `<mls-state>.groups/<canonical_device_id>/<canonical_group_id>.statements.enc`.
    pub fn path(&self, group_id: &str) -> Result<PathBuf, MlsStateError> {
        let canon = canonical_group_id(group_id)?;
        Ok(self.device_dir.join(format!("{canon}.statements.enc")))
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
            HKDF_SALT_GROUP_STATEMENTS_V1,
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

    /// Read and strictly verify `<grp_id>.statements.enc`.
    ///
    /// Returns `Ok(None)` ONLY when the device directory or file does not exist.
    /// Any corruption, wrong key fingerprint, AEAD tampering, identity/group mismatch,
    /// oversized file, symlink, or newer schema version fails closed with an error.
    pub fn read(&self, group_id: &str) -> Result<Option<GroupStatementsFileV1>, MlsStateError> {
        let canon = canonical_group_id(group_id)?;
        if !self.verify_existing_device_dir()? {
            return Ok(None);
        }
        let path = self.device_dir.join(format!("{canon}.statements.enc"));
        let Some(raw) = read_bounded_secret_file(&path, MAX_GROUP_STATEMENTS_FILE_BYTES, LABEL)
            .map_err(|err| {
                MlsStateError::new(err.code, err.message).with_hint(HINT_GROUP_STATEMENTS_CORRUPT)
            })?
        else {
            return Ok(None);
        };
        self.open_raw(&raw, &path, &canon).map(Some)
    }

    /// Decrypt and strictly validate raw `<grp_id>.statements.enc` bytes against this store's
    /// `(agent_id, device_id, trusted_origin, key_fp)` and `canon_grp`.
    pub fn open_raw(
        &self,
        raw: &[u8],
        path: &Path,
        canon_grp: &str,
    ) -> Result<GroupStatementsFileV1, MlsStateError> {
        if raw.len() as u64 > MAX_GROUP_STATEMENTS_FILE_BYTES {
            return Err(MlsStateError::new(
                ErrorCode::InvalidInput,
                format!(
                    "{LABEL} {} exceeds maximum {MAX_GROUP_STATEMENTS_FILE_BYTES} bytes",
                    path.display()
                ),
            )
            .with_hint(HINT_GROUP_STATEMENTS_CORRUPT));
        }
        let subkey = self.derive_subkey(canon_grp)?;
        let aad = build_scoped_aad(AAD_PREFIX_GROUP_STATEMENTS, canon_grp, &self.key_fp);
        let outcome = open_binary_container_plaintext(
            raw,
            MAGIC_GROUP_STATEMENTS_V1,
            &self.key_fp,
            &subkey,
            &aad,
            path,
            LABEL,
        )
        .map_err(|err| {
            MlsStateError::new(ErrorCode::InvalidInput, err.message)
                .with_hint(HINT_GROUP_STATEMENTS_CORRUPT)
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
                .with_hint(HINT_GROUP_STATEMENTS_CORRUPT));
            }
        };

        // Check `schema_version` first so a file written by a newer `hgy` produces a clear
        // version error rather than a generic decode error, and is never overwritten.
        let (schema_version, _) = postcard::take_from_bytes::<u16>(&plain).map_err(|e| {
            MlsStateError::new(
                ErrorCode::InvalidInput,
                format!("decode {LABEL} {} schema version: {e}", path.display()),
            )
            .with_hint(HINT_GROUP_STATEMENTS_CORRUPT)
        })?;
        if schema_version > EXTERNAL_GROUP_STORE_SCHEMA_VERSION {
            return Err(MlsStateError::new(
                ErrorCode::InvalidInput,
                format!(
                    "{LABEL} {} was written by a newer hgy (schema version {schema_version}); update hgy before opening this group",
                    path.display()
                ),
            )
            .with_hint(HINT_GROUP_STATEMENTS_NEWER_VERSION));
        }
        if schema_version != EXTERNAL_GROUP_STORE_SCHEMA_VERSION {
            return Err(MlsStateError::new(
                ErrorCode::InvalidInput,
                format!(
                    "{LABEL} {} has unsupported schema version {schema_version}",
                    path.display()
                ),
            )
            .with_hint(HINT_GROUP_STATEMENTS_CORRUPT));
        }

        let (file, trailing) =
            postcard::take_from_bytes::<GroupStatementsFileV1>(&plain).map_err(|e| {
                MlsStateError::new(
                    ErrorCode::InvalidInput,
                    format!("decode {LABEL} {}: {e}", path.display()),
                )
                .with_hint(HINT_GROUP_STATEMENTS_CORRUPT)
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
            .with_hint(HINT_GROUP_STATEMENTS_CORRUPT));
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
            .with_hint(HINT_GROUP_STATEMENTS_CORRUPT));
        }
        Self::validate_statements_bytes(&file.statements_bytes, path)?;
        Ok(file)
    }

    fn validate_statements_bytes(bytes: &[u8], path: &Path) -> Result<(), MlsStateError> {
        if bytes.is_empty() {
            return Ok(());
        }
        if bytes.len() > MAX_GROUP_STATEMENTS_BYTES {
            return Err(MlsStateError::new(
                ErrorCode::InvalidInput,
                format!(
                    "{LABEL} {} statements payload ({} bytes) exceeds maximum {MAX_GROUP_STATEMENTS_BYTES} bytes",
                    path.display(),
                    bytes.len()
                ),
            )
            .with_hint(HINT_GROUP_STATEMENTS_CORRUPT));
        }
        if decode_group_statements(bytes).0.is_empty() {
            return Err(MlsStateError::new(
                ErrorCode::InvalidInput,
                format!(
                    "{LABEL} {} contains malformed group statements payload",
                    path.display()
                ),
            )
            .with_hint(HINT_GROUP_STATEMENTS_CORRUPT));
        }
        Ok(())
    }

    /// Atomically seal and write `<grp_id>.statements.enc`.
    ///
    /// Callers must write this file BEFORE updating `<grp_id>.enc` so a crash in between causes
    /// the commit to be re-processed idempotently rather than dropping statements.
    pub fn write(
        &self,
        group_id: &str,
        statements_bytes: Vec<u8>,
        last_accepted_join_rule_number: u64,
        pending_local_roles_number: Option<u64>,
        pending_local_join_rule_number: Option<u64>,
    ) -> Result<(), MlsStateError> {
        let canon = canonical_group_id(group_id)?;
        let target = self.device_dir.join(format!("{canon}.statements.enc"));
        Self::validate_statements_bytes(&statements_bytes, &target)?;
        let file = GroupStatementsFileV1 {
            schema_version: EXTERNAL_GROUP_STORE_SCHEMA_VERSION,
            agent_id: self.agent_id.clone(),
            device_id: self.device_id.clone(),
            trusted_origin: self.trusted_origin.clone(),
            group_id_typed: canon.clone(),
            statements_bytes,
            last_accepted_join_rule_number,
            pending_local_roles_number,
            pending_local_join_rule_number,
        };
        self.seal_and_write(&canon, &file)
    }

    /// Seal an arbitrary Postcard payload as `<grp_id>.statements.enc` for testing newer schema
    /// versions or corrupted inner payloads.
    #[cfg(feature = "test-doubles")]
    pub fn write_raw_payload_for_tests<T: Serialize>(
        &self,
        group_id: &str,
        value: &T,
    ) -> Result<(), MlsStateError> {
        let canon = canonical_group_id(group_id)?;
        self.seal_and_write(&canon, value)
    }

    fn seal_and_write<T: serde::Serialize>(
        &self,
        canon_grp: &str,
        value: &T,
    ) -> Result<(), MlsStateError> {
        self.ensure_device_dirs()?;
        let subkey = self.derive_subkey(canon_grp)?;
        let aad = build_scoped_aad(AAD_PREFIX_GROUP_STATEMENTS, canon_grp, &self.key_fp);
        let sealed = seal_binary_container(
            MAGIC_GROUP_STATEMENTS_V1,
            &self.key_fp,
            &subkey,
            &aad,
            MAX_GROUP_STATEMENTS_FILE_BYTES,
            value,
            LABEL,
            "",
        )?;
        let target = self.device_dir.join(format!("{canon_grp}.statements.enc"));
        atomic_write_secret_file(&target, &format!("gst-{canon_grp}"), &sealed, LABEL)
    }

    /// Remove `<grp_id>.statements.enc` if present (refusing symlinks).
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
