//! Passphrase-encrypted offline state bundle (`HGSTBN01`) codec, closed slot allowlist,
//! unified single-filesystem `HGY_HOME` verification, and shared lock/IO helpers.
//!
//! Security & durability invariants:
//! - Whole-bundle AEAD encryption (`bba_crypto::seal_state_bundle` / `open_state_bundle`) under
//!   the keystore passphrase hides plaintext cursor files (`unread-state.json`, `watch-cursor*`),
//!   `grp_...` filenames, group counts, and per-group sizes, binding the minimal Postcard public
//!   header (`format_version`, `cipher_suite`, `compression`) into AES-256-GCM AAD.
//! - Closed 9-variant [`BundleSlotV1`] allowlist makes arbitrary paths, `..`, `keystore.json`,
//!   `hooks.toml`, `spend-ledger.json`, `core-tx.enc`, `*.reset.enc`, `*.lock`, and secrets
//!   unrepresentable by construction.

pub(crate) use super::bundle_cli::cmd_bundle;

use super::burned_spool::{burned_watch_spool_lock_path, burned_watch_spool_path};
use super::group_store::{
    RecognizedGroupStoreFile, canonical_device_id, classify_recognized_group_store_file,
};
use super::io::{apply_safe_secret_open_flags, sync_parent_dir};
use super::types::{
    BUNDLE_COMPRESSION_RAW, BUNDLE_FORMAT_VERSION_V1, BundleEntryV1, BundlePayloadV1,
    BundlePublicHeaderV1, BundleSlotV1, MAX_BUNDLE_ENTRIES, MAX_BUNDLE_FILE_BYTES, MlsStateError,
};
use crate::cli_app::{GlobalOpts, bad_input};
use crate::client::CliError;
use crate::hooks_state::{ensure_private_parent_dir_shared, normalize_origin_key};
use crate::keystore::LocalKeystoreState;
use bba_crypto::{CryptoError, open_state_bundle, random_bytes, seal_state_bundle, sha384};
use bba_proto::{CipherSuiteId, ErrorCode, IdKind, format_typed_id, parse_typed_id};
use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::fs::{File, OpenOptions};
use std::io::{Read as _, Write as _};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

/// Maximum wall-clock wait acquiring `<mls>.burned-watch.lock` during bundle pack/unpack.
const BURNED_SPOOL_LOCK_TIMEOUT: Duration = Duration::from_secs(10);

/// Maximum size for any single optional companion file packed into a state bundle (64 MiB).
pub(crate) const MAX_COMPANION_SLOT_BYTES: u64 = 64 * 1024 * 1024;

/// Return `true` when a classified group-store file is permitted inside an `HGSTBN01` bundle.
/// Explicitly excludes transient `core-tx.enc` WALs and reserved `*.reset.enc` files.
#[must_use]
pub fn is_allowed_bundle_group_store_file(kind: &RecognizedGroupStoreFile) -> bool {
    !matches!(
        kind,
        RecognizedGroupStoreFile::CoreTx | RecognizedGroupStoreFile::GroupReset(_)
    )
}

/// Strictly validate a `BundleSlotV1::GroupStoreFile` filename against the closed allowlist.
pub fn validate_bundle_group_store_filename(
    name: &str,
) -> Result<RecognizedGroupStoreFile, MlsStateError> {
    if name.is_empty()
        || name.contains('/')
        || name.contains('\\')
        || name.contains("..")
        || name.contains('\0')
    {
        return Err(MlsStateError::new(
            ErrorCode::InvalidInput,
            format!("invalid bundle group-store filename `{name}`"),
        )
        .with_hint("bundle_corrupt"));
    }
    let Some(kind) = classify_recognized_group_store_file(name) else {
        return Err(MlsStateError::new(
            ErrorCode::InvalidInput,
            format!("unrecognized bundle group-store filename `{name}`"),
        )
        .with_hint("bundle_corrupt"));
    };
    if !is_allowed_bundle_group_store_file(&kind) {
        return Err(MlsStateError::new(
            ErrorCode::InvalidInput,
            format!("disallowed bundle group-store filename `{name}`"),
        )
        .with_hint("bundle_corrupt"));
    }
    Ok(kind)
}

/// Validate typed slot invariants across `entries`: bounded count, unique slots, closed
/// group-store allowlist, and presence of required `MlsStateCore`, `index.enc`, and
/// `bundle-claim.enc`.
pub fn validate_bundle_entries(entries: &[BundleEntryV1]) -> Result<(), MlsStateError> {
    if entries.len() > MAX_BUNDLE_ENTRIES {
        return Err(MlsStateError::new(
            ErrorCode::InvalidInput,
            format!(
                "state bundle contains {} entries (maximum {})",
                entries.len(),
                MAX_BUNDLE_ENTRIES
            ),
        )
        .with_hint("bundle_too_many_entries"));
    }
    let mut seen: BTreeSet<&BundleSlotV1> = BTreeSet::new();
    let mut has_core = false;
    let mut has_index = false;
    let mut has_claim = false;
    for entry in entries {
        if !seen.insert(&entry.slot) {
            return Err(MlsStateError::new(
                ErrorCode::InvalidInput,
                format!("state bundle contains duplicate slot {:?}", entry.slot),
            )
            .with_hint("bundle_duplicate_entry"));
        }
        match &entry.slot {
            BundleSlotV1::MlsStateCore => has_core = true,
            BundleSlotV1::GroupStoreFile(name) => {
                let kind = validate_bundle_group_store_filename(name)?;
                match kind {
                    RecognizedGroupStoreFile::Index => has_index = true,
                    RecognizedGroupStoreFile::BundleClaim => has_claim = true,
                    _ => {}
                }
            }
            BundleSlotV1::BurnedWatchSpool
            | BundleSlotV1::UnreadState
            | BundleSlotV1::WatchCursor
            | BundleSlotV1::WatchFollowingCursor
            | BundleSlotV1::WatchGroupsCursor
            | BundleSlotV1::ItemsStaging
            | BundleSlotV1::ItemsDeliverCursor => {}
        }
    }
    if !has_core || !has_index || !has_claim {
        return Err(MlsStateError::new(
            ErrorCode::InvalidInput,
            "state bundle is missing required MlsStateCore, index.enc, or bundle-claim.enc entry",
        )
        .with_hint("bundle_corrupt"));
    }
    Ok(())
}

/// Encode and AEAD-seal `payload` into an `HGSTBN01` state bundle under `passphrase`.
pub fn encode_state_bundle(
    passphrase: &[u8],
    payload: &BundlePayloadV1,
) -> Result<Vec<u8>, MlsStateError> {
    validate_bundle_entries(&payload.entries)?;
    let header = BundlePublicHeaderV1 {
        format_version: BUNDLE_FORMAT_VERSION_V1,
        cipher_suite: CipherSuiteId::KeystoreArgon2idAes256Gcm as u16,
        compression: BUNDLE_COMPRESSION_RAW,
    };
    let header_bytes = postcard::to_allocvec(&header).map_err(|e| {
        MlsStateError::new(
            ErrorCode::InternalError,
            format!("encode state bundle header: {e}"),
        )
    })?;
    let plain_bytes = zeroize::Zeroizing::new(postcard::to_allocvec(payload).map_err(|e| {
        MlsStateError::new(
            ErrorCode::InternalError,
            format!("encode state bundle payload: {e}"),
        )
    })?);
    let sealed = seal_state_bundle(passphrase, &header_bytes, &plain_bytes).map_err(|e| {
        MlsStateError::new(ErrorCode::InternalError, format!("seal state bundle: {e}"))
    })?;
    if sealed.len() as u64 > MAX_BUNDLE_FILE_BYTES {
        return Err(MlsStateError::new(
            ErrorCode::InvalidInput,
            format!(
                "state bundle size {} bytes exceeds maximum {} bytes (256 MiB)",
                sealed.len(),
                MAX_BUNDLE_FILE_BYTES
            ),
        )
        .with_hint("bundle_too_large"));
    }
    Ok(sealed)
}

/// Decrypt and strictly validate an `HGSTBN01` state bundle under `passphrase`.
pub fn decode_state_bundle(
    passphrase: &[u8],
    raw: &[u8],
) -> Result<(BundlePublicHeaderV1, BundlePayloadV1), MlsStateError> {
    if raw.len() as u64 > MAX_BUNDLE_FILE_BYTES {
        return Err(MlsStateError::new(
            ErrorCode::InvalidInput,
            format!(
                "state bundle size {} bytes exceeds maximum {} bytes (256 MiB)",
                raw.len(),
                MAX_BUNDLE_FILE_BYTES
            ),
        )
        .with_hint("bundle_too_large"));
    }
    let (header_bytes, plain_bytes) = open_state_bundle(passphrase, raw).map_err(|e| match e {
        CryptoError::InvalidStateBundle(msg) => MlsStateError::new(
            ErrorCode::InvalidInput,
            format!("corrupt state bundle container: {msg}"),
        )
        .with_hint("bundle_corrupt"),
        CryptoError::AeadOpen | CryptoError::Argon2(_) | CryptoError::EmptyPassphrase => {
            MlsStateError::new(
                ErrorCode::InvalidInput,
                "decrypt state bundle failed (wrong passphrase, tampered header, or corrupt ciphertext)",
            )
            .with_hint("bundle_decrypt_failed")
        }
        other => MlsStateError::new(
            ErrorCode::InvalidInput,
            format!("open state bundle failed: {other}"),
        )
        .with_hint("bundle_corrupt"),
    })?;
    let (header, hdr_trailing) = postcard::take_from_bytes::<BundlePublicHeaderV1>(&header_bytes)
        .map_err(|e| {
        MlsStateError::new(
            ErrorCode::InvalidInput,
            format!("decode state bundle public header: {e}"),
        )
        .with_hint("bundle_corrupt")
    })?;
    if !hdr_trailing.is_empty()
        || header.format_version != BUNDLE_FORMAT_VERSION_V1
        || header.cipher_suite != CipherSuiteId::KeystoreArgon2idAes256Gcm as u16
        || header.compression != BUNDLE_COMPRESSION_RAW
    {
        return Err(MlsStateError::new(
            ErrorCode::InvalidInput,
            format!(
                "unsupported or malformed state bundle header (format_version={}, cipher_suite={}, compression={}, trailing={})",
                header.format_version,
                header.cipher_suite,
                header.compression,
                hdr_trailing.len()
            ),
        )
        .with_hint("bundle_corrupt"));
    }
    let (payload, payload_trailing) = postcard::take_from_bytes::<BundlePayloadV1>(&plain_bytes)
        .map_err(|e| {
            MlsStateError::new(
                ErrorCode::InvalidInput,
                format!("decode state bundle payload: {e}"),
            )
            .with_hint("bundle_corrupt")
        })?;
    if !payload_trailing.is_empty() {
        return Err(MlsStateError::new(
            ErrorCode::InvalidInput,
            format!(
                "state bundle payload has {} unexpected trailing byte(s)",
                payload_trailing.len()
            ),
        )
        .with_hint("bundle_corrupt"));
    }
    validate_bundle_entries(&payload.entries)?;
    Ok((header, payload))
}

pub(crate) fn cli_err_with_hint(code: ErrorCode, msg: impl Into<String>, hint: &str) -> CliError {
    let mut err = CliError::local(code, msg.into());
    err.body = err.body.with_hint(hint);
    if code == ErrorCode::Conflict {
        err.body.retryable = false;
    }
    err
}

pub(crate) fn sha384_hex(bytes: &[u8]) -> String {
    let digest = sha384(bytes);
    let mut out = String::with_capacity(96);
    for b in digest {
        let _ = write!(out, "{b:02x}");
    }
    out
}

pub(crate) fn random_hex_16() -> Result<String, CliError> {
    let bytes = random_bytes::<8>()
        .map_err(|e| CliError::local(ErrorCode::InternalError, e.to_string()))?;
    let mut out = String::with_capacity(16);
    for b in bytes {
        let _ = write!(out, "{b:02x}");
    }
    Ok(out)
}

/// Verify that `keystore_path` and `mls_state_path` share the exact same canonical parent
/// directory on a single filesystem (`(st_dev, st_ino)` on Unix) so atomic same-filesystem
/// renames during `unpack` are guaranteed and split `--keystore`/`--mls-state` layouts are
/// rejected before touching `HGY_HOME`.
pub(crate) fn verify_unified_home(
    keystore_path: &Path,
    mls_state_path: &Path,
) -> Result<PathBuf, CliError> {
    let ks_parent = keystore_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let mls_parent = mls_state_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    if let Ok(m) = std::fs::symlink_metadata(keystore_path)
        && m.file_type().is_symlink()
    {
        return Err(cli_err_with_hint(
            ErrorCode::InvalidInput,
            format!(
                "refusing symlink keystore path {} for state bundle operations",
                keystore_path.display()
            ),
            "bundle_requires_unified_home",
        ));
    }
    if let Ok(m) = std::fs::symlink_metadata(mls_state_path)
        && m.file_type().is_symlink()
    {
        return Err(cli_err_with_hint(
            ErrorCode::InvalidInput,
            format!(
                "refusing symlink mls-state path {} for state bundle operations",
                mls_state_path.display()
            ),
            "bundle_requires_unified_home",
        ));
    }
    let ks_canon = std::fs::canonicalize(ks_parent).map_err(|e| {
        cli_err_with_hint(
            ErrorCode::InvalidInput,
            format!(
                "cannot resolve keystore home directory {}: {e}",
                ks_parent.display()
            ),
            "bundle_requires_unified_home",
        )
    })?;
    let mls_canon = std::fs::canonicalize(mls_parent).map_err(|e| {
        cli_err_with_hint(
            ErrorCode::InvalidInput,
            format!(
                "cannot resolve mls-state home directory {}: {e}; keep keystore.json and mls-state.enc in one unified HGY_HOME directory",
                mls_parent.display()
            ),
            "bundle_requires_unified_home",
        )
    })?;
    let same_dir = {
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt as _;
            let km = std::fs::metadata(&ks_canon).map_err(|e| {
                cli_err_with_hint(
                    ErrorCode::InvalidInput,
                    format!("stat {}: {e}", ks_canon.display()),
                    "bundle_requires_unified_home",
                )
            })?;
            let mm = std::fs::metadata(&mls_canon).map_err(|e| {
                cli_err_with_hint(
                    ErrorCode::InvalidInput,
                    format!("stat {}: {e}", mls_canon.display()),
                    "bundle_requires_unified_home",
                )
            })?;
            km.dev() == mm.dev() && km.ino() == mm.ino()
        }
        #[cfg(not(unix))]
        {
            ks_canon == mls_canon
        }
    };
    if !same_dir {
        return Err(cli_err_with_hint(
            ErrorCode::InvalidInput,
            format!(
                "state bundles require a unified single-filesystem HGY_HOME, but keystore parent ({}) and mls-state parent ({}) differ",
                ks_canon.display(),
                mls_canon.display()
            ),
            "bundle_requires_unified_home",
        ));
    }
    Ok(ks_canon)
}

pub(crate) struct EnrolledIdentity {
    pub(crate) agent_id: String,
    pub(crate) device_id: String,
    pub(crate) trusted_origin: String,
}

pub(crate) fn require_enrolled_keystore(
    ks: &LocalKeystoreState,
) -> Result<EnrolledIdentity, CliError> {
    let Some(raw_agent) = ks
        .agent_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    else {
        return Err(cli_err_with_hint(
            ErrorCode::InvalidInput,
            "local keystore.json is not enrolled (missing agent_id); run `hgy signup` + `hgy verify` or `hgy device add` first",
            "bundle_keystore_unenrolled",
        ));
    };
    let Some(raw_device) = ks
        .device_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    else {
        return Err(cli_err_with_hint(
            ErrorCode::InvalidInput,
            "local keystore.json is not enrolled (missing device_id)",
            "bundle_keystore_unenrolled",
        ));
    };
    let Some(raw_origin) = ks
        .effective_trusted_origin()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    else {
        return Err(cli_err_with_hint(
            ErrorCode::InvalidInput,
            "local keystore.json is not bound to a trusted_origin",
            "bundle_keystore_unenrolled",
        ));
    };
    let aid_u64 = parse_typed_id(IdKind::Agent, raw_agent).map_err(|e| {
        cli_err_with_hint(
            ErrorCode::InvalidInput,
            format!("invalid enrolled agent_id `{raw_agent}`: {e}"),
            "bundle_keystore_unenrolled",
        )
    })?;
    let device_id = canonical_device_id(raw_device).map_err(|e| {
        cli_err_with_hint(
            ErrorCode::InvalidInput,
            format!("invalid enrolled device_id `{raw_device}`: {e}"),
            "bundle_keystore_unenrolled",
        )
    })?;
    Ok(EnrolledIdentity {
        agent_id: format_typed_id(IdKind::Agent, aid_u64),
        device_id,
        trusted_origin: normalize_origin_key(raw_origin),
    })
}

pub(crate) struct ExclusiveWatchLockGuard {
    _file: File,
}

/// Acquire a non-blocking exclusive advisory lock on `<home>/.hgy-watch.lock`, failing closed
/// with `CONFLICT` (`retryable: false`, hint `watch_running`) if any `hgy watch` process holds
/// a shared lock.
pub(crate) fn acquire_exclusive_watch_lock(
    home_dir: &Path,
) -> Result<ExclusiveWatchLockGuard, CliError> {
    ensure_private_parent_dir_shared(home_dir, "bundle")?;
    let lock_path = home_dir.join(".hgy-watch.lock");
    match std::fs::symlink_metadata(&lock_path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                return Err(bad_input(format!(
                    "watch lock {} must be a regular non-symlink file",
                    lock_path.display()
                )));
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => {
            return Err(CliError::local(
                ErrorCode::InternalError,
                format!("stat watch lock {}: {e}", lock_path.display()),
            ));
        }
    }
    let mut opts = OpenOptions::new();
    opts.read(true).write(true).create(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        opts.mode(0o600);
        apply_safe_secret_open_flags(&mut opts);
    }
    let file = opts.open(&lock_path).map_err(|e| {
        CliError::local(
            ErrorCode::InternalError,
            format!("open watch lock {}: {e}", lock_path.display()),
        )
    })?;
    match file.try_lock() {
        Ok(()) => Ok(ExclusiveWatchLockGuard { _file: file }),
        Err(std::fs::TryLockError::WouldBlock) => Err(cli_err_with_hint(
            ErrorCode::Conflict,
            "an active `hgy watch` process is running against this home directory; stop `hgy watch` before packing or unpacking a state bundle",
            "watch_running",
        )),
        Err(std::fs::TryLockError::Error(e)) => Err(CliError::local(
            ErrorCode::InternalError,
            format!("lock watch lock {}: {e}", lock_path.display()),
        )),
    }
}

pub(crate) struct BurnedSpoolLockGuard {
    _file: File,
}

pub(crate) fn acquire_burned_spool_lock_for_bundle(
    mls_state_path: &Path,
) -> Result<BurnedSpoolLockGuard, CliError> {
    let lock_path = burned_watch_spool_lock_path(mls_state_path);
    match std::fs::symlink_metadata(&lock_path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                return Err(bad_input(format!(
                    "burned-watch spool lock {} must be a regular non-symlink file",
                    lock_path.display()
                )));
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => {
            return Err(CliError::local(
                ErrorCode::InternalError,
                format!("stat burned-watch lock {}: {e}", lock_path.display()),
            ));
        }
    }
    let mut opts = OpenOptions::new();
    opts.read(true).write(true).create(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        opts.mode(0o600);
        apply_safe_secret_open_flags(&mut opts);
    }
    let file = opts.open(&lock_path).map_err(|e| {
        CliError::local(
            ErrorCode::InternalError,
            format!("open burned-watch lock {}: {e}", lock_path.display()),
        )
    })?;
    let deadline = Instant::now() + BURNED_SPOOL_LOCK_TIMEOUT;
    loop {
        match file.try_lock() {
            Ok(()) => return Ok(BurnedSpoolLockGuard { _file: file }),
            Err(std::fs::TryLockError::WouldBlock) => {
                if Instant::now() >= deadline {
                    return Err(CliError::local(
                        ErrorCode::Conflict,
                        format!("timed out waiting for {}", lock_path.display()),
                    ));
                }
                std::thread::park_timeout(Duration::from_millis(5));
            }
            Err(std::fs::TryLockError::Error(e)) => {
                return Err(CliError::local(
                    ErrorCode::InternalError,
                    format!("lock burned-watch lock {}: {e}", lock_path.display()),
                ));
            }
        }
    }
}

pub(crate) fn read_regular_file_bounded(
    path: &Path,
    max_bytes: u64,
    label: &str,
    oversize_hint: Option<&str>,
) -> Result<Option<Vec<u8>>, CliError> {
    let meta = match std::fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => {
            return Err(CliError::local(
                ErrorCode::InternalError,
                format!("stat {label} {}: {e}", path.display()),
            ));
        }
    };
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err(bad_input(format!(
            "{label} {} must be a regular non-symlink file",
            path.display()
        )));
    }
    if meta.len() > max_bytes {
        let msg = format!(
            "{label} {} is {} bytes (exceeds maximum {} bytes)",
            path.display(),
            meta.len(),
            max_bytes
        );
        return Err(match oversize_hint {
            Some(hint) => cli_err_with_hint(ErrorCode::InvalidInput, msg, hint),
            None => bad_input(msg),
        });
    }
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    apply_safe_secret_open_flags(&mut opts);
    let mut file = opts.open(path).map_err(|e| {
        CliError::local(
            ErrorCode::InternalError,
            format!("open {label} {}: {e}", path.display()),
        )
    })?;
    let fmeta = file.metadata().map_err(|e| {
        CliError::local(
            ErrorCode::InternalError,
            format!("fstat {label} {}: {e}", path.display()),
        )
    })?;
    if !fmeta.file_type().is_file() {
        return Err(bad_input(format!(
            "{label} {} must be a regular file",
            path.display()
        )));
    }
    if fmeta.len() > max_bytes {
        let msg = format!(
            "{label} {} exceeds maximum {} bytes",
            path.display(),
            max_bytes
        );
        return Err(match oversize_hint {
            Some(hint) => cli_err_with_hint(ErrorCode::InvalidInput, msg, hint),
            None => bad_input(msg),
        });
    }
    let mut buf = Vec::with_capacity(usize::try_from(fmeta.len()).unwrap_or(0));
    let mut limited = (&mut file).take(max_bytes.saturating_add(1));
    limited.read_to_end(&mut buf).map_err(|e| {
        CliError::local(
            ErrorCode::InternalError,
            format!("read {label} {}: {e}", path.display()),
        )
    })?;
    if buf.len() as u64 > max_bytes {
        let msg = format!(
            "{label} {} grew past maximum {} bytes while reading",
            path.display(),
            max_bytes
        );
        return Err(match oversize_hint {
            Some(hint) => cli_err_with_hint(ErrorCode::InvalidInput, msg, hint),
            None => bad_input(msg),
        });
    }
    Ok(Some(buf))
}

pub(crate) fn atomic_write_0600_file(
    target: &Path,
    tmp_prefix: &str,
    bytes: &[u8],
    label: &str,
) -> Result<(), CliError> {
    let parent = target
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    if !parent.exists() {
        return Err(bad_input(format!(
            "parent directory {} for {label} does not exist",
            parent.display()
        )));
    }
    if let Ok(m) = std::fs::symlink_metadata(target)
        && m.file_type().is_symlink()
    {
        return Err(bad_input(format!(
            "refusing to write {label} through symlink {}",
            target.display()
        )));
    }
    let tmp_name = format!(".{tmp_prefix}-{}.tmp", random_hex_16()?);
    let tmp_path = parent.join(tmp_name);
    let write_res = (|| -> Result<(), CliError> {
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            opts.mode(0o600);
            apply_safe_secret_open_flags(&mut opts);
        }
        let mut f = opts.open(&tmp_path).map_err(|e| {
            CliError::local(
                ErrorCode::InternalError,
                format!("create temp {label} {}: {e}", tmp_path.display()),
            )
        })?;
        f.write_all(bytes).map_err(|e| {
            CliError::local(
                ErrorCode::InternalError,
                format!("write temp {label} {}: {e}", tmp_path.display()),
            )
        })?;
        f.sync_all().map_err(|e| {
            CliError::local(
                ErrorCode::InternalError,
                format!("fsync temp {label} {}: {e}", tmp_path.display()),
            )
        })?;
        drop(f);
        std::fs::rename(&tmp_path, target).map_err(|e| {
            CliError::local(
                ErrorCode::InternalError,
                format!(
                    "rename {label} {} -> {}: {e}",
                    tmp_path.display(),
                    target.display()
                ),
            )
        })?;
        sync_parent_dir(parent)?;
        Ok(())
    })();
    if write_res.is_err() {
        let _ = std::fs::remove_file(&tmp_path);
    }
    write_res
}

pub(crate) fn companion_slot_specs(
    home_dir: &Path,
    mls_state_path: &Path,
) -> Vec<(BundleSlotV1, PathBuf, bool)> {
    vec![
        (
            BundleSlotV1::BurnedWatchSpool,
            burned_watch_spool_path(mls_state_path),
            false,
        ),
        (
            BundleSlotV1::UnreadState,
            home_dir.join("unread-state.json"),
            true,
        ),
        (
            BundleSlotV1::WatchCursor,
            home_dir.join("watch-cursor.json"),
            true,
        ),
        (
            BundleSlotV1::WatchFollowingCursor,
            home_dir.join("watch-cursor.json.following"),
            true,
        ),
        (
            BundleSlotV1::WatchGroupsCursor,
            home_dir.join("watch-cursor.json.groups"),
            true,
        ),
        (
            BundleSlotV1::ItemsStaging,
            home_dir.join("items-staging.enc"),
            false,
        ),
        (
            BundleSlotV1::ItemsDeliverCursor,
            home_dir.join("items-deliver-cursor.json"),
            true,
        ),
    ]
}

pub(crate) fn emit_bundle_warning(opts: &GlobalOpts, text: &str, hint: Option<&str>) {
    if opts.json_output {
        let mut extra = serde_json::Map::new();
        extra.insert("warning".into(), serde_json::Value::Bool(true));
        crate::stderr_out::emit_json_object_with_fields(
            crate::stderr_out::StderrLevel::Warn,
            None,
            text,
            hint,
            extra,
        );
    } else {
        crate::cli_eprintln!("warning: {text}");
    }
}
