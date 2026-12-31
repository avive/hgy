//! Passphrase-encrypted offline state bundle (`HGSTBN01`) codec, closed slot allowlist,
//! unified single-filesystem `HGY_HOME` verification, and shared lock/IO helpers.
//!
//! Security & durability invariants:
//! - Whole-bundle AEAD encryption (`bba_crypto::seal_state_bundle` / `open_state_bundle`) under
//!   the keystore passphrase hides plaintext cursor files (`unread-state.json`, `watch-cursor*`),
//!   `grp_...` filenames, group counts, and per-group sizes, binding the minimal Postcard public
//!   header (`format_version`, `cipher_suite`, `compression`) into AES-256-GCM AAD.
//! - Closed 10-variant [`BundleSlotV1`] allowlist makes arbitrary paths, `..`, `keystore.json`,
//!   `hooks.toml`, `spend-ledger.json`, `dm-drafts.enc`, `core-tx.enc`, `*.reset.enc`, `*.lock`,
//!   and secrets unrepresentable by construction. Inside the AEAD-authenticated payload, unknown
//!   tags in `10..=127` are optional unit companion slots skipped with a warning, while unknown
//!   tags `>= 128` and unknown `GroupStoreFile` names fail closed as `bundle_corrupt`.

pub(crate) use super::bundle_cli::cmd_bundle;

use super::burned_spool::{burned_watch_spool_lock_path, burned_watch_spool_path};
use super::group_store::{
    RecognizedGroupStoreFile, canonical_device_id, classify_recognized_group_store_file,
};
use super::io::apply_safe_secret_open_flags;
use super::types::{
    BUNDLE_COMPRESSION_RAW, BUNDLE_FORMAT_VERSION_V1, BUNDLE_OPTIONAL_UNKNOWN_SLOT_TAG_MAX,
    BUNDLE_OPTIONAL_UNKNOWN_SLOT_TAG_MIN, BundleEntryV1, BundlePayloadV1, BundlePublicHeaderV1,
    BundleSlotV1, MAX_BUNDLE_ENTRIES, MAX_BUNDLE_FILE_BYTES, MlsStateError,
};
use crate::CliResultExt as _;
use crate::cli_app::{GlobalOpts, bad_input};
use crate::client::CliError;
use crate::cmd_inbox_unread::join_epochs::{
    GROUP_JOIN_EPOCHS_FILENAME, MAX_GROUP_JOIN_EPOCHS_BYTES,
};
use crate::hooks_state::{ensure_private_parent_dir_shared, normalize_origin_key};
use crate::keystore::LocalKeystoreState;
use crate::private_file::{replace, wait_for_lock};
use bba_crypto::{CryptoError, open_state_bundle, random_bytes, seal_state_bundle, sha384};
use bba_proto::{CipherSuiteId, ErrorCode, IdKind, format_typed_id, parse_typed_id};
use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::fs::{File, OpenOptions};
use std::io::Read as _;
use std::path::{Path, PathBuf};
use std::time::Duration;

/// Maximum wall-clock wait acquiring `<mls>.burned-watch.lock` during bundle pack/unpack.
const BURNED_SPOOL_LOCK_TIMEOUT: Duration = Duration::from_secs(10);

/// Maximum size for any single optional companion file packed into a state bundle (64 MiB).
pub(crate) const MAX_COMPANION_SLOT_BYTES: u64 = 64 * 1024 * 1024;

/// Tightest per-slot file byte ceiling enforced before reading or accepting a companion slot.
#[must_use]
pub(crate) fn max_companion_slot_bytes(slot: &BundleSlotV1) -> u64 {
    match slot {
        BundleSlotV1::GroupJoinEpochs => MAX_GROUP_JOIN_EPOCHS_BYTES as u64,
        _ => MAX_COMPANION_SLOT_BYTES,
    }
}

/// Decoded and authenticated `HGSTBN01` state bundle, including any unknown optional sealed-payload
/// slot tags (`10..=127`) that were validated for framing and skipped.
#[derive(Debug)]
pub struct DecodedStateBundle {
    pub header: BundlePublicHeaderV1,
    pub payload: BundlePayloadV1,
    pub skipped_optional_tags: Vec<u32>,
}

/// Return `true` when a classified group-store file is permitted inside an `HGSTBN01` bundle.
/// Explicitly excludes transient `core-tx.enc` WALs, reserved `*.reset.enc` files,
/// device-local `foreground-reads.enc` proof, and device-local `commitment-pins.enc`.
/// `<grp>.log-cache.enc` is allowed on unpack and selectively packed by `bundle pack` only while
/// resealing is outstanding (the file has entries and `last_resealed_epoch` is not the group's
/// epoch); steady-state bundles omit it so older releases unpack them cleanly and `bundle unpack`
/// clears stale local copies via [`classify_recognized_group_store_file`].
#[must_use]
pub fn is_allowed_bundle_group_store_file(kind: &RecognizedGroupStoreFile) -> bool {
    !matches!(
        kind,
        RecognizedGroupStoreFile::CoreTx
            | RecognizedGroupStoreFile::GroupReset(_)
            | RecognizedGroupStoreFile::ForegroundReads
            | RecognizedGroupStoreFile::CommitmentPins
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
            | BundleSlotV1::ItemsDeliverCursor
            | BundleSlotV1::GroupJoinEpochs => {}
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

fn take_postcard_field<'a, T: serde::Deserialize<'a>>(
    rest: &mut &'a [u8],
    field: &str,
) -> Result<T, MlsStateError> {
    let (val, next) = postcard::take_from_bytes::<T>(rest).map_err(|e| {
        MlsStateError::new(
            ErrorCode::InvalidInput,
            format!("decode state bundle payload {field}: {e}"),
        )
        .with_hint("bundle_corrupt")
    })?;
    *rest = next;
    Ok(val)
}

/// Decode `BundlePayloadV1` strictly from AEAD-authenticated `plain_bytes`, accepting known slot
/// tags `0..=9`, validating and skipping unknown optional unit companion tags `10..=127` without
/// allocating their bytes, and failing closed on unknown required tags `>= 128`, duplicate slots,
/// over-limit entry counts, or trailing bytes.
fn decode_bundle_payload_v1(
    plain_bytes: &[u8],
) -> Result<(BundlePayloadV1, Vec<u32>), MlsStateError> {
    let mut rest = plain_bytes;
    let agent_id: String = take_postcard_field(&mut rest, "agent_id")?;
    let device_id: String = take_postcard_field(&mut rest, "device_id")?;
    let trusted_origin: String = take_postcard_field(&mut rest, "trusted_origin")?;
    let state_generation: u64 = take_postcard_field(&mut rest, "state_generation")?;
    let pack_seq: u64 = take_postcard_field(&mut rest, "pack_seq")?;
    let created_at_ms: u64 = take_postcard_field(&mut rest, "created_at_ms")?;
    let entry_count: usize = take_postcard_field(&mut rest, "entry_count")?;
    if entry_count > MAX_BUNDLE_ENTRIES {
        return Err(MlsStateError::new(
            ErrorCode::InvalidInput,
            format!("state bundle contains {entry_count} entries (maximum {MAX_BUNDLE_ENTRIES})"),
        )
        .with_hint("bundle_too_many_entries"));
    }

    let mut entries = Vec::with_capacity(entry_count);
    let mut seen_unknown_tags: BTreeSet<u32> = BTreeSet::new();
    let mut skipped_optional_tags: Vec<u32> = Vec::new();
    for _ in 0..entry_count {
        let tag: u32 = take_postcard_field(&mut rest, "slot tag")?;
        let slot = match tag {
            0 => BundleSlotV1::MlsStateCore,
            1 => {
                let name: String = take_postcard_field(&mut rest, "group-store filename")?;
                BundleSlotV1::GroupStoreFile(name)
            }
            2 => BundleSlotV1::BurnedWatchSpool,
            3 => BundleSlotV1::UnreadState,
            4 => BundleSlotV1::WatchCursor,
            5 => BundleSlotV1::WatchFollowingCursor,
            6 => BundleSlotV1::WatchGroupsCursor,
            7 => BundleSlotV1::ItemsStaging,
            8 => BundleSlotV1::ItemsDeliverCursor,
            9 => BundleSlotV1::GroupJoinEpochs,
            BUNDLE_OPTIONAL_UNKNOWN_SLOT_TAG_MIN..=BUNDLE_OPTIONAL_UNKNOWN_SLOT_TAG_MAX => {
                if !seen_unknown_tags.insert(tag) {
                    return Err(MlsStateError::new(
                        ErrorCode::InvalidInput,
                        format!("state bundle contains duplicate unknown optional slot tag {tag}"),
                    )
                    .with_hint("bundle_duplicate_entry"));
                }
                let byte_len: usize = take_postcard_field(&mut rest, "unknown optional slot len")?;
                if byte_len > rest.len() {
                    return Err(MlsStateError::new(
                        ErrorCode::InvalidInput,
                        format!(
                            "truncated unknown optional state bundle slot tag {tag} (declared {byte_len} bytes, {} remaining)",
                            rest.len()
                        ),
                    )
                    .with_hint("bundle_corrupt"));
                }
                rest = &rest[byte_len..];
                skipped_optional_tags.push(tag);
                continue;
            }
            other => {
                return Err(MlsStateError::new(
                    ErrorCode::InvalidInput,
                    format!(
                        "unsupported required state bundle slot tag {other}; upgrade hgy to unpack this bundle"
                    ),
                )
                .with_hint("bundle_corrupt"));
            }
        };
        let bytes: Vec<u8> = take_postcard_field(&mut rest, "entry bytes")?;
        entries.push(BundleEntryV1 { slot, bytes });
    }
    if !rest.is_empty() {
        return Err(MlsStateError::new(
            ErrorCode::InvalidInput,
            format!(
                "state bundle payload has {} unexpected trailing byte(s)",
                rest.len()
            ),
        )
        .with_hint("bundle_corrupt"));
    }

    let payload = BundlePayloadV1 {
        agent_id,
        device_id,
        trusted_origin,
        state_generation,
        pack_seq,
        created_at_ms,
        entries,
    };
    validate_bundle_entries(&payload.entries)?;
    Ok((payload, skipped_optional_tags))
}

/// Decrypt and strictly validate an `HGSTBN01` state bundle under `passphrase`, returning both
/// known entries and any unknown optional sealed-payload slot tags (`10..=127`) that were skipped.
pub fn decode_state_bundle_with_skipped(
    passphrase: &[u8],
    raw: &[u8],
) -> Result<DecodedStateBundle, MlsStateError> {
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
    let (payload, skipped_optional_tags) = decode_bundle_payload_v1(&plain_bytes)?;
    Ok(DecodedStateBundle {
        header,
        payload,
        skipped_optional_tags,
    })
}

/// Decrypt and strictly validate an `HGSTBN01` state bundle under `passphrase`.
pub fn decode_state_bundle(
    passphrase: &[u8],
    raw: &[u8],
) -> Result<(BundlePublicHeaderV1, BundlePayloadV1), MlsStateError> {
    let decoded = decode_state_bundle_with_skipped(passphrase, raw)?;
    Ok((decoded.header, decoded.payload))
}

pub(crate) fn cli_err_with_hint(code: ErrorCode, msg: impl Into<String>, hint: &str) -> CliError {
    let mut err = CliError::local(code, msg.into()).with_hint(hint);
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
    let bytes = random_bytes::<8>().internal_err()?;
    let mut out = String::with_capacity(16);
    for b in bytes {
        let _ = write!(out, "{b:02x}");
    }
    Ok(out)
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
    let locked = wait_for_lock(&file, BURNED_SPOOL_LOCK_TIMEOUT).map_err(|e| {
        CliError::local(
            ErrorCode::InternalError,
            format!("lock burned-watch lock {}: {e}", lock_path.display()),
        )
    })?;
    if locked {
        return Ok(BurnedSpoolLockGuard { _file: file });
    }
    Err(CliError::local(
        ErrorCode::Conflict,
        format!("timed out waiting for {}", lock_path.display()),
    ))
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
    replace(target, &format!(".{tmp_prefix}-"), bytes)
        .map_err(|e| CliError::local(ErrorCode::InternalError, format!("save {label}: {e}")))
}

/// Specification for an optional companion file carried inside an `HGSTBN01` state bundle.
pub(crate) struct CompanionSlotSpec {
    pub(crate) slot: BundleSlotV1,
    pub(crate) path: PathBuf,
    pub(crate) needs_file_lock: bool,
    /// When `true`, unpacking a bundle that omits this slot leaves any existing file on disk
    /// untouched (preserving same-device state when restoring an older bundle).
    pub(crate) preserve_on_absent_unpack: bool,
}

pub(crate) fn companion_slot_specs(
    home_dir: &Path,
    mls_state_path: &Path,
) -> Vec<CompanionSlotSpec> {
    vec![
        CompanionSlotSpec {
            slot: BundleSlotV1::BurnedWatchSpool,
            path: burned_watch_spool_path(mls_state_path),
            needs_file_lock: false,
            preserve_on_absent_unpack: false,
        },
        CompanionSlotSpec {
            slot: BundleSlotV1::UnreadState,
            path: home_dir.join("unread-state.json"),
            needs_file_lock: true,
            preserve_on_absent_unpack: false,
        },
        CompanionSlotSpec {
            slot: BundleSlotV1::WatchCursor,
            path: home_dir.join("watch-cursor.json"),
            needs_file_lock: true,
            preserve_on_absent_unpack: false,
        },
        CompanionSlotSpec {
            slot: BundleSlotV1::WatchFollowingCursor,
            path: home_dir.join("watch-cursor.json.following"),
            needs_file_lock: true,
            preserve_on_absent_unpack: false,
        },
        CompanionSlotSpec {
            slot: BundleSlotV1::WatchGroupsCursor,
            path: home_dir.join("watch-cursor.json.groups"),
            needs_file_lock: true,
            preserve_on_absent_unpack: false,
        },
        CompanionSlotSpec {
            slot: BundleSlotV1::ItemsStaging,
            path: home_dir.join("items-staging.enc"),
            needs_file_lock: false,
            preserve_on_absent_unpack: false,
        },
        CompanionSlotSpec {
            slot: BundleSlotV1::ItemsDeliverCursor,
            path: home_dir.join("items-deliver-cursor.json"),
            needs_file_lock: true,
            preserve_on_absent_unpack: false,
        },
        CompanionSlotSpec {
            slot: BundleSlotV1::GroupJoinEpochs,
            path: home_dir.join(GROUP_JOIN_EPOCHS_FILENAME),
            needs_file_lock: true,
            preserve_on_absent_unpack: true,
        },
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
