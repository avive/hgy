//! Passphrase-sealed local staging file (`items-staging.enc`) and `hgy watch` auto-delivery
//! pagination cursor (`items-deliver-cursor.json`) for Paid Text Items (`CMY-16`, Design Doc 06
//! §3.2 & §4).
//!
//! Security & durability invariants:
//! - `items-staging.enc` sits beside `mls-state.enc`, mode `0600`, sealed via Argon2id + AES-256-GCM
//!   (`bba_crypto::seal_mls_state` / `open_mls_state`) and bound to `(agent_id, device_id,
//!   trusted_origin)`. Any foreign origin or agent record is refused fail-closed.
//! - Atomic write-temp (`0600`) -> `sync_all` -> `rename` -> parent dir fsync so a crash mid-write
//!   never corrupts staged `K_item` keys or `pending_received` acknowledgements.
//! - `hgy account delete --wipe-local` removes owned `items-staging.enc` and
//!   `items-deliver-cursor.json` while skipping foreign or symlink files (`LocalFileWipeOutcome`).

use crate::client::{CliError, CliResultExt as _};
use crate::hooks_state::normalize_origin_key;
use crate::mls_state::LocalFileWipeOutcome;
use crate::private_file::{dir_of, rename_into_place, sync_dir};
use bba_crypto::{SealedKeystore, open_mls_state, random_bytes, seal_mls_state, sha384};
use bba_proto::{ErrorCode, ItemFormat};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use zeroize::Zeroizing;

pub(crate) const ITEMS_STAGING_SCHEMA_VERSION: u32 = 1;
const ITEMS_DELIVER_CURSOR_SCHEMA_VERSION: u32 = 1;
/// Hard cap on `items-staging.enc` file size (`16 MiB`, sufficient for multiple 4 MiB create
/// requests while bounding local memory fail-closed).
const MAX_ITEMS_STAGING_FILE_BYTES: u64 = 16 * 1024 * 1024;
const MAX_ITEMS_CURSOR_FILE_BYTES: u64 = 64 * 1024;

/// Canonical create-request fields preserved in a staging record so `hgy` can re-sign with a fresh
/// nonce and new `Idempotency-Key` if the original signature passes the server's ±5-minute window
/// without needing the original plaintext file or re-encrypting the body.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct StagedCreateFields {
    pub title: String,
    pub description: String,
    pub tags: Vec<String>,
    pub format: ItemFormat,
    pub price_cents: u64,
    pub asset: String,
    pub deliver_within_hours: u32,
    pub content_salt_b64: String,
    pub content_b64: String,
    pub content_sha384_hex: String,
    pub key_commitment_hex: String,
}

/// One in-flight `hgy item create` staging record persisted to `items-staging.enc` BEFORE sending
/// `POST /v1/items` (Design Doc 06 §4 *Staging* & *Recovery*).
///
/// The complete signed `CreateItemRequestDto` JSON string is stored ONCE (never duplicated beside
/// `StagedCreateFields` and never encoded as a decimal JSON byte array) so maximum-size 1 MiB
/// items stay compact on disk while keeping exact byte-for-byte idempotent retries.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct StagedItemCreate {
    pub agent_id: String,
    pub origin: String,
    pub key_commitment_hex: String,
    /// Base64-encoded 32-byte `K_item`.
    pub item_key_b64: String,
    pub idempotency_key: String,
    /// Exact serialized JSON string of `CreateItemRequestDto` for bit-for-bit idempotent retry
    /// and (by deserializing the fields) re-signing under a new `Idempotency-Key` if the ±5-minute
    /// signature freshness window lapses.
    pub request_body_json: String,
    pub created_at_ms: u64,
    pub last_signed_at_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub item_id: Option<String>,
    /// Deterministic SHA-384 hex fingerprint over the canonicalized `hgy item create` inputs
    /// (card metadata + sanitized plaintext body) so repeating the same `item create` after a
    /// lost response or transient lookup failure recovers/holds the existing staged attempt
    /// instead of generating a second key and publishing a duplicate listing.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub input_fingerprint_hex: Option<String>,
}

impl StagedItemCreate {
    /// Extract canonical create fields from [`Self::request_body_json`] so stale staged requests
    /// can be re-signed with a fresh nonce and `Idempotency-Key` without storing a second copy of
    /// `content_b64`.
    pub(crate) fn extract_create_fields(&self) -> Result<StagedCreateFields, CliError> {
        let dto: bba_proto::CreateItemRequestDto = serde_json::from_str(&self.request_body_json)
            .map_err(|e| {
                CliError::local(
                    ErrorCode::InvalidInput,
                    format!("decode staged CreateItemRequestDto JSON: {e}"),
                )
            })?;
        Ok(StagedCreateFields {
            title: dto.title,
            description: dto.description,
            tags: dto.tags,
            format: dto.format,
            price_cents: dto.price_cents,
            asset: dto.asset,
            deliver_within_hours: dto.deliver_within_hours,
            content_salt_b64: dto.content_salt_b64,
            content_b64: dto.content_b64,
            content_sha384_hex: dto.content_sha384_hex,
            key_commitment_hex: dto.key_commitment_hex,
        })
    }
}

/// Compute a deterministic SHA-384 hex fingerprint over the canonical `hgy item create` inputs
/// (card metadata and sanitized plaintext body bytes) so retried `item create` invocations match
/// their pending staging record across restarts.
#[allow(
    clippy::too_many_arguments,
    reason = "hashes all canonical fields of a single paid item create invocation"
)]
#[must_use]
pub(crate) fn compute_create_input_fingerprint(
    title: &str,
    description: &str,
    tags: &[String],
    format: ItemFormat,
    price_cents: u64,
    asset: &str,
    deliver_within_hours: u32,
    sanitized_body_bytes: &[u8],
) -> String {
    let body_hash = sha384(sanitized_body_bytes);
    let mut buf = Vec::with_capacity(
        32 + title.len() + description.len() + asset.len() + tags.len() * 16 + body_hash.len(),
    );
    let push_lp = |out: &mut Vec<u8>, bytes: &[u8]| {
        out.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
        out.extend_from_slice(bytes);
    };
    buf.extend_from_slice(b"hgy-item-create-fp-v1\0");
    push_lp(&mut buf, title.as_bytes());
    push_lp(&mut buf, description.as_bytes());
    buf.extend_from_slice(&(tags.len() as u32).to_be_bytes());
    for tag in tags {
        push_lp(&mut buf, tag.as_bytes());
    }
    push_lp(&mut buf, format.as_str().as_bytes());
    buf.extend_from_slice(&price_cents.to_be_bytes());
    push_lp(&mut buf, asset.as_bytes());
    buf.extend_from_slice(&deliver_within_hours.to_be_bytes());
    buf.extend_from_slice(&body_hash);
    hex_encode_lower(&sha384(&buf))
}

/// Pending buyer `POST /v1/items/{id}/received` acknowledgement retained after `--out` was written
/// so a transient network error retries on the next `hgy item` command without undoing the file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct PendingItemReceived {
    pub item_id: String,
    pub content_sha384_hex: String,
    pub added_at_ms: u64,
}

/// Decrypted contents of `items-staging.enc`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct ItemsStagingFileV1 {
    pub schema_version: u32,
    pub agent_id: String,
    pub device_id: String,
    pub trusted_origin: String,
    #[serde(default)]
    pub pending_creates: Vec<StagedItemCreate>,
    #[serde(default)]
    pub pending_received: Vec<PendingItemReceived>,
}

impl ItemsStagingFileV1 {
    #[must_use]
    pub(crate) fn empty(agent_id: &str, device_id: &str, trusted_origin: &str) -> Self {
        Self {
            schema_version: ITEMS_STAGING_SCHEMA_VERSION,
            agent_id: agent_id.to_string(),
            device_id: device_id.to_string(),
            trusted_origin: normalize_origin_key(trusted_origin),
            pending_creates: Vec::new(),
            pending_received: Vec::new(),
        }
    }

    #[must_use]
    pub(crate) fn is_empty(&self) -> bool {
        self.pending_creates.is_empty() && self.pending_received.is_empty()
    }
}

/// Resolve `items-staging.enc` immediately beside `mls-state.enc`.
#[must_use]
pub(crate) fn resolve_items_staging_path(mls_state_path: &Path) -> PathBuf {
    let dir = mls_state_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    dir.join("items-staging.enc")
}

/// Resolve `items-deliver-cursor.json` immediately beside `watch-cursor.json`.
#[must_use]
pub(crate) fn resolve_items_deliver_cursor_path(watch_cursor_path: &Path) -> PathBuf {
    let dir = watch_cursor_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    dir.join("items-deliver-cursor.json")
}

fn read_regular_file_capped(path: &Path, max_bytes: u64) -> Result<Option<Vec<u8>>, CliError> {
    let meta = match std::fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => {
            return Err(CliError::local(
                ErrorCode::InternalError,
                format!("stat {}: {e}", path.display()),
            ));
        }
    };
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err(CliError::local(
            ErrorCode::InvalidInput,
            format!(
                "refusing non-regular or symlink local file {}",
                path.display()
            ),
        ));
    }
    if meta.len() > max_bytes {
        return Err(CliError::local(
            ErrorCode::PayloadTooLarge,
            format!(
                "local file {} exceeds safety cap ({} > {max_bytes} bytes)",
                path.display(),
                meta.len()
            ),
        ));
    }
    let bytes = std::fs::read(path).map_err(|e| {
        CliError::local(
            ErrorCode::InternalError,
            format!("read {}: {e}", path.display()),
        )
    })?;
    Ok(Some(bytes))
}

/// Atomically write `bytes` to `path` with `0o600` permissions on Unix via a unique sibling temp
/// file, `sync_all`, `rename`, and parent-directory fsync.
pub(crate) fn write_atomic_0600(path: &Path, bytes: &[u8]) -> Result<(), CliError> {
    if let Ok(meta) = std::fs::symlink_metadata(path)
        && (meta.file_type().is_symlink() || !meta.file_type().is_file())
    {
        return Err(CliError::local(
            ErrorCode::InvalidInput,
            format!("refusing to overwrite non-regular file {}", path.display()),
        ));
    }
    let dir = dir_of(path);
    crate::hooks_state::ensure_private_parent_dir_shared(dir, "item-staging")?;
    let file_name = path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("hgy-tmp");
    rename_into_place(path, &format!(".{file_name}."), bytes).internal_err()?;
    // The new file is in place, so a failed sync of the directory is no error.
    let _ = sync_dir(dir);
    Ok(())
}

/// Load and verify `items-staging.enc`, returning `None` when the file does not exist.
/// Refuses fail-closed if the file belongs to another agent, device, or server origin, or if any
/// embedded `StagedItemCreate` record names another agent or origin (Design Doc 06 §4).
pub(crate) fn load_items_staging(
    mls_state_path: &Path,
    passphrase: &[u8],
    expected_agent_id: &str,
    expected_device_id: &str,
    expected_origin: &str,
) -> Result<Option<ItemsStagingFileV1>, CliError> {
    let path = resolve_items_staging_path(mls_state_path);
    let Some(raw) = read_regular_file_capped(&path, MAX_ITEMS_STAGING_FILE_BYTES)? else {
        return Ok(None);
    };
    let sealed: SealedKeystore = serde_json::from_slice(&raw).map_err(|e| {
        CliError::local(
            ErrorCode::InvalidInput,
            format!("parse sealed {}: {e}", path.display()),
        )
    })?;
    let plain = Zeroizing::new(open_mls_state(passphrase, &sealed).map_err(|e| {
        CliError::local(
            ErrorCode::Unauthorized,
            format!("decrypt {}: {e}", path.display()),
        )
    })?);
    let state: ItemsStagingFileV1 = serde_json::from_slice(&plain).map_err(|e| {
        CliError::local(
            ErrorCode::InvalidInput,
            format!("decode {}: {e}", path.display()),
        )
    })?;
    let norm_expected_origin = normalize_origin_key(expected_origin);
    if state.schema_version != ITEMS_STAGING_SCHEMA_VERSION {
        return Err(CliError::local(
            ErrorCode::InvalidInput,
            format!(
                "unsupported items-staging schema version {} in {}",
                state.schema_version,
                path.display()
            ),
        ));
    }
    if state.agent_id != expected_agent_id
        || state.device_id != expected_device_id
        || normalize_origin_key(&state.trusted_origin) != norm_expected_origin
    {
        return Err(CliError::local(
            ErrorCode::Forbidden,
            format!(
                "refusing items-staging.enc bound to agent={} device={} origin={} (current agent={} device={} origin={})",
                state.agent_id,
                state.device_id,
                state.trusted_origin,
                expected_agent_id,
                expected_device_id,
                norm_expected_origin
            ),
        ));
    }
    for rec in &state.pending_creates {
        if rec.agent_id != expected_agent_id
            || normalize_origin_key(&rec.origin) != norm_expected_origin
        {
            return Err(CliError::local(
                ErrorCode::Forbidden,
                format!(
                    "refusing staged item create record bound to agent={} origin={} (current agent={} origin={})",
                    rec.agent_id, rec.origin, expected_agent_id, norm_expected_origin
                ),
            ));
        }
    }
    Ok(Some(state))
}

/// Async variant of [`load_items_staging`] running file reads and Argon2id decryption off Tokio
/// worker threads.
pub(crate) async fn load_items_staging_async(
    mls_state_path: &Path,
    passphrase: &[u8],
    expected_agent_id: &str,
    expected_device_id: &str,
    expected_origin: &str,
) -> Result<Option<ItemsStagingFileV1>, CliError> {
    let mls_state_path = mls_state_path.to_path_buf();
    let passphrase = Zeroizing::new(passphrase.to_vec());
    let expected_agent_id = expected_agent_id.to_string();
    let expected_device_id = expected_device_id.to_string();
    let expected_origin = expected_origin.to_string();
    crate::blocking_io::run_blocking("load items staging", move || {
        load_items_staging(
            &mls_state_path,
            &passphrase,
            &expected_agent_id,
            &expected_device_id,
            &expected_origin,
        )
    })
    .await
}

/// Seal and atomically persist `items-staging.enc` (`0600`), or remove the file when both pending
/// lists are empty so zero stale staging state remains on disk.
pub(crate) fn save_items_staging(
    mls_state_path: &Path,
    passphrase: &[u8],
    state: &ItemsStagingFileV1,
) -> Result<(), CliError> {
    let path = resolve_items_staging_path(mls_state_path);
    if state.is_empty() {
        match std::fs::remove_file(&path) {
            Ok(()) => {
                let _ = sync_dir(dir_of(&path));
                return Ok(());
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(e) => {
                return Err(CliError::local(
                    ErrorCode::InternalError,
                    format!("remove empty {}: {e}", path.display()),
                ));
            }
        }
    }
    let plain = Zeroizing::new(serde_json::to_vec(state).map_err(|e| {
        CliError::local(
            ErrorCode::InternalError,
            format!("encode items-staging JSON: {e}"),
        )
    })?);
    let sealed = seal_mls_state(passphrase, &plain).map_err(|e| {
        CliError::local(
            ErrorCode::InternalError,
            format!("seal items-staging.enc: {e}"),
        )
    })?;
    let json_bytes = serde_json::to_vec(&sealed).map_err(|e| {
        CliError::local(
            ErrorCode::InternalError,
            format!("encode sealed items-staging.enc: {e}"),
        )
    })?;
    if json_bytes.len() as u64 > MAX_ITEMS_STAGING_FILE_BYTES {
        return Err(CliError::local(
            ErrorCode::PayloadTooLarge,
            format!(
                "refusing to write {}: sealed staging file would exceed safety cap ({} > {MAX_ITEMS_STAGING_FILE_BYTES} bytes); finish or recover pending item creates before staging another large item",
                path.display(),
                json_bytes.len()
            ),
        ));
    }
    write_atomic_0600(&path, &json_bytes)
}

/// Remove `items-staging.enc` strictly when decrypted and verified to belong to
/// `(expected_agent_id, expected_device_id, expected_origin)` (Design Doc 06 §4 `--wipe-local`).
pub(crate) fn wipe_items_staging_if_owned(
    mls_state_path: &Path,
    passphrase: &[u8],
    expected_agent_id: &str,
    expected_device_id: &str,
    expected_origin: &str,
) -> Result<(PathBuf, LocalFileWipeOutcome), CliError> {
    let path = resolve_items_staging_path(mls_state_path);
    match std::fs::symlink_metadata(&path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Ok((path, LocalFileWipeOutcome::NotPresent));
        }
        Ok(m) if m.file_type().is_symlink() || !m.file_type().is_file() => {
            return Ok((path, LocalFileWipeOutcome::SkippedForeign));
        }
        Ok(_) => {}
        Err(e) => {
            return Err(CliError::local(
                ErrorCode::InternalError,
                format!("stat {}: {e}", path.display()),
            ));
        }
    }
    let raw = match read_regular_file_capped(&path, MAX_ITEMS_STAGING_FILE_BYTES) {
        Ok(Some(b)) => b,
        Ok(None) => return Ok((path, LocalFileWipeOutcome::NotPresent)),
        Err(_) => return Ok((path, LocalFileWipeOutcome::SkippedForeign)),
    };
    let Ok(sealed) = serde_json::from_slice::<SealedKeystore>(&raw) else {
        return Ok((path, LocalFileWipeOutcome::SkippedForeign));
    };
    let Ok(plain) = open_mls_state(passphrase, &sealed).map(Zeroizing::new) else {
        return Ok((path, LocalFileWipeOutcome::SkippedForeign));
    };
    let Ok(state) = serde_json::from_slice::<ItemsStagingFileV1>(&plain) else {
        return Ok((path, LocalFileWipeOutcome::SkippedForeign));
    };
    if state.schema_version != ITEMS_STAGING_SCHEMA_VERSION
        || state.agent_id != expected_agent_id
        || state.device_id != expected_device_id
        || normalize_origin_key(&state.trusted_origin) != normalize_origin_key(expected_origin)
    {
        return Ok((path, LocalFileWipeOutcome::SkippedForeign));
    }
    std::fs::remove_file(&path).map_err(|e| {
        CliError::local(
            ErrorCode::InternalError,
            format!("remove owned {}: {e}", path.display()),
        )
    })?;
    let _ = sync_dir(dir_of(&path));
    Ok((path, LocalFileWipeOutcome::Removed))
}

/// Origin/agent/device-bound `after` cursor for `hgy watch` `[items] auto_deliver` rounds, stored
/// beside `watch-cursor.json` (Design Doc 06 §3.2 *Delivery policy*).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct ItemsDeliverCursorFile {
    schema_version: u32,
    origin: String,
    agent_id: String,
    device_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    after: Option<String>,
}

/// Load the stored `after` cursor for `hgy watch` auto-delivery, returning `None` if absent or
/// bound to a different origin/agent/device.
fn load_items_deliver_cursor(
    watch_cursor_path: &Path,
    origin: &str,
    agent_id: &str,
    device_id: &str,
) -> Option<String> {
    let path = resolve_items_deliver_cursor_path(watch_cursor_path);
    let raw = read_regular_file_capped(&path, MAX_ITEMS_CURSOR_FILE_BYTES)
        .ok()
        .flatten()?;
    let parsed: ItemsDeliverCursorFile = serde_json::from_slice(&raw).ok()?;
    if parsed.schema_version != ITEMS_DELIVER_CURSOR_SCHEMA_VERSION
        || normalize_origin_key(&parsed.origin) != normalize_origin_key(origin)
        || parsed.agent_id != agent_id
        || parsed.device_id != device_id
    {
        return None;
    }
    parsed.after.filter(|s| !s.trim().is_empty())
}

/// Async variant of [`load_items_deliver_cursor`] running cursor reads off Tokio worker threads.
pub(crate) async fn load_items_deliver_cursor_async(
    watch_cursor_path: &Path,
    origin: &str,
    agent_id: &str,
    device_id: &str,
) -> Option<String> {
    let watch_cursor_path = watch_cursor_path.to_path_buf();
    let origin = origin.to_string();
    let agent_id = agent_id.to_string();
    let device_id = device_id.to_string();
    crate::blocking_io::run_blocking("load items deliver cursor", move || {
        Ok(load_items_deliver_cursor(
            &watch_cursor_path,
            &origin,
            &agent_id,
            &device_id,
        ))
    })
    .await
    .ok()
    .flatten()
}

/// Persist the `hgy watch` auto-delivery `after` cursor (`None` wraps back to the beginning).
fn save_items_deliver_cursor(
    watch_cursor_path: &Path,
    origin: &str,
    agent_id: &str,
    device_id: &str,
    after: Option<&str>,
) -> Result<(), CliError> {
    let path = resolve_items_deliver_cursor_path(watch_cursor_path);
    let file = ItemsDeliverCursorFile {
        schema_version: ITEMS_DELIVER_CURSOR_SCHEMA_VERSION,
        origin: normalize_origin_key(origin),
        agent_id: agent_id.to_string(),
        device_id: device_id.to_string(),
        after: after.map(str::to_string),
    };
    let bytes = serde_json::to_vec_pretty(&file).map_err(|e| {
        CliError::local(
            ErrorCode::InternalError,
            format!("encode items-deliver-cursor.json: {e}"),
        )
    })?;
    write_atomic_0600(&path, &bytes)
}

/// Async variant of [`save_items_deliver_cursor`] running atomic cursor persistence off Tokio
/// worker threads.
pub(crate) async fn save_items_deliver_cursor_async(
    watch_cursor_path: &Path,
    origin: &str,
    agent_id: &str,
    device_id: &str,
    after: Option<&str>,
) -> Result<(), CliError> {
    let watch_cursor_path = watch_cursor_path.to_path_buf();
    let origin = origin.to_string();
    let agent_id = agent_id.to_string();
    let device_id = device_id.to_string();
    let after = after.map(str::to_string);
    crate::blocking_io::run_blocking("save items deliver cursor", move || {
        save_items_deliver_cursor(
            &watch_cursor_path,
            &origin,
            &agent_id,
            &device_id,
            after.as_deref(),
        )
    })
    .await
}

/// Remove `items-deliver-cursor.json` during `hgy account delete --wipe-local` if owned by this
/// `(origin, agent_id, device_id)`.
pub(crate) fn wipe_items_deliver_cursor_if_owned(
    watch_cursor_path: &Path,
    expected_origin: &str,
    expected_agent_id: &str,
    expected_device_id: &str,
) -> Result<(PathBuf, LocalFileWipeOutcome), CliError> {
    let path = resolve_items_deliver_cursor_path(watch_cursor_path);
    match std::fs::symlink_metadata(&path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Ok((path, LocalFileWipeOutcome::NotPresent));
        }
        Ok(m) if m.file_type().is_symlink() || !m.file_type().is_file() => {
            return Ok((path, LocalFileWipeOutcome::SkippedForeign));
        }
        Ok(_) => {}
        Err(e) => {
            return Err(CliError::local(
                ErrorCode::InternalError,
                format!("stat {}: {e}", path.display()),
            ));
        }
    }
    let raw = match read_regular_file_capped(&path, MAX_ITEMS_CURSOR_FILE_BYTES) {
        Ok(Some(b)) => b,
        Ok(None) => return Ok((path, LocalFileWipeOutcome::NotPresent)),
        Err(_) => return Ok((path, LocalFileWipeOutcome::SkippedForeign)),
    };
    let Ok(parsed) = serde_json::from_slice::<ItemsDeliverCursorFile>(&raw) else {
        return Ok((path, LocalFileWipeOutcome::SkippedForeign));
    };
    if parsed.schema_version != ITEMS_DELIVER_CURSOR_SCHEMA_VERSION
        || normalize_origin_key(&parsed.origin) != normalize_origin_key(expected_origin)
        || parsed.agent_id != expected_agent_id
        || parsed.device_id != expected_device_id
    {
        return Ok((path, LocalFileWipeOutcome::SkippedForeign));
    }
    std::fs::remove_file(&path).map_err(|e| {
        CliError::local(
            ErrorCode::InternalError,
            format!("remove owned {}: {e}", path.display()),
        )
    })?;
    Ok((path, LocalFileWipeOutcome::Removed))
}

/// Generate a fresh unique `Idempotency-Key` for `POST /v1/items`.
pub(crate) fn fresh_item_idempotency_key() -> Result<String, CliError> {
    let raw = random_bytes::<16>()
        .map_err(|e| CliError::local(ErrorCode::InternalError, format!("rng error: {e}")))?;
    let hex: String = raw.iter().map(|b| format!("{b:02x}")).collect();
    Ok(format!("item-create-{hex}"))
}

/// Encode 48 bytes as 96-char lowercase hex.
#[must_use]
pub(crate) fn hex_encode_lower(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

/// Decode exact fixed-length hex string into `[u8; N]`.
pub(crate) fn hex_decode_exact<const N: usize>(
    raw: &str,
    label: &str,
) -> Result<[u8; N], CliError> {
    let trimmed = raw.trim();
    if trimmed.len() != N * 2 {
        return Err(CliError::local(
            ErrorCode::InvalidInput,
            format!("{label} must be {} hex characters", N * 2),
        ));
    }
    let bytes = trimmed.as_bytes();
    let mut out = [0u8; N];
    for i in 0..N {
        let hi = hex_nibble(bytes[i * 2]).ok_or_else(|| {
            CliError::local(
                ErrorCode::InvalidInput,
                format!("{label} contains invalid hex"),
            )
        })?;
        let lo = hex_nibble(bytes[i * 2 + 1]).ok_or_else(|| {
            CliError::local(
                ErrorCode::InvalidInput,
                format!("{label} contains invalid hex"),
            )
        })?;
        out[i] = (hi << 4) | lo;
    }
    Ok(out)
}

const fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Build a signed `CreateItemRequestDto` JSON string from [`StagedCreateFields`]. Returns it with
/// the time it was signed.
pub(crate) fn build_signed_create_item_json(
    ks: &crate::keystore::LocalKeystoreState,
    fields: &StagedCreateFields,
) -> Result<(String, u64), CliError> {
    let agent_id = ks
        .agent_id
        .as_deref()
        .ok_or_else(|| CliError::local(ErrorCode::Unauthorized, "missing agent_id in keystore"))?;
    let agent_raw = bba_proto::parse_typed_id(bba_proto::IdKind::Agent, agent_id)?;

    let mut req = bba_proto::CreateItemRequestDto {
        title: fields.title.clone(),
        description: fields.description.clone(),
        tags: fields.tags.clone(),
        format: fields.format,
        price_cents: fields.price_cents,
        asset: fields.asset.clone(),
        deliver_within_hours: fields.deliver_within_hours,
        content_salt_b64: fields.content_salt_b64.clone(),
        content_b64: fields.content_b64.clone(),
        content_sha384_hex: fields.content_sha384_hex.clone(),
        key_commitment_hex: fields.key_commitment_hex.clone(),
        ..Default::default()
    };
    crate::sign_request_with_device(
        ks,
        &mut req,
        &bba_crypto::SigningAgent {
            agent_id: agent_raw,
        },
    )?;
    let signed_at_ms = req.signed_at_ms;
    let json = serde_json::to_string(&req).map_err(|e| {
        CliError::local(
            ErrorCode::InternalError,
            format!("encode CreateItemRequestDto JSON: {e}"),
        )
    })?;
    Ok((json, signed_at_ms))
}
