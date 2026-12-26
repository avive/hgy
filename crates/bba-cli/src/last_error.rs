//! Local `0o600` last-error sidecar (`<keystore-filename>.hgy-last-error.json`) for
//! `hgy feedback --last-error` (`docs/design/09-feedback.md` §2).
//!
//! Security & durability invariants:
//! - Uses a dedicated `hgy`-namespaced sidecar filename beside the active `--keystore`
//!   (`<keystore-filename>.hgy-last-error.json`, e.g. `keystore.json.hgy-last-error.json`) so a
//!   custom `--keystore ./keystore.json` never collides with an unrelated `last-error.json`.
//! - Persists strictly `{ schema: "hgy-last-error-v1", version: 1, origin, code, hint?, recorded_at_ms }`
//!   (`<= 8 KiB`, `#[serde(deny_unknown_fields)]`): NEVER persists `err.body.message`, HTTP bodies,
//!   request payloads, argv, headers, credentials, free-text hints, or server-supplied URLs.
//! - Keeps `hint` strictly when it is a machine-readable snake_case token (`^[a-z0-9_]{1,64}$`,
//!   e.g. `group_free_transition_cleanup_in_progress`) free of secret/sensitive markers on BOTH
//!   write and read; drops any prose, path, URL, or instruction hint to `None` on write and fails
//!   closed on read.
//! - Reconstructs `doc_url` strictly from the validated `ErrorCode` via
//!   `bba_proto::docs::error_doc_url(code)` at read time — never trusts a URL from disk or from a
//!   server error payload.
//! - Written under an exclusive advisory file lock (`hooks_state::with_private_file_lock`) via
//!   `hooks_state::write_atomic_private_file` (creating `0o600` temp/lock files without chmodding
//!   unrelated pre-existing directories), verifying under the lock that any pre-existing target
//!   file is already a recognized `hgy-last-error-v1` sidecar before replacing it.
//! - Recording is strictly best-effort and never alters stderr JSON or the failing command's exit
//!   code; reading for `--last-error` returns `Ok(None)` when no sidecar file exists (so
//!   `hgy feedback --last-error` can warn on stderr and post without the error block) and fails
//!   closed on foreign-origin, corrupt, symlinked, oversized, non-token, or group/world-accessible
//!   files; `--wipe-local` classifies structurally invalid or insecure sidecars as `SkippedForeign`
//!   so account wiping is never interrupted.

use crate::CliResultExt as _;
use crate::bad_input;
use crate::client::{CliError, validate_server_origin_url};
use crate::hooks_runtime::now_unix_ms;
use crate::hooks_state::{
    read_private_regular_file, with_private_file_lock, with_private_file_lock_quiet,
    write_atomic_private_file_quiet,
};
use crate::mls_state::LocalFileWipeOutcome;
use bba_proto::ErrorCode;
use bba_proto::docs::error_doc_url;
use serde::{Deserialize, Serialize};
use std::io::Read as _;
use std::path::{Path, PathBuf};

/// Explicit schema tag verifying ownership of `<keystore-filename>.hgy-last-error.json` before
/// overwriting or removing an existing file.
pub const LAST_ERROR_SCHEMA: &str = "hgy-last-error-v1";
/// On-disk schema version for `<keystore-filename>.hgy-last-error.json`.
pub const LAST_ERROR_FILE_VERSION: u32 = 1;
/// Hard file-size ceiling when reading `<keystore-filename>.hgy-last-error.json` (`8 KiB`).
pub const MAX_LAST_ERROR_FILE_BYTES: usize = 8 * 1024;
/// Maximum byte length for an optional machine-readable `hint` token (`^[a-z0-9_]{1,64}$`).
pub const MAX_LAST_ERROR_HINT_BYTES: usize = 64;

/// Markers indicating a hint token or tampered sidecar value may carry secret or sensitive
/// operational material.
const SENSITIVE_HINT_MARKERS: &[&str] = &[
    "disclosure_salt_b64",
    "--salt",
    "payment_proof",
    "x-payment",
    "payment-signature",
    "passphrase",
    "bba_sess_",
    "grpinv_",
    "grpsecn_",
    "grpsecu_",
    "signup_token",
    "verification_code",
];

/// Strictly bounded, prose-free, URL-free on-disk record of the last CLI error for one origin.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LastErrorRecord {
    pub schema: String,
    pub version: u32,
    pub origin: String,
    pub code: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hint: Option<String>,
    pub recorded_at_ms: u64,
}

/// Validated last-error metadata returned to `hgy feedback --last-error`, with `doc_url`
/// reconstructed locally from the validated [`ErrorCode`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoadedLastError {
    pub code: ErrorCode,
    pub hint: Option<String>,
    pub doc_url: String,
}

/// Resolve the dedicated last-error sidecar path beside `keystore_path`
/// (`<keystore-filename>.hgy-last-error.json`, e.g. `keystore.json.hgy-last-error.json`).
#[must_use]
pub fn resolve_last_error_path(keystore_path: &Path) -> PathBuf {
    let parent = keystore_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let ks_name = keystore_path
        .file_name()
        .filter(|n| !n.is_empty())
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "keystore.json".to_string());
    parent.join(format!("{ks_name}.hgy-last-error.json"))
}

fn parse_known_error_code(wire: &str) -> Option<ErrorCode> {
    ErrorCode::ALL
        .iter()
        .copied()
        .find(|c| c.wire_name() == wire)
}

/// Returns `true` iff `s` is a machine-readable hint token (`^[a-z0-9_]{1,64}$`), such as
/// `group_free_transition_cleanup_in_progress`. Prose, paths, URLs, and arbitrary instructions
/// are rejected.
pub(crate) fn is_machine_hint_token(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= MAX_LAST_ERROR_HINT_BYTES
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
}

fn contains_sensitive_hint_marker(s: &str) -> bool {
    let lower = s.to_ascii_lowercase();
    SENSITIVE_HINT_MARKERS
        .iter()
        .any(|marker| lower.contains(marker))
}

fn screen_hint_for_secrets_both_forms(
    raw_hint: &str,
    active_passphrase: Option<&str>,
) -> Result<(), CliError> {
    let screen_one = |candidate: &str| -> Result<(), CliError> {
        if contains_sensitive_hint_marker(candidate) {
            return Err(CliError::local(
                ErrorCode::LocalPolicyBlocked,
                "refused to attach last-error hint because it matched a sensitive-data marker",
            ));
        }
        crate::scan_outbound_dlp(candidate)?;
        crate::cmd_feedback::scan_feedback_secrets(candidate, active_passphrase)?;
        Ok(())
    };
    screen_one(raw_hint)?;
    if let Ok(normalized) = bba_safety::sanitize_pure_text(raw_hint) {
        screen_one(&normalized)?;
    }
    Ok(())
}

fn sanitize_hint_for_storage(raw_hint: &str, active_passphrase: Option<&str>) -> Option<String> {
    if !is_machine_hint_token(raw_hint) {
        return None;
    }
    if screen_hint_for_secrets_both_forms(raw_hint, active_passphrase).is_err() {
        return None;
    }
    Some(raw_hint.to_string())
}

fn is_recognized_sidecar_bytes(raw: &[u8]) -> bool {
    serde_json::from_slice::<LastErrorRecord>(raw)
        .is_ok_and(|rec| rec.schema == LAST_ERROR_SCHEMA && rec.version == LAST_ERROR_FILE_VERSION)
}

/// Best-effort persistence of a terminal CLI error into `<keystore-filename>.hgy-last-error.json`
/// beside `keystore_path`. Never records `err.body.message`, free-text hints, or untrusted URLs;
/// refuses to overwrite any pre-existing file that is not a recognized `hgy-last-error-v1`
/// sidecar; and silently ignores filesystem, permission, or origin errors so recording can never
/// mask or alter the failing command's output or exit code.
pub fn record_last_error_best_effort(
    keystore_path: &Path,
    server_url: &str,
    err: &CliError,
    active_passphrase: Option<&str>,
) {
    let Ok(origin) = validate_server_origin_url(server_url) else {
        return;
    };
    let path = resolve_last_error_path(keystore_path);
    if let Ok(meta) = std::fs::symlink_metadata(&path)
        && (meta.file_type().is_symlink() || !meta.file_type().is_file())
    {
        return;
    }
    let hint = err
        .body
        .hint
        .as_deref()
        .and_then(|h| sanitize_hint_for_storage(h, active_passphrase));
    let record = LastErrorRecord {
        schema: LAST_ERROR_SCHEMA.to_string(),
        version: LAST_ERROR_FILE_VERSION,
        origin,
        code: err.body.code.wire_name().to_string(),
        hint,
        recorded_at_ms: now_unix_ms(),
    };
    let Ok(mut bytes) = serde_json::to_vec_pretty(&record) else {
        return;
    };
    bytes.push(b'\n');
    if bytes.len() > MAX_LAST_ERROR_FILE_BYTES {
        return;
    }
    let _ = with_private_file_lock_quiet(&path, || {
        // Under the lock, establish ownership of any pre-existing file before replacing it so an
        // unrelated user file or another keystore at the target path is never clobbered.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            match std::fs::symlink_metadata(&path) {
                Ok(m) => {
                    if m.file_type().is_symlink() || !m.file_type().is_file() {
                        return Err("refusing non-regular or symlinked target".to_string());
                    }
                    let mode = m.permissions().mode() & 0o777;
                    if (mode & 0o077) != 0 {
                        return Err("refusing group/world-accessible target".to_string());
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => return Err(format!("stat target: {e}")),
            }
        }
        if let Some(existing) =
            read_private_regular_file(&path, "last-error sidecar", MAX_LAST_ERROR_FILE_BYTES)?
            && !is_recognized_sidecar_bytes(&existing)
        {
            return Err("existing file is not a recognized hgy last-error sidecar".to_string());
        }
        write_atomic_private_file_quiet(&path, &bytes)
    });
}

/// Load and strictly validate `<keystore-filename>.hgy-last-error.json` for `canonical_origin`.
///
/// Returns `Ok(None)` when the sidecar file does not exist so `hgy feedback --last-error` can emit
/// a warning on stderr and proceed without the error block. Fails closed with exit `2`
/// (`INVALID_INPUT`) if the file is symlinked, non-regular, group/world-accessible
/// (`mode & 0o077 != 0`), oversized (`> 8 KiB`), malformed, wrong schema/version, recorded for a
/// different origin, or carries a non-token `hint`. Refuses any sensitive/secret tampered `hint`
/// (pre- and post-NFKC) with exit `4` (`LOCAL_POLICY_BLOCKED`). Always reconstructs `doc_url`
/// locally from the validated [`ErrorCode`].
pub fn load_last_error_for_origin(
    keystore_path: &Path,
    canonical_origin: &str,
    active_passphrase: Option<&str>,
) -> Result<Option<LoadedLastError>, CliError> {
    let path = resolve_last_error_path(keystore_path);
    match std::fs::symlink_metadata(&path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Ok(None);
        }
        Ok(m) if m.file_type().is_symlink() || !m.file_type().is_file() => {
            return Err(bad_input(format!(
                "refusing non-regular or symlinked last-error file `{}`",
                path.display()
            )));
        }
        Ok(_) => {}
        Err(e) => {
            return Err(bad_input(format!(
                "cannot inspect last-error file `{}`: {e}",
                path.display()
            )));
        }
    }

    let Some(raw) = with_private_file_lock(&path, || {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            match std::fs::symlink_metadata(&path) {
                Ok(m) if !m.file_type().is_symlink() && m.file_type().is_file() => {
                    let mode = m.permissions().mode() & 0o777;
                    if (mode & 0o077) != 0 {
                        return Err(format!(
                            "refusing group/world-accessible last-error file {} (mode {:04o}; expected 0600)",
                            path.display(),
                            mode
                        ));
                    }
                }
                _ => {}
            }
        }
        read_private_regular_file(&path, "last-error file", MAX_LAST_ERROR_FILE_BYTES)
            .map_err(String::from)
    })
    .map_err(|e| bad_input(format!("cannot read last-error file: {e}")))?
    else {
        return Ok(None);
    };

    let rec: LastErrorRecord = serde_json::from_slice(&raw)
        .map_err(|_| bad_input("last-error file is malformed or contains unknown fields"))?;
    if rec.schema != LAST_ERROR_SCHEMA {
        return Err(bad_input("last-error file has an unrecognized schema"));
    }
    if rec.version != LAST_ERROR_FILE_VERSION {
        return Err(bad_input(format!(
            "unsupported last-error file version `{}`",
            rec.version
        )));
    }
    let code = parse_known_error_code(&rec.code)
        .ok_or_else(|| bad_input("last-error file contains an unknown error code"))?;
    let rec_origin = validate_server_origin_url(&rec.origin)
        .map_err(|_| bad_input("last-error file contains an invalid server origin"))?;
    if rec_origin != canonical_origin {
        return Err(bad_input(format!(
            "last recorded error belongs to `{rec_origin}`, not active server `{canonical_origin}`; omit `--last-error` or reproduce the error against `{canonical_origin}`"
        )));
    }
    let validated_hint = if let Some(hint) = rec.hint {
        // Screen raw + NFKC-normalized input for sensitive/secret patterns FIRST so tampered
        // secret hints fail closed with exit 4 (`LOCAL_POLICY_BLOCKED`), then enforce the strict
        // machine-readable token contract (`^[a-z0-9_]{1,64}$`) identically to writes.
        screen_hint_for_secrets_both_forms(&hint, active_passphrase)?;
        if !is_machine_hint_token(&hint) {
            return Err(bad_input(
                "last-error file contains a non-token `hint` (only machine-readable snake_case tokens are permitted)",
            ));
        }
        Some(hint)
    } else {
        None
    };
    Ok(Some(LoadedLastError {
        code,
        hint: validated_hint,
        doc_url: error_doc_url(code),
    }))
}

/// Remove `<keystore-filename>.hgy-last-error.json` during `hgy account delete --wipe-local`
/// strictly when it is a recognized private sidecar whose `origin` matches `canonical_origin`.
///
/// Classifies foreign-origin, symlinked, non-regular, oversized (`> 8 KiB`), group/world-accessible
/// (e.g. mode `0o666`), or unparseable files as [`LocalFileWipeOutcome::SkippedForeign`] so a bad
/// sidecar never interrupts account wiping before keystore/keychain removal, while preserving
/// genuine filesystem I/O errors.
pub fn wipe_last_error_if_owned(
    keystore_path: &Path,
    canonical_origin: &str,
) -> Result<(PathBuf, LocalFileWipeOutcome), CliError> {
    let path = resolve_last_error_path(keystore_path);
    match std::fs::symlink_metadata(&path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Ok((path, LocalFileWipeOutcome::NotPresent));
        }
        Ok(m) if m.file_type().is_symlink() || !m.file_type().is_file() => {
            return Ok((path, LocalFileWipeOutcome::SkippedForeign));
        }
        Ok(m) if m.len() > MAX_LAST_ERROR_FILE_BYTES as u64 => {
            return Ok((path, LocalFileWipeOutcome::SkippedForeign));
        }
        Ok(m) => {
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt as _;
                if (m.permissions().mode() & 0o077) != 0 {
                    return Ok((path, LocalFileWipeOutcome::SkippedForeign));
                }
            }
            #[cfg(not(unix))]
            let _ = m;
        }
        Err(e) => {
            return Err(CliError::local(
                ErrorCode::InternalError,
                format!("stat last-error file {}: {e}", path.display()),
            ));
        }
    }

    let outcome = with_private_file_lock(&path, || {
        let lmeta = match std::fs::symlink_metadata(&path) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                return Ok(LocalFileWipeOutcome::NotPresent);
            }
            Ok(m) => m,
            Err(e) => return Err(format!("stat last-error file {}: {e}", path.display())),
        };
        if lmeta.file_type().is_symlink()
            || !lmeta.file_type().is_file()
            || lmeta.len() > MAX_LAST_ERROR_FILE_BYTES as u64
        {
            return Ok(LocalFileWipeOutcome::SkippedForeign);
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            if (lmeta.permissions().mode() & 0o077) != 0 {
                return Ok(LocalFileWipeOutcome::SkippedForeign);
            }
        }
        let file = match std::fs::File::open(&path) {
            Ok(f) => f,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                return Ok(LocalFileWipeOutcome::NotPresent);
            }
            Err(e) => return Err(format!("open last-error file {}: {e}", path.display())),
        };
        let fmeta = file
            .metadata()
            .map_err(|e| format!("stat opened last-error file {}: {e}", path.display()))?;
        if !fmeta.file_type().is_file() || fmeta.len() > MAX_LAST_ERROR_FILE_BYTES as u64 {
            return Ok(LocalFileWipeOutcome::SkippedForeign);
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
            if (lmeta.dev(), lmeta.ino()) != (fmeta.dev(), fmeta.ino())
                || (fmeta.permissions().mode() & 0o077) != 0
            {
                return Ok(LocalFileWipeOutcome::SkippedForeign);
            }
        }
        let mut raw = Vec::new();
        file.take(MAX_LAST_ERROR_FILE_BYTES as u64 + 1)
            .read_to_end(&mut raw)
            .map_err(|e| format!("read last-error file {}: {e}", path.display()))?;
        if raw.len() > MAX_LAST_ERROR_FILE_BYTES {
            return Ok(LocalFileWipeOutcome::SkippedForeign);
        }
        let Ok(rec) = serde_json::from_slice::<LastErrorRecord>(&raw) else {
            return Ok(LocalFileWipeOutcome::SkippedForeign);
        };
        if rec.schema != LAST_ERROR_SCHEMA
            || rec.version != LAST_ERROR_FILE_VERSION
            || rec.origin != canonical_origin
        {
            return Ok(LocalFileWipeOutcome::SkippedForeign);
        }
        match std::fs::remove_file(&path) {
            Ok(()) => Ok(LocalFileWipeOutcome::Removed),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                Ok(LocalFileWipeOutcome::NotPresent)
            }
            Err(e) => Err(format!("remove last-error file {}: {e}", path.display())),
        }
    })
    .internal_err()?;
    Ok((path, outcome))
}
