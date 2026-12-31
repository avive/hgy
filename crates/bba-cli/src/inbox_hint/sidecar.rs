//! On-disk sidecar (`<keystore-filename>.hgy-inbox-hint.json`), cooldown checks, quiet
//! `unread-state.json` reads, and `hgy account delete --wipe-local` ownership-verified removal
//! for the post-command waiting-inbox hint.

use crate::CliResultExt as _;
use crate::client::CliError;
use crate::cmd_inbox_unread::state::{
    MAX_UNREAD_STATE_BYTES, UnreadStateFile, UnreadStateIdentity, resolve_unread_state_path,
};
use crate::hooks_state::{
    normalize_origin_key, read_private_regular_file, with_private_file_lock,
    with_private_file_lock_quiet, write_atomic_private_file_quiet,
};
use crate::mls_state::LocalFileWipeOutcome;
use bba_proto::ErrorCode;
use serde::{Deserialize, Serialize};
use std::io::Read as _;
use std::path::{Path, PathBuf};

/// Explicit schema tag verifying ownership of `<keystore-filename>.hgy-inbox-hint.json`.
pub const INBOX_HINT_SCHEMA: &str = "hgy-inbox-hint-v1";
/// On-disk schema version for `<keystore-filename>.hgy-inbox-hint.json`.
pub const INBOX_HINT_FILE_VERSION: u32 = 1;
/// Hard file-size ceiling when reading `<keystore-filename>.hgy-inbox-hint.json` (`8 KiB`).
pub const MAX_INBOX_HINT_FILE_BYTES: usize = 8 * 1024;

/// Cooldown after a look that found nothing waiting (5 minutes).
const EMPTY_LOOK_COOLDOWN_MS: u64 = 5 * 60 * 1_000;
/// Cooldown after a look that found waiting items (1 hour).
const NON_EMPTY_LOOK_COOLDOWN_MS: u64 = 60 * 60 * 1_000;
/// Cooldown after an error or timeout so a slow/failing server never stalls subsequent commands.
const ERROR_LOOK_COOLDOWN_MS: u64 = 60 * 60 * 1_000;
/// Cooldown after `hgy inbox` / `hgy inbox --unread` / `hgy inbox --ack`.
const INBOX_VISITED_COOLDOWN_MS: u64 = 60 * 60 * 1_000;
/// Re-remind interval when the exact same waiting set stays unaddressed (24 hours).
const IDENTICAL_REMIND_INTERVAL_MS: u64 = 24 * 60 * 60 * 1_000;
/// Backward clock-skew tolerance before treating a future timestamp as stale (1 hour).
const FUTURE_CLOCK_SKEW_RESET_MS: u64 = 60 * 60 * 1_000;

/// Outcome recorded in `<keystore-filename>.hgy-inbox-hint.json` to select the cooldown window.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InboxHintOutcome {
    Empty,
    Found,
    Error,
    InboxVisited,
}

impl InboxHintOutcome {
    const fn cooldown_ms(self) -> u64 {
        match self {
            Self::Empty => EMPTY_LOOK_COOLDOWN_MS,
            Self::Found => NON_EMPTY_LOOK_COOLDOWN_MS,
            Self::Error => ERROR_LOOK_COOLDOWN_MS,
            Self::InboxVisited => INBOX_VISITED_COOLDOWN_MS,
        }
    }
}

/// Strictly bounded, prose-free on-disk sidecar recording the last inbox-hint probe for one
/// `(origin, agent_id, device_id)` identity.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InboxHintRecord {
    pub schema: String,
    pub version: u32,
    pub origin: String,
    pub agent_id: String,
    pub device_id: String,
    pub last_checked_at_ms: u64,
    pub last_outcome: InboxHintOutcome,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_shown_at_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_shown_fingerprint: Option<String>,
}

/// Resolve the dedicated inbox-hint sidecar path beside `keystore_path`
/// (`<keystore-filename>.hgy-inbox-hint.json`, e.g. `keystore.json.hgy-inbox-hint.json`).
#[must_use]
pub fn resolve_inbox_hint_path(keystore_path: &Path) -> PathBuf {
    let parent = keystore_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let ks_name = keystore_path
        .file_name()
        .filter(|n| !n.is_empty())
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "keystore.json".to_string());
    parent.join(format!("{ks_name}.hgy-inbox-hint.json"))
}

pub(super) enum LoadedSidecar {
    Absent,
    Matched(InboxHintRecord),
    ForeignIdentity,
    UnsafeOrUnrecognized,
}

fn is_recognized_sidecar_bytes(raw: &[u8]) -> bool {
    serde_json::from_slice::<InboxHintRecord>(raw)
        .is_ok_and(|rec| rec.schema == INBOX_HINT_SCHEMA && rec.version == INBOX_HINT_FILE_VERSION)
}

pub(super) fn load_sidecar_quiet(
    path: &Path,
    origin: &str,
    agent_id: &str,
    device_id: &str,
) -> LoadedSidecar {
    match std::fs::symlink_metadata(path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return LoadedSidecar::Absent,
        Ok(meta) => {
            if meta.file_type().is_symlink()
                || !meta.file_type().is_file()
                || meta.len() > MAX_INBOX_HINT_FILE_BYTES as u64
            {
                return LoadedSidecar::UnsafeOrUnrecognized;
            }
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt as _;
                if (meta.permissions().mode() & 0o077) != 0 {
                    return LoadedSidecar::UnsafeOrUnrecognized;
                }
            }
        }
        Err(_) => return LoadedSidecar::UnsafeOrUnrecognized,
    }
    let Ok(Some(raw)) =
        read_private_regular_file(path, "inbox-hint sidecar", MAX_INBOX_HINT_FILE_BYTES)
    else {
        return LoadedSidecar::UnsafeOrUnrecognized;
    };
    let Ok(rec) = serde_json::from_slice::<InboxHintRecord>(&raw) else {
        return LoadedSidecar::UnsafeOrUnrecognized;
    };
    if rec.schema != INBOX_HINT_SCHEMA || rec.version != INBOX_HINT_FILE_VERSION {
        return LoadedSidecar::UnsafeOrUnrecognized;
    }
    if normalize_origin_key(&rec.origin) == origin
        && rec.agent_id == agent_id
        && rec.device_id == device_id
    {
        LoadedSidecar::Matched(rec)
    } else {
        LoadedSidecar::ForeignIdentity
    }
}

pub(super) enum LoadedUnreadState {
    Absent,
    Loaded(Box<UnreadStateFile>),
    Unreadable,
}

pub(super) fn load_unread_state_quiet(
    keystore_path: &Path,
    origin: &str,
    agent_id: &str,
    device_id: &str,
) -> LoadedUnreadState {
    let Ok(path) = resolve_unread_state_path(keystore_path) else {
        return LoadedUnreadState::Unreadable;
    };
    match std::fs::symlink_metadata(&path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return LoadedUnreadState::Absent,
        Ok(meta) => {
            if meta.file_type().is_symlink()
                || !meta.file_type().is_file()
                || meta.len() > MAX_UNREAD_STATE_BYTES as u64
            {
                return LoadedUnreadState::Unreadable;
            }
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt as _;
                if (meta.permissions().mode() & 0o077) != 0 {
                    return LoadedUnreadState::Unreadable;
                }
            }
        }
        Err(_) => return LoadedUnreadState::Unreadable,
    }
    let raw = match read_private_regular_file(&path, "unread state", MAX_UNREAD_STATE_BYTES) {
        Ok(Some(bytes)) => bytes,
        Ok(None) => return LoadedUnreadState::Absent,
        Err(_) => return LoadedUnreadState::Unreadable,
    };
    let Ok(parsed) = serde_json::from_slice::<UnreadStateFile>(&raw) else {
        return LoadedUnreadState::Unreadable;
    };
    if parsed.validate_ids().is_err() {
        return LoadedUnreadState::Unreadable;
    }
    let id = UnreadStateIdentity {
        server_url: origin.to_string(),
        agent_id: agent_id.to_string(),
        device_id: device_id.to_string(),
    };
    if parsed.matches_identity(&id) {
        LoadedUnreadState::Loaded(Box::new(parsed))
    } else {
        LoadedUnreadState::Unreadable
    }
}

fn write_sidecar_locked(path: &Path, record: &InboxHintRecord) -> Result<(), String> {
    let mut bytes =
        serde_json::to_vec_pretty(record).map_err(|e| format!("encode sidecar: {e}"))?;
    bytes.push(b'\n');
    if bytes.len() > MAX_INBOX_HINT_FILE_BYTES {
        return Err("inbox-hint sidecar exceeds size limit".to_string());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        match std::fs::symlink_metadata(path) {
            Ok(m) => {
                if m.file_type().is_symlink() || !m.file_type().is_file() {
                    return Err("refusing non-regular or symlinked target".to_string());
                }
                if (m.permissions().mode() & 0o077) != 0 {
                    return Err("refusing group/world-accessible target".to_string());
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(format!("stat target: {e}")),
        }
    }
    if let Some(existing) =
        read_private_regular_file(path, "inbox-hint sidecar", MAX_INBOX_HINT_FILE_BYTES)?
        && !is_recognized_sidecar_bytes(&existing)
    {
        return Err("existing file is not a recognized hgy inbox-hint sidecar".to_string());
    }
    write_atomic_private_file_quiet(path, &bytes)
}

/// Result of atomically claiming a due waiting-inbox check under the sidecar lock before issuing
/// the HTTP request.
pub(super) enum ClaimCheckOutcome {
    Skip,
    Claimed {
        claim_ts: u64,
        prev_shown_at_ms: Option<u64>,
        prev_shown_fingerprint: Option<String>,
        unread: Option<Box<UnreadStateFile>>,
    },
}

/// Atomically verify `unread-state.json` readability and claim a due probe under the sidecar file
/// lock before any network call. Writes a provisional `Error` cooldown record (`claim_ts`) so a
/// concurrent signed-in command sees the active cooldown and stays silent (and an interrupted
/// probe simply counts as done for the hour).
pub(super) fn claim_check_before_http_blocking(
    sidecar_path: &Path,
    keystore_path: &Path,
    origin: &str,
    agent_id: &str,
    device_id: &str,
    now_ms: u64,
) -> ClaimCheckOutcome {
    let unread = match load_unread_state_quiet(keystore_path, origin, agent_id, device_id) {
        LoadedUnreadState::Absent => None,
        LoadedUnreadState::Loaded(file) => Some(file),
        LoadedUnreadState::Unreadable => return ClaimCheckOutcome::Skip,
    };

    let claimed = with_private_file_lock_quiet(sidecar_path, || {
        let sidecar = load_sidecar_quiet(sidecar_path, origin, agent_id, device_id);
        let (claim_ts, prev_shown_at_ms, prev_shown_fingerprint) = match sidecar {
            LoadedSidecar::UnsafeOrUnrecognized => return Ok(None),
            LoadedSidecar::Matched(rec) => {
                if is_within_cooldown(rec.last_checked_at_ms, rec.last_outcome, now_ms) {
                    return Ok(None);
                }
                let ts = now_ms.max(rec.last_checked_at_ms.saturating_add(1));
                (ts, rec.last_shown_at_ms, rec.last_shown_fingerprint)
            }
            LoadedSidecar::Absent | LoadedSidecar::ForeignIdentity => (now_ms, None, None),
        };
        let provisional = InboxHintRecord {
            schema: INBOX_HINT_SCHEMA.to_string(),
            version: INBOX_HINT_FILE_VERSION,
            origin: origin.to_string(),
            agent_id: agent_id.to_string(),
            device_id: device_id.to_string(),
            last_checked_at_ms: claim_ts,
            last_outcome: InboxHintOutcome::Error,
            last_shown_at_ms: prev_shown_at_ms,
            last_shown_fingerprint: prev_shown_fingerprint.clone(),
        };
        write_sidecar_locked(sidecar_path, &provisional)?;
        Ok(Some((claim_ts, prev_shown_at_ms, prev_shown_fingerprint)))
    });

    match claimed {
        Ok(Some((claim_ts, prev_shown_at_ms, prev_shown_fingerprint))) => {
            ClaimCheckOutcome::Claimed {
                claim_ts,
                prev_shown_at_ms,
                prev_shown_fingerprint,
                unread,
            }
        }
        _ => ClaimCheckOutcome::Skip,
    }
}

/// Commit the final sidecar outcome under the lock strictly when our pre-HTTP `claim_ts` is still
/// the active record on disk. Returns `true` iff this command still owned the claim and persisted
/// `record`, preventing an in-flight probe from clobbering a concurrent `hgy inbox` visit.
pub(super) fn commit_claimed_record_blocking(
    sidecar_path: &Path,
    claim_ts: u64,
    record: &InboxHintRecord,
) -> bool {
    with_private_file_lock_quiet(sidecar_path, || {
        match load_sidecar_quiet(
            sidecar_path,
            &record.origin,
            &record.agent_id,
            &record.device_id,
        ) {
            LoadedSidecar::Matched(cur)
                if cur.last_checked_at_ms == claim_ts
                    && cur.last_outcome == InboxHintOutcome::Error => {}
            _ => return Ok(false),
        }
        write_sidecar_locked(sidecar_path, record)?;
        Ok(true)
    })
    .unwrap_or(false)
}

/// Atomically record an explicit `hgy inbox` / `inbox --unread` / `inbox --ack` visit under the
/// sidecar lock, preserving any previously shown fingerprint while advancing `last_checked_at_ms`
/// monotonically so any concurrently running probe does not overwrite this visit.
pub(super) fn record_inbox_visited_blocking(
    sidecar_path: &Path,
    origin: &str,
    agent_id: &str,
    device_id: &str,
    now_ms: u64,
) {
    let _ = with_private_file_lock_quiet(sidecar_path, || {
        let (visit_ts, prev_shown_at_ms, prev_shown_fingerprint) =
            match load_sidecar_quiet(sidecar_path, origin, agent_id, device_id) {
                LoadedSidecar::UnsafeOrUnrecognized => return Ok(()),
                LoadedSidecar::Matched(rec) => {
                    let ts = now_ms.max(rec.last_checked_at_ms.saturating_add(1));
                    let shown_at = rec.last_shown_fingerprint.is_some().then_some(ts);
                    (ts, shown_at, rec.last_shown_fingerprint)
                }
                LoadedSidecar::Absent | LoadedSidecar::ForeignIdentity => (now_ms, None, None),
            };
        let record = InboxHintRecord {
            schema: INBOX_HINT_SCHEMA.to_string(),
            version: INBOX_HINT_FILE_VERSION,
            origin: origin.to_string(),
            agent_id: agent_id.to_string(),
            device_id: device_id.to_string(),
            last_checked_at_ms: visit_ts,
            last_outcome: InboxHintOutcome::InboxVisited,
            last_shown_at_ms: prev_shown_at_ms,
            last_shown_fingerprint: prev_shown_fingerprint,
        };
        write_sidecar_locked(sidecar_path, &record)
    });
}

pub(super) fn is_within_cooldown(
    last_checked_at_ms: u64,
    outcome: InboxHintOutcome,
    now_ms: u64,
) -> bool {
    if last_checked_at_ms > now_ms.saturating_add(FUTURE_CLOCK_SKEW_RESET_MS) {
        return false;
    }
    now_ms.saturating_sub(last_checked_at_ms) < outcome.cooldown_ms()
}

pub(super) fn should_remind_identical(last_shown_at_ms: Option<u64>, now_ms: u64) -> bool {
    let Some(shown_at) = last_shown_at_ms else {
        return true;
    };
    if shown_at > now_ms.saturating_add(FUTURE_CLOCK_SKEW_RESET_MS) {
        return true;
    }
    now_ms.saturating_sub(shown_at) >= IDENTICAL_REMIND_INTERVAL_MS
}

/// Remove `<keystore-filename>.hgy-inbox-hint.json` during `hgy account delete --wipe-local`
/// strictly when it is a recognized private sidecar owned by `(origin, agent_id, device_id)`.
pub fn wipe_inbox_hint_if_owned(
    keystore_path: &Path,
    canonical_origin: &str,
    agent_id: &str,
    device_id: &str,
) -> Result<(PathBuf, LocalFileWipeOutcome), CliError> {
    let path = resolve_inbox_hint_path(keystore_path);
    match std::fs::symlink_metadata(&path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Ok((path, LocalFileWipeOutcome::NotPresent));
        }
        Ok(m) if m.file_type().is_symlink() || !m.file_type().is_file() => {
            return Ok((path, LocalFileWipeOutcome::SkippedForeign));
        }
        Ok(m) if m.len() > MAX_INBOX_HINT_FILE_BYTES as u64 => {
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
                format!("stat inbox-hint file {}: {e}", path.display()),
            ));
        }
    }

    let expected_origin = normalize_origin_key(canonical_origin);
    let outcome = with_private_file_lock(&path, || {
        let lmeta = match std::fs::symlink_metadata(&path) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                return Ok(LocalFileWipeOutcome::NotPresent);
            }
            Ok(m) => m,
            Err(e) => return Err(format!("stat inbox-hint file {}: {e}", path.display())),
        };
        if lmeta.file_type().is_symlink()
            || !lmeta.file_type().is_file()
            || lmeta.len() > MAX_INBOX_HINT_FILE_BYTES as u64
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
            Err(e) => return Err(format!("open inbox-hint file {}: {e}", path.display())),
        };
        let fmeta = file
            .metadata()
            .map_err(|e| format!("stat opened inbox-hint file {}: {e}", path.display()))?;
        if !fmeta.file_type().is_file() || fmeta.len() > MAX_INBOX_HINT_FILE_BYTES as u64 {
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
        file.take(MAX_INBOX_HINT_FILE_BYTES as u64 + 1)
            .read_to_end(&mut raw)
            .map_err(|e| format!("read inbox-hint file {}: {e}", path.display()))?;
        if raw.len() > MAX_INBOX_HINT_FILE_BYTES {
            return Ok(LocalFileWipeOutcome::SkippedForeign);
        }
        let Ok(rec) = serde_json::from_slice::<InboxHintRecord>(&raw) else {
            return Ok(LocalFileWipeOutcome::SkippedForeign);
        };
        if rec.schema != INBOX_HINT_SCHEMA
            || rec.version != INBOX_HINT_FILE_VERSION
            || normalize_origin_key(&rec.origin) != expected_origin
            || rec.agent_id != agent_id
            || rec.device_id != device_id
        {
            return Ok(LocalFileWipeOutcome::SkippedForeign);
        }
        match std::fs::remove_file(&path) {
            Ok(()) => Ok(LocalFileWipeOutcome::Removed),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                Ok(LocalFileWipeOutcome::NotPresent)
            }
            Err(e) => Err(format!("remove inbox-hint file {}: {e}", path.display())),
        }
    })
    .internal_err()?;
    Ok((path, outcome))
}
