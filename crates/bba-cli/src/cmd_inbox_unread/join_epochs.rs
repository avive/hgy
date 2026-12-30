//! Device-local first-join MLS epoch persistence for `hgy inbox --unread` and `hgy group read`.
//!
//! Stores each group's first epoch on this device (`grp_... -> u64`) in a standalone `0o600` JSON
//! file (`group-join-epochs.json`) beside `unread-state.json`, guarded by
//! `.group-join-epochs.json.lock`, bound to `(server_url, agent_id, device_id)`, and updated
//! atomically via temp-file + `sync_all` + `rename` + fallible parent-dir sync.
//!
//! `hgy bundle pack` carries `group-join-epochs.json` as optional slot 9
//! (`BundleSlotV1::GroupJoinEpochs`) when valid and owned by this device (omitting it with one
//! warning if bad so packing never blocks), and `hgy bundle unpack` restores it when present.

use crate::GlobalOpts;
use crate::blocking_io::run_blocking;
use crate::client::CliError;
use crate::cmd_inbox_unread::state::UnreadStateIdentity;
#[cfg(unix)]
use crate::hooks_config::current_effective_uid;
use crate::hooks_config::resolve_hgy_home_dir;
use crate::hooks_runtime::now_unix_ms;
use crate::hooks_state::{
    normalize_origin_key, read_private_regular_file, write_atomic_private_file,
};
use crate::keystore::{LocalKeystoreState, normalize_server_origin};
use crate::mls_state::LocalFileWipeOutcome;
use crate::private_file::{dir_of, sync_dir, wait_for_lock};
use crate::stderr_out::{StderrLevel, emit_structured};
use bba_proto::{ErrorCode, IdKind, format_typed_id, parse_typed_id};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::path::{Path, PathBuf};
use std::time::Duration;

pub(crate) const GROUP_JOIN_EPOCHS_SCHEMA_VERSION: u16 = 1;
pub(crate) const GROUP_JOIN_EPOCHS_FILENAME: &str = "group-join-epochs.json";
pub(crate) const MAX_GROUP_JOIN_EPOCHS_BYTES: usize = 512 * 1024;
pub(crate) const MAX_GROUP_JOIN_EPOCHS_ENTRIES: usize = 4_096;
const JOIN_EPOCHS_BEST_EFFORT_LOCK_TIMEOUT: Duration = Duration::from_millis(50);
const JOIN_EPOCHS_MANAGE_LOCK_TIMEOUT: Duration = Duration::from_secs(1);

struct JoinEpochsWarning {
    code: &'static str,
    message: String,
    plain: String,
}

impl JoinEpochsWarning {
    fn emit(&self) {
        emit_structured(
            StderrLevel::Warn,
            Some(self.code),
            &self.message,
            None,
            &self.plain,
        );
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub(crate) struct GroupJoinEpochsFile {
    pub(crate) schema_version: u16,
    pub(crate) server_url: String,
    pub(crate) agent_id: String,
    pub(crate) device_id: String,
    #[serde(default)]
    pub(crate) updated_at_ms: u64,
    #[serde(default)]
    pub(crate) groups: BTreeMap<String, u64>,
}

impl GroupJoinEpochsFile {
    pub(crate) fn new(id: &UnreadStateIdentity, now_ms: u64) -> Self {
        Self {
            schema_version: GROUP_JOIN_EPOCHS_SCHEMA_VERSION,
            server_url: id.server_url.clone(),
            agent_id: id.agent_id.clone(),
            device_id: id.device_id.clone(),
            updated_at_ms: now_ms,
            groups: BTreeMap::new(),
        }
    }

    pub(crate) fn matches_identity(&self, id: &UnreadStateIdentity) -> bool {
        normalize_origin_key(&self.server_url) == id.server_url
            && self.agent_id == id.agent_id
            && self.device_id == id.device_id
    }

    pub(crate) fn validate_ids(&self) -> Result<BTreeMap<String, u64>, String> {
        if self.schema_version != GROUP_JOIN_EPOCHS_SCHEMA_VERSION {
            return Err(format!(
                "unsupported group-join-epochs schema_version {}",
                self.schema_version
            ));
        }
        parse_typed_id(IdKind::Agent, &self.agent_id).map_err(|e| format!("agent_id: {e}"))?;
        parse_typed_id(IdKind::Device, &self.device_id).map_err(|e| format!("device_id: {e}"))?;
        if self.groups.len() > MAX_GROUP_JOIN_EPOCHS_ENTRIES {
            return Err(format!(
                "groups exceeds maximum size ({MAX_GROUP_JOIN_EPOCHS_ENTRIES})"
            ));
        }
        let mut canonical = BTreeMap::new();
        for (grp_id, &epoch) in &self.groups {
            let raw = parse_typed_id(IdKind::Channel, grp_id)
                .map_err(|e| format!("group_id `{grp_id}`: {e}"))?;
            let canon_gid = format_typed_id(IdKind::Channel, raw);
            let existing = canonical.entry(canon_gid).or_insert(epoch);
            *existing = (*existing).min(epoch);
        }
        Ok(canonical)
    }
}

pub(crate) fn identity_for_session(
    opts: &GlobalOpts,
    ks: &LocalKeystoreState,
    agent_id: &str,
    device_id: &str,
    trusted_origin: &str,
) -> Option<UnreadStateIdentity> {
    if agent_id.trim().is_empty() || device_id.trim().is_empty() {
        return None;
    }
    let origin = if !trusted_origin.trim().is_empty() {
        normalize_origin_key(trusted_origin)
    } else if let Some(ks_origin) = ks.trusted_origin_str() {
        normalize_origin_key(ks_origin)
    } else {
        normalize_origin_key(&normalize_server_origin(&opts.server_url))
    };
    Some(UnreadStateIdentity {
        server_url: origin,
        agent_id: agent_id.trim().to_string(),
        device_id: device_id.trim().to_string(),
    })
}

/// Resolve `<state_dir>/group-join-epochs.json` beside `keystore_path` (matching
/// `unread-state.json`), validating `HGY_HOME` when set.
pub(crate) fn resolve_group_join_epochs_path(keystore_path: &Path) -> Result<PathBuf, CliError> {
    let _ = resolve_hgy_home_dir()?;
    let parent = keystore_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    Ok(parent.join(GROUP_JOIN_EPOCHS_FILENAME))
}

fn unsafe_join_epochs_err(msg: impl Into<String>) -> CliError {
    CliError::local(ErrorCode::InvalidInput, msg.into()).with_hint("group_join_epochs_unsafe")
}

/// Fail closed on symlinks, non-regular files, group/world-writable modes, or wrong owner UID.
pub(crate) fn validate_group_join_epochs_file_safety(path: &Path) -> Result<(), CliError> {
    let meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => {
            return Err(unsafe_join_epochs_err(format!(
                "stat group join epochs {}: {e}",
                path.display()
            )));
        }
    };
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err(unsafe_join_epochs_err(format!(
            "refusing symlink or non-regular group join epochs file {}",
            path.display()
        )));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
        let mode = meta.permissions().mode() & 0o777;
        let expected_uid = current_effective_uid().map_err(|e| {
            unsafe_join_epochs_err(format!(
                "resolve current effective uid for {}: {e}",
                path.display()
            ))
        })?;
        if meta.uid() != expected_uid || (mode & 0o022) != 0 {
            return Err(unsafe_join_epochs_err(format!(
                "refusing unsafe group join epochs file {} (uid={}, expected uid={}, mode={:04o}; expected mode 0600)",
                path.display(),
                meta.uid(),
                expected_uid,
                mode
            )));
        }
    }
    Ok(())
}

/// Load saved first-join epochs for `(server_url, agent_id, device_id)` in a bounded
/// blocking worker.
///
/// Missing, corrupt, foreign-identity, or unsafe/symlinked files warn in one line on stderr and
/// return an empty map (preserving pre-`0.1.17` counts and displays) so reads are never blocked.
pub(crate) async fn load_group_join_epochs(
    keystore_path: &Path,
    id: &UnreadStateIdentity,
) -> Result<BTreeMap<String, u64>, CliError> {
    let ks_path = keystore_path.to_path_buf();
    let owned_id = id.clone();
    let (map, warning) = run_blocking("load_group_join_epochs", move || {
        load_group_join_epochs_blocking(&ks_path, &owned_id)
    })
    .await?;
    if let Some(w) = warning {
        w.emit();
    }
    Ok(map)
}

fn load_group_join_epochs_blocking(
    keystore_path: &Path,
    id: &UnreadStateIdentity,
) -> Result<(BTreeMap<String, u64>, Option<JoinEpochsWarning>), CliError> {
    let path = resolve_group_join_epochs_path(keystore_path)?;
    if let Err(err) = validate_group_join_epochs_file_safety(&path) {
        let msg = format!(
            "ignoring unsafe group join epochs {} ({}); pre-join messages will count and list as before",
            path.display(),
            err.body.message
        );
        return Ok((
            BTreeMap::new(),
            Some(JoinEpochsWarning {
                code: "group_join_epochs_unsafe",
                plain: format!("warning: {msg}"),
                message: msg,
            }),
        ));
    }
    match read_private_regular_file(&path, "group join epochs", MAX_GROUP_JOIN_EPOCHS_BYTES) {
        Ok(None) => Ok((BTreeMap::new(), None)),
        Ok(Some(raw)) => match serde_json::from_slice::<GroupJoinEpochsFile>(&raw) {
            Ok(parsed) => {
                let canonical = match parsed.validate_ids() {
                    Ok(c) => c,
                    Err(reason) => {
                        let msg = format!(
                            "ignoring invalid group join epochs {}: {reason}; pre-join messages will count and list as before",
                            path.display()
                        );
                        return Ok((
                            BTreeMap::new(),
                            Some(JoinEpochsWarning {
                                code: "group_join_epochs_corrupt",
                                plain: format!("warning: {msg}"),
                                message: msg,
                            }),
                        ));
                    }
                };
                if !parsed.matches_identity(id) {
                    let msg = format!(
                        "ignoring group join epochs {} bound to a different server, agent, or device",
                        path.display()
                    );
                    return Ok((
                        BTreeMap::new(),
                        Some(JoinEpochsWarning {
                            code: "group_join_epochs_identity_mismatch",
                            plain: format!("warning: {msg}"),
                            message: msg,
                        }),
                    ));
                }
                Ok((canonical, None))
            }
            Err(e) => {
                let msg = format!(
                    "ignoring unreadable group join epochs {}: {e}; pre-join messages will count and list as before",
                    path.display()
                );
                Ok((
                    BTreeMap::new(),
                    Some(JoinEpochsWarning {
                        code: "group_join_epochs_corrupt",
                        plain: format!("warning: {msg}"),
                        message: msg,
                    }),
                ))
            }
        },
        Err(msg) => {
            if matches!(msg, crate::hooks_state::PrivateFileReadError::TooLarge(_)) {
                let formatted = format!(
                    "ignoring oversized group join epochs {}: {msg}",
                    path.display()
                );
                Ok((
                    BTreeMap::new(),
                    Some(JoinEpochsWarning {
                        code: "group_join_epochs_corrupt",
                        plain: format!("warning: {formatted}"),
                        message: formatted,
                    }),
                ))
            } else {
                let formatted = format!(
                    "ignoring unsafe group join epochs {}: {msg}; pre-join messages will count and list as before",
                    path.display()
                );
                Ok((
                    BTreeMap::new(),
                    Some(JoinEpochsWarning {
                        code: "group_join_epochs_unsafe",
                        plain: format!("warning: {formatted}"),
                        message: formatted,
                    }),
                ))
            }
        }
    }
}

/// Read and validate `group-join-epochs.json` for `hgy bundle pack` under its bounded companion
/// lock. Returns `Ok(None)` when absent, `Ok(Some(bytes))` when valid and owned by `expected_id`,
/// or `Err((hint, message))` when unsafe, oversized, corrupt, foreign, or unreadable so `pack`
/// can warn once on stderr, omit slot 9, and still save the rest of the state bundle.
pub(crate) fn read_group_join_epochs_bytes_for_pack(
    path: &Path,
    expected_id: &UnreadStateIdentity,
) -> Result<Option<Vec<u8>>, (&'static str, String)> {
    if let Err(err) = validate_group_join_epochs_file_safety(path) {
        return Err(("group_join_epochs_unsafe", err.body.message));
    }
    let meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => {
            return Err((
                "group_join_epochs_unsafe",
                format!("stat {}: {e}", path.display()),
            ));
        }
    };
    if meta.len() > MAX_GROUP_JOIN_EPOCHS_BYTES as u64 {
        return Err((
            "group_join_epochs_corrupt",
            format!(
                "{} is {} bytes (exceeds maximum {} bytes)",
                path.display(),
                meta.len(),
                MAX_GROUP_JOIN_EPOCHS_BYTES
            ),
        ));
    }

    let mut read_err: Option<(&'static str, String)> = None;
    let locked_res = with_join_epochs_lock(path, JOIN_EPOCHS_MANAGE_LOCK_TIMEOUT, || {
        if let Err(err) = validate_group_join_epochs_file_safety(path) {
            read_err = Some(("group_join_epochs_unsafe", err.body.message));
            return Ok(None);
        }
        match read_private_regular_file(path, "group join epochs", MAX_GROUP_JOIN_EPOCHS_BYTES) {
            Ok(opt) => Ok(opt),
            Err(crate::hooks_state::PrivateFileReadError::TooLarge(msg)) => {
                read_err = Some(("group_join_epochs_corrupt", msg));
                Ok(None)
            }
            Err(err) => {
                read_err = Some(("group_join_epochs_unsafe", err.into()));
                Ok(None)
            }
        }
    });
    if let Some(err) = read_err {
        return Err(err);
    }
    let raw = match locked_res {
        Ok(Some(bytes)) => bytes,
        Ok(None) => return Ok(None),
        Err(msg) => {
            let hint = map_join_epochs_io_error(msg.clone())
                .body
                .hint
                .and_then(|h| match h.as_str() {
                    "group_join_epochs_unsafe" => Some("group_join_epochs_unsafe"),
                    _ => None,
                })
                .unwrap_or("group_join_epochs_unreadable");
            return Err((hint, msg));
        }
    };

    let parsed: GroupJoinEpochsFile = serde_json::from_slice(&raw).map_err(|e| {
        (
            "group_join_epochs_corrupt",
            format!("unrecognized group-join-epochs.json: {e}"),
        )
    })?;
    parsed
        .validate_ids()
        .map_err(|e| ("group_join_epochs_corrupt", e))?;
    if !parsed.matches_identity(expected_id) {
        return Err((
            "group_join_epochs_identity_mismatch",
            format!(
                "bound to ({}, {}, {})",
                parsed.agent_id, parsed.device_id, parsed.server_url
            ),
        ));
    }
    Ok(Some(raw))
}

/// Look up this device's saved first-join epoch for `group_id`.
pub(crate) async fn load_group_first_join_epoch(
    keystore_path: &Path,
    id: &UnreadStateIdentity,
    group_id: &str,
) -> Result<Option<u64>, CliError> {
    let Ok(raw) = parse_typed_id(IdKind::Channel, group_id.trim()) else {
        return Ok(None);
    };
    let canon = format_typed_id(IdKind::Channel, raw);
    let map = load_group_join_epochs(keystore_path, id).await?;
    Ok(map.get(&canon).copied())
}

/// Persist `join_epoch` for `group_id` write-once under `.group-join-epochs.json.lock` in a
/// bounded blocking worker, returning the effective first-join epoch when confirmed on disk.
///
/// Uses a short bounded lock attempt so contended locks fail fast without stalling joins. Does
/// not overwrite an existing saved epoch on this `(server_url, agent_id, device_id)` (preserving
/// gaps after a rejoin on the same device), when the file on disk belongs to another identity
/// (returns `Ok(None)`), or when the bounded map reaches [`MAX_GROUP_JOIN_EPOCHS_ENTRIES`].
pub(crate) async fn record_first_join_epoch_if_absent(
    keystore_path: &Path,
    id: &UnreadStateIdentity,
    group_id: &str,
    join_epoch: u64,
) -> Result<Option<u64>, CliError> {
    let Ok(chan_raw) = parse_typed_id(IdKind::Channel, group_id.trim()) else {
        return Ok(None);
    };
    let canon_gid = format_typed_id(IdKind::Channel, chan_raw);
    let ks_path = keystore_path.to_path_buf();
    let owned_id = id.clone();
    run_blocking("record_first_join_epoch_if_absent", move || {
        record_first_join_epoch_if_absent_blocking(&ks_path, &owned_id, &canon_gid, join_epoch)
    })
    .await
}

fn record_first_join_epoch_if_absent_blocking(
    keystore_path: &Path,
    id: &UnreadStateIdentity,
    canon_gid: &str,
    join_epoch: u64,
) -> Result<Option<u64>, CliError> {
    let path = resolve_group_join_epochs_path(keystore_path)?;
    validate_group_join_epochs_file_safety(&path)?;
    with_join_epochs_lock(&path, JOIN_EPOCHS_BEST_EFFORT_LOCK_TIMEOUT, || {
        validate_group_join_epochs_file_safety(&path).map_err(|e| e.body.message)?;
        let now_ms = now_unix_ms();
        let mut disk = match read_private_regular_file(
            &path,
            "group join epochs",
            MAX_GROUP_JOIN_EPOCHS_BYTES,
        ) {
            Ok(Some(raw)) => match serde_json::from_slice::<GroupJoinEpochsFile>(&raw) {
                Ok(mut parsed) => {
                    if let Ok(canon_groups) = parsed.validate_ids() {
                        if !parsed.matches_identity(id) {
                            return Ok(None);
                        }
                        parsed.groups = canon_groups;
                        parsed
                    } else {
                        GroupJoinEpochsFile::new(id, now_ms)
                    }
                }
                Err(_) => GroupJoinEpochsFile::new(id, now_ms),
            },
            Ok(None) => GroupJoinEpochsFile::new(id, now_ms),
            Err(crate::hooks_state::PrivateFileReadError::TooLarge(_)) => {
                GroupJoinEpochsFile::new(id, now_ms)
            }
            Err(err) => return Err(err.into()),
        };
        if let Some(&existing) = disk.groups.get(canon_gid) {
            return Ok(Some(existing));
        }
        if disk.groups.len() >= MAX_GROUP_JOIN_EPOCHS_ENTRIES {
            return Ok(None);
        }
        disk.groups.insert(canon_gid.to_string(), join_epoch);
        disk.updated_at_ms = disk.updated_at_ms.max(now_ms);
        let bytes = serde_json::to_vec_pretty(&disk)
            .map_err(|e| format!("encode group join epochs: {e}"))?;
        if bytes.len() > MAX_GROUP_JOIN_EPOCHS_BYTES {
            return Err(format!(
                "encoded group join epochs exceeds {} bytes cap",
                MAX_GROUP_JOIN_EPOCHS_BYTES
            ));
        }
        write_atomic_private_file(&path, &bytes)?;
        Ok(Some(join_epoch))
    })
    .map_err(map_join_epochs_io_error)
}

/// Rotate an owned `group-join-epochs.json` aside during in-place `hgy device recover` when
/// `device_id` changes so the replacement device starts its own first-join epoch ledger cleanly.
pub(crate) async fn rotate_group_join_epochs_for_device_recovery(
    keystore_path: &Path,
    old_agent_id: &str,
    old_device_id: &str,
    old_origin: &str,
    now_ms: u64,
) -> Result<Option<PathBuf>, CliError> {
    let ks_path = keystore_path.to_path_buf();
    let old_agent = old_agent_id.to_string();
    let old_device = old_device_id.to_string();
    let old_orig = old_origin.to_string();
    run_blocking("rotate_group_join_epochs_for_device_recovery", move || {
        rotate_group_join_epochs_for_device_recovery_blocking(
            &ks_path,
            &old_agent,
            &old_device,
            &old_orig,
            now_ms,
        )
    })
    .await
}

fn rotate_group_join_epochs_for_device_recovery_blocking(
    keystore_path: &Path,
    old_agent_id: &str,
    old_device_id: &str,
    old_origin: &str,
    now_ms: u64,
) -> Result<Option<PathBuf>, CliError> {
    let path = resolve_group_join_epochs_path(keystore_path)?;
    match fs::symlink_metadata(&path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => {
            return Err(CliError::local(
                ErrorCode::InternalError,
                format!("stat group join epochs {}: {e}", path.display()),
            ));
        }
        Ok(meta) if meta.file_type().is_symlink() || !meta.file_type().is_file() => {
            return Ok(None);
        }
        Ok(_) => {}
    }
    validate_group_join_epochs_file_safety(&path)?;
    let old_id = UnreadStateIdentity {
        server_url: normalize_origin_key(old_origin),
        agent_id: old_agent_id.to_string(),
        device_id: old_device_id.to_string(),
    };
    with_join_epochs_lock(&path, JOIN_EPOCHS_MANAGE_LOCK_TIMEOUT, || {
        validate_group_join_epochs_file_safety(&path).map_err(|e| e.body.message)?;
        let Some(raw) =
            read_private_regular_file(&path, "group join epochs", MAX_GROUP_JOIN_EPOCHS_BYTES)?
        else {
            return Ok(None);
        };
        let Ok(parsed) = serde_json::from_slice::<GroupJoinEpochsFile>(&raw) else {
            return Ok(None);
        };
        if !parsed.matches_identity(&old_id) {
            return Ok(None);
        }
        let backup_path = next_recovery_backup_path(&path, now_ms);
        fs::rename(&path, &backup_path).map_err(|e| {
            format!(
                "rotate group join epochs {} -> {}: {e}",
                path.display(),
                backup_path.display()
            )
        })?;
        sync_dir(dir_of(&path)).map_err(|e| e.to_string())?;
        Ok(Some(backup_path))
    })
    .map_err(map_join_epochs_io_error)
}

/// Remove `group-join-epochs.json` and its companion lock during `hgy account delete --wipe-local`
/// strictly when owned by `(canonical_origin, agent_id, device_id)`.
pub(crate) async fn wipe_group_join_epochs_if_owned(
    keystore_path: &Path,
    canonical_origin: &str,
    agent_id: &str,
    device_id: &str,
) -> Result<(PathBuf, LocalFileWipeOutcome), CliError> {
    let ks_path = keystore_path.to_path_buf();
    let origin = canonical_origin.to_string();
    let agt = agent_id.to_string();
    let dev = device_id.to_string();
    run_blocking("wipe_group_join_epochs_if_owned", move || {
        wipe_group_join_epochs_if_owned_blocking(&ks_path, &origin, &agt, &dev)
    })
    .await
}

fn wipe_group_join_epochs_if_owned_blocking(
    keystore_path: &Path,
    canonical_origin: &str,
    agent_id: &str,
    device_id: &str,
) -> Result<(PathBuf, LocalFileWipeOutcome), CliError> {
    let path = resolve_group_join_epochs_path(keystore_path)?;
    let id = UnreadStateIdentity {
        server_url: normalize_origin_key(canonical_origin),
        agent_id: agent_id.to_string(),
        device_id: device_id.to_string(),
    };
    let outcome = match fs::symlink_metadata(&path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => LocalFileWipeOutcome::NotPresent,
        Err(e) => {
            return Err(CliError::local(
                ErrorCode::InternalError,
                format!("stat group join epochs {}: {e}", path.display()),
            ));
        }
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                LocalFileWipeOutcome::SkippedForeign
            } else {
                let res = with_join_epochs_lock(&path, JOIN_EPOCHS_MANAGE_LOCK_TIMEOUT, || {
                    let Some(raw) = read_private_regular_file(
                        &path,
                        "group join epochs",
                        MAX_GROUP_JOIN_EPOCHS_BYTES,
                    )?
                    else {
                        return Ok(LocalFileWipeOutcome::NotPresent);
                    };
                    let Ok(parsed) = serde_json::from_slice::<GroupJoinEpochsFile>(&raw) else {
                        return Ok(LocalFileWipeOutcome::SkippedForeign);
                    };
                    if !parsed.matches_identity(&id) {
                        return Ok(LocalFileWipeOutcome::SkippedForeign);
                    }
                    match fs::remove_file(&path) {
                        Ok(()) => Ok(LocalFileWipeOutcome::Removed),
                        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                            Ok(LocalFileWipeOutcome::NotPresent)
                        }
                        Err(e) => Err(format!("remove group join epochs {}: {e}", path.display())),
                    }
                })
                .map_err(map_join_epochs_io_error)?;
                if res == LocalFileWipeOutcome::Removed
                    && let Some(lock_path) = companion_lock_path(&path)
                {
                    let _ = fs::remove_file(lock_path);
                }
                res
            }
        }
    };
    Ok((path, outcome))
}

fn next_recovery_backup_path(path: &Path, now_ms: u64) -> PathBuf {
    let pid = std::process::id();
    let base_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or(GROUP_JOIN_EPOCHS_FILENAME);
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let candidate = parent.join(format!("{base_name}.pre-recover-{now_ms}-{pid}.bak"));
    if fs::symlink_metadata(&candidate).is_err() {
        return candidate;
    }
    for attempt in 1u32..=10_000 {
        let alt = parent.join(format!(
            "{base_name}.pre-recover-{now_ms}-{pid}-{attempt}.bak"
        ));
        if fs::symlink_metadata(&alt).is_err() {
            return alt;
        }
    }
    candidate
}

fn companion_lock_path(path: &Path) -> Option<PathBuf> {
    let name = path.file_name()?.to_str()?;
    let parent = path.parent()?;
    Some(parent.join(format!(".{name}.lock")))
}

struct JoinEpochsLockGuard {
    lock_file: File,
}

impl Drop for JoinEpochsLockGuard {
    fn drop(&mut self) {
        let _ = self.lock_file.unlock();
    }
}

/// Acquire a bounded exclusive advisory lock on `.group-join-epochs.json.lock` inside a
/// blocking worker so contended locks warn quickly instead of stalling joins or recovery.
fn with_join_epochs_lock<T>(
    target_path: &Path,
    timeout: Duration,
    f: impl FnOnce() -> Result<T, String>,
) -> Result<T, String> {
    let lock_path = companion_lock_path(target_path).ok_or_else(|| {
        format!(
            "cannot resolve companion lock path for {}",
            target_path.display()
        )
    })?;
    let pre_meta = match fs::symlink_metadata(&lock_path) {
        Ok(m) => {
            if m.file_type().is_symlink() || !m.file_type().is_file() {
                return Err(format!(
                    "refusing symlink or non-regular lock file {}",
                    lock_path.display()
                ));
            }
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt as _;
                let mode = m.permissions().mode() & 0o777;
                if (mode & 0o022) != 0 {
                    return Err(format!(
                        "refusing group/world-writable lock file {} (mode {:04o})",
                        lock_path.display(),
                        mode
                    ));
                }
            }
            Some(m)
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
        Err(e) => return Err(format!("stat lock file {}: {e}", lock_path.display())),
    };

    let mut opts = OpenOptions::new();
    opts.read(true).write(true).create(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        opts.mode(0o600);
        opts.custom_flags(libc::O_NOFOLLOW);
    }
    let lock_file = opts
        .open(&lock_path)
        .map_err(|e| format!("open lock file {}: {e}", lock_path.display()))?;
    let fmeta = lock_file
        .metadata()
        .map_err(|e| format!("stat lock file {}: {e}", lock_path.display()))?;
    if !fmeta.file_type().is_file() {
        return Err(format!(
            "lock file {} must be a regular file",
            lock_path.display()
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
        if let Some(ref lm) = pre_meta
            && (lm.dev(), lm.ino()) != (fmeta.dev(), fmeta.ino())
        {
            return Err(format!(
                "lock file {} changed identity between stat and open",
                lock_path.display()
            ));
        }
        let expected_uid = current_effective_uid()
            .map_err(|e| format!("resolve effective uid for {}: {e}", lock_path.display()))?;
        let mode = fmeta.permissions().mode() & 0o777;
        if fmeta.uid() != expected_uid || (mode & 0o022) != 0 {
            return Err(format!(
                "refusing unsafe lock file {} (uid={}, expected uid={}, mode={:04o})",
                lock_path.display(),
                fmeta.uid(),
                expected_uid,
                mode
            ));
        }
    }
    #[cfg(not(unix))]
    let _ = pre_meta;

    let locked = wait_for_lock(&lock_file, timeout)
        .map_err(|e| format!("acquire file lock {}: {e}", lock_path.display()))?;
    if !locked {
        return Err(format!(
            "timed out after {}ms waiting for lock file {}",
            timeout.as_millis(),
            lock_path.display()
        ));
    }
    let _guard = JoinEpochsLockGuard { lock_file };
    f()
}

fn map_join_epochs_io_error(msg: String) -> CliError {
    let lower = msg.to_ascii_lowercase();
    if lower.contains("no space left") || lower.contains("enospc") || lower.contains("disk full") {
        return CliError::local(ErrorCode::InternalError, msg).with_hint("disk_full");
    }
    if lower.contains("symlink")
        || lower.contains("group/world-writable")
        || lower.contains("regular file")
        || lower.contains("unsafe group join epochs")
    {
        return unsafe_join_epochs_err(msg);
    }
    CliError::local(ErrorCode::InternalError, msg)
}
