//! Local unread-marker persistence for `hgy inbox --unread` and `hgy inbox --ack`.
//!
//! Unread markers (`read_event_id`, `read_inbox_event_id`, `read_mls_event_id`, `opening_acked`)
//! advance **ONLY** on an explicit `hgy inbox --unread --ack` (strictly after stdout flushes
//! cleanly) or standalone `hgy inbox --ack <target> [--through <evt_id>]`. Plain `hgy dm read`,
//! `hgy group read`, `hgy inbox`, and `hgy following` never mutate unread markers automatically.
//!
//! Stored in a single `0o600` JSON file (`unread-state.json`) under `HGY_HOME` (or `$HOME/.hgy` /
//! `<passwd_home>/.hgy` when `HGY_HOME` is unset, via `hooks_config::try_default_bba_state_path`),
//! guarded by `.unread-state.json.lock`, bound to `(server_url, agent_id, device_id)`, and
//! updated atomically via temp-file + `sync_all` + `rename` + fallible parent-dir sync.

use crate::GlobalOpts;
use crate::client::CliError;
use crate::hooks_config::{WatchDaemonConfig, os_passwd_home_dir, try_default_bba_state_path};
use crate::hooks_runtime::now_unix_ms;
use crate::hooks_state::{
    normalize_origin_key, read_private_regular_file, with_private_file_lock,
    write_atomic_private_file,
};
use crate::keystore::{LocalKeystoreState, normalize_server_origin};
use crate::mls_state::LocalFileWipeOutcome;
use crate::stderr_out::{StderrLevel, emit_structured};
use crate::watch_stream::{load_following_cursor, load_groups_cursor};
use bba_proto::{ErrorCode, IdKind, parse_typed_id};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

pub(crate) const UNREAD_STATE_SCHEMA_VERSION: u16 = 1;
pub(crate) const UNREAD_STATE_FILENAME: &str = "unread-state.json";
pub(crate) const MAX_UNREAD_STATE_BYTES: usize = 2 * 1024 * 1024;
pub(crate) const MAX_DMS_TRACKED: usize = 2_048;
pub(crate) const MAX_GROUPS_TRACKED: usize = 2_048;
pub(crate) const STORED_INBOX_LANES: [&str; 5] = ["admin", "dm", "social", "market", "saved"];

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct UnreadStateIdentity {
    pub(crate) server_url: String,
    pub(crate) agent_id: String,
    pub(crate) device_id: String,
}

impl UnreadStateIdentity {
    pub(crate) fn from_opts_and_keystore(
        opts: &GlobalOpts,
        ks: &LocalKeystoreState,
    ) -> Option<Self> {
        let agent_id = ks.agent_id.as_deref()?.trim();
        let device_id = ks.device_id.as_deref()?.trim();
        if agent_id.is_empty() || device_id.is_empty() {
            return None;
        }
        let origin = ks
            .trusted_origin_str()
            .map(normalize_origin_key)
            .unwrap_or_else(|| normalize_origin_key(&normalize_server_origin(&opts.server_url)));
        Some(Self {
            server_url: origin,
            agent_id: agent_id.to_string(),
            device_id: device_id.to_string(),
        })
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub(crate) struct LaneUnreadMarker {
    /// Explicit acknowledged watermark (moves only on `--ack`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) read_event_id: Option<String>,
    /// Highest contiguous event ID reported by the last `hgy inbox --unread` scan, used by a
    /// subsequent standalone `hgy inbox --ack lane:<lane>` or `--ack all` without `--through`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) last_reported_event_id: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub(crate) struct DmUnreadMarker {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) group_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) peer_agent_id: Option<String>,
    /// Explicit acknowledged watermark in the `dm` inbox lane (`event_id` namespace).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) read_inbox_event_id: Option<String>,
    /// Explicit acknowledged watermark in the DM's PQ-MLS message stream (`msg_id` namespace),
    /// kept separate from `read_inbox_event_id` so `hgy dm read --unread` filters cleanly.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) read_mls_event_id: Option<String>,
    /// `true` once an incoming opening DM (`dm_request` on an active DM) has been explicitly
    /// acknowledged.
    #[serde(default)]
    pub(crate) opening_acked: bool,
    /// Last reported inbox-lane frontier for standalone `hgy inbox --ack dm:<dm_id>`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) last_reported_inbox_event_id: Option<String>,
    /// Last reported MLS `msg_id` frontier for standalone `hgy inbox --ack dm:<dm_id>`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) last_reported_mls_event_id: Option<String>,
    /// `true` when the last unread scan reported an unacknowledged opening message on this DM.
    #[serde(default)]
    pub(crate) last_reported_opening: bool,
    #[serde(default)]
    pub(crate) updated_at_ms: u64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub(crate) struct GroupUnreadMarker {
    /// Explicit acknowledged watermark in the group's message stream (moves only on `--ack`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) read_event_id: Option<String>,
    /// Last reported contiguous message ID for standalone `hgy inbox --ack group:<grp_id>`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) last_reported_event_id: Option<String>,
    /// Round-robin rotation timestamp for bounded `--max-groups` scanning.
    #[serde(default)]
    pub(crate) last_checked_at_ms: u64,
    #[serde(default)]
    pub(crate) updated_at_ms: u64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub(crate) struct FollowingUnreadMarker {
    /// Explicit acknowledged publication cursor (moves only on `--ack`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) read_event_id: Option<String>,
    /// Last reported contiguous publication cursor for standalone `hgy inbox --ack following`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) last_reported_event_id: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct UnreadStateFile {
    pub(crate) schema_version: u16,
    pub(crate) server_url: String,
    pub(crate) agent_id: String,
    pub(crate) device_id: String,
    pub(crate) updated_at_ms: u64,
    #[serde(default)]
    pub(crate) inbox_lanes: BTreeMap<String, LaneUnreadMarker>,
    #[serde(default)]
    pub(crate) dms: BTreeMap<String, DmUnreadMarker>,
    #[serde(default)]
    pub(crate) groups: BTreeMap<String, GroupUnreadMarker>,
    #[serde(default)]
    pub(crate) following: FollowingUnreadMarker,
}

impl UnreadStateFile {
    pub(crate) fn new(id: &UnreadStateIdentity, now_ms: u64) -> Self {
        Self {
            schema_version: UNREAD_STATE_SCHEMA_VERSION,
            server_url: id.server_url.clone(),
            agent_id: id.agent_id.clone(),
            device_id: id.device_id.clone(),
            updated_at_ms: now_ms,
            inbox_lanes: BTreeMap::new(),
            dms: BTreeMap::new(),
            groups: BTreeMap::new(),
            following: FollowingUnreadMarker::default(),
        }
    }

    pub(crate) fn matches_identity(&self, id: &UnreadStateIdentity) -> bool {
        normalize_origin_key(&self.server_url) == id.server_url
            && self.agent_id == id.agent_id
            && self.device_id == id.device_id
    }

    pub(crate) fn enforce_bounds(&mut self, active_group_ids: Option<&BTreeSet<String>>) {
        if let Some(active) = active_group_ids {
            self.groups.retain(|gid, _| active.contains(gid));
        }
        if self.dms.len() > MAX_DMS_TRACKED {
            let mut candidates: Vec<(u64, String)> = self
                .dms
                .iter()
                .map(|(k, v)| (v.updated_at_ms, k.clone()))
                .collect();
            candidates.sort();
            let remove_n = self.dms.len() - MAX_DMS_TRACKED;
            for (_, key) in candidates.into_iter().take(remove_n) {
                self.dms.remove(&key);
            }
        }
        if self.groups.len() > MAX_GROUPS_TRACKED {
            let mut candidates: Vec<(u64, String)> = self
                .groups
                .iter()
                .map(|(k, v)| (v.last_checked_at_ms, k.clone()))
                .collect();
            candidates.sort();
            let remove_n = self.groups.len() - MAX_GROUPS_TRACKED;
            for (_, key) in candidates.into_iter().take(remove_n) {
                self.groups.remove(&key);
            }
        }
    }

    fn validate_ids(&self) -> Result<(), String> {
        if self.schema_version != UNREAD_STATE_SCHEMA_VERSION {
            return Err(format!(
                "unsupported unread-state schema_version {}",
                self.schema_version
            ));
        }
        parse_typed_id(IdKind::Agent, &self.agent_id).map_err(|e| format!("agent_id: {e}"))?;
        parse_typed_id(IdKind::Device, &self.device_id).map_err(|e| format!("device_id: {e}"))?;
        for (lane, m) in &self.inbox_lanes {
            if !STORED_INBOX_LANES.contains(&lane.as_str()) {
                return Err(format!("unknown inbox lane `{lane}`"));
            }
            validate_opt_evt(m.read_event_id.as_deref(), "lane.read_event_id")?;
            validate_opt_evt(
                m.last_reported_event_id.as_deref(),
                "lane.last_reported_event_id",
            )?;
        }
        for (dm_id, m) in &self.dms {
            parse_typed_id(IdKind::Dm, dm_id).map_err(|e| format!("dm_id `{dm_id}`: {e}"))?;
            if let Some(ref gid) = m.group_id {
                parse_typed_id(IdKind::Channel, gid)
                    .map_err(|e| format!("group_id `{gid}`: {e}"))?;
            }
            if let Some(ref pid) = m.peer_agent_id {
                parse_typed_id(IdKind::Agent, pid)
                    .map_err(|e| format!("peer_agent_id `{pid}`: {e}"))?;
            }
            validate_opt_evt(m.read_inbox_event_id.as_deref(), "dm.read_inbox_event_id")?;
            validate_opt_evt(m.read_mls_event_id.as_deref(), "dm.read_mls_event_id")?;
            validate_opt_evt(
                m.last_reported_inbox_event_id.as_deref(),
                "dm.last_reported_inbox_event_id",
            )?;
            validate_opt_evt(
                m.last_reported_mls_event_id.as_deref(),
                "dm.last_reported_mls_event_id",
            )?;
        }
        for (grp_id, m) in &self.groups {
            parse_typed_id(IdKind::Channel, grp_id)
                .map_err(|e| format!("group_id `{grp_id}`: {e}"))?;
            validate_opt_evt(m.read_event_id.as_deref(), "group.read_event_id")?;
            validate_opt_evt(
                m.last_reported_event_id.as_deref(),
                "group.last_reported_event_id",
            )?;
        }
        validate_opt_evt(
            self.following.read_event_id.as_deref(),
            "following.read_event_id",
        )?;
        validate_opt_evt(
            self.following.last_reported_event_id.as_deref(),
            "following.last_reported_event_id",
        )?;
        Ok(())
    }
}

fn validate_opt_evt(id: Option<&str>, field: &str) -> Result<(), String> {
    if let Some(val) = id {
        parse_typed_id(IdKind::Event, val).map_err(|e| format!("{field} `{val}`: {e}"))?;
    }
    Ok(())
}

pub(crate) fn event_id_raw(id: &str) -> Option<u64> {
    parse_typed_id(IdKind::Event, id.trim()).ok()
}

pub(crate) fn pick_higher_event_id(a: Option<&str>, b: Option<&str>) -> Option<String> {
    match (
        a.and_then(|s| event_id_raw(s).map(|r| (r, s))),
        b.and_then(|s| event_id_raw(s).map(|r| (r, s))),
    ) {
        (Some((ra, sa)), Some((rb, sb))) => Some(if rb > ra {
            sb.to_string()
        } else {
            sa.to_string()
        }),
        (Some((_, sa)), None) => Some(sa.to_string()),
        (None, Some((_, sb))) => Some(sb.to_string()),
        (None, None) => None,
    }
}

/// Resolve `<state_dir>/unread-state.json` via shared `try_default_bba_state_path` (strictly
/// validating `HGY_HOME` when set).
pub(crate) fn resolve_unread_state_path() -> Result<PathBuf, CliError> {
    try_default_bba_state_path(UNREAD_STATE_FILENAME)
}

fn unsafe_state_err(msg: impl Into<String>, hint: &'static str) -> CliError {
    let mut err = CliError::local(ErrorCode::InvalidInput, msg.into());
    err.body = err.body.with_hint(hint);
    err
}

/// Fail closed on symlinks, non-regular files, group/world-writable modes, or wrong owner UID.
pub(crate) fn validate_unread_state_file_safety(path: &Path) -> Result<(), CliError> {
    let meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => {
            return Err(unsafe_state_err(
                format!("stat unread state {}: {e}", path.display()),
                "unread_state_unsafe",
            ));
        }
    };
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err(unsafe_state_err(
            format!(
                "refusing symlink or non-regular unread state file {}",
                path.display()
            ),
            "unread_state_unsafe",
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
        let mode = meta.permissions().mode() & 0o777;
        let expected_uid = os_passwd_home_dir()
            .and_then(|p| fs::metadata(p).ok())
            .map(|m| m.uid());
        let uid_mismatch = expected_uid.is_some_and(|euid| meta.uid() != euid);
        if uid_mismatch || (mode & 0o022) != 0 {
            return Err(unsafe_state_err(
                format!(
                    "refusing unsafe unread state file {} (uid={}, mode={:04o}; expected current user, mode 0600)",
                    path.display(),
                    meta.uid(),
                    mode
                ),
                "unread_state_unsafe",
            ));
        }
    }
    Ok(())
}

pub(crate) struct LoadedUnreadState {
    pub(crate) state: UnreadStateFile,
    /// `false` when an on-disk file belongs to a different `(server_url, agent_id, device_id)` so
    /// we must not clobber the other identity's markers.
    pub(crate) writable: bool,
}

/// Load `unread-state.json` safely, applying cold-start seeding ONLY from
/// `watch-cursor.json.{following,groups}` (never from `mls-state.enc` fetch watermarks) when
/// absent or corrupt.
pub(crate) fn load_unread_state(
    path: &Path,
    id: &UnreadStateIdentity,
    _opts: &GlobalOpts,
) -> Result<LoadedUnreadState, CliError> {
    validate_unread_state_file_safety(path)?;
    let now_ms = now_unix_ms();
    match read_private_regular_file(path, "unread state", MAX_UNREAD_STATE_BYTES) {
        Ok(None) => {
            let mut fresh = UnreadStateFile::new(id, now_ms);
            seed_cold_start(&mut fresh, id);
            Ok(LoadedUnreadState {
                state: fresh,
                writable: true,
            })
        }
        Ok(Some(raw)) => match serde_json::from_slice::<UnreadStateFile>(&raw) {
            Ok(parsed) => {
                if let Err(reason) = parsed.validate_ids() {
                    emit_structured(
                        StderrLevel::Warn,
                        Some("unread_state_corrupt"),
                        &format!(
                            "ignoring invalid unread state {}: {reason}; rebuilding from watch cursors",
                            path.display()
                        ),
                        None,
                        &format!(
                            "warning: ignoring invalid unread state {}: {reason}; rebuilding from watch cursors",
                            path.display()
                        ),
                    );
                    let mut fresh = UnreadStateFile::new(id, now_ms);
                    seed_cold_start(&mut fresh, id);
                    return Ok(LoadedUnreadState {
                        state: fresh,
                        writable: true,
                    });
                }
                if !parsed.matches_identity(id) {
                    emit_structured(
                        StderrLevel::Warn,
                        Some("unread_state_identity_mismatch"),
                        &format!(
                            "ignoring unread state {} bound to a different server, agent, or device",
                            path.display()
                        ),
                        None,
                        &format!(
                            "warning: ignoring unread state {} bound to a different server, agent, or device",
                            path.display()
                        ),
                    );
                    let mut fresh = UnreadStateFile::new(id, now_ms);
                    seed_cold_start(&mut fresh, id);
                    return Ok(LoadedUnreadState {
                        state: fresh,
                        writable: false,
                    });
                }
                Ok(LoadedUnreadState {
                    state: parsed,
                    writable: true,
                })
            }
            Err(e) => {
                emit_structured(
                    StderrLevel::Warn,
                    Some("unread_state_corrupt"),
                    &format!(
                        "ignoring unreadable unread state {}: {e}; rebuilding from watch cursors",
                        path.display()
                    ),
                    None,
                    &format!(
                        "warning: ignoring unreadable unread state {}: {e}; rebuilding from watch cursors",
                        path.display()
                    ),
                );
                let mut fresh = UnreadStateFile::new(id, now_ms);
                seed_cold_start(&mut fresh, id);
                Ok(LoadedUnreadState {
                    state: fresh,
                    writable: true,
                })
            }
        },
        Err(msg) => {
            if msg.contains("exceeds max size") {
                emit_structured(
                    StderrLevel::Warn,
                    Some("unread_state_corrupt"),
                    &format!("ignoring oversized unread state {}: {msg}", path.display()),
                    None,
                    &format!(
                        "warning: ignoring oversized unread state {}: {msg}",
                        path.display()
                    ),
                );
                let mut fresh = UnreadStateFile::new(id, now_ms);
                seed_cold_start(&mut fresh, id);
                return Ok(LoadedUnreadState {
                    state: fresh,
                    writable: true,
                });
            }
            Err(unsafe_state_err(msg, "unread_state_unsafe"))
        }
    }
}

/// Seed cold-start read watermarks strictly from `watch-cursor.json.{following,groups}` (read-only).
/// Never seeds from `mls-state.enc` fetch watermarks so an interrupted MLS sync can never promote
/// fetched-but-unseen messages to read.
fn seed_cold_start(state: &mut UnreadStateFile, id: &UnreadStateIdentity) {
    let default_watch = WatchDaemonConfig::default();
    if let Some(cur) = load_following_cursor(
        &default_watch.following_cursor_path,
        &id.server_url,
        &id.agent_id,
        &id.device_id,
    ) {
        state.following.read_event_id =
            pick_higher_event_id(state.following.read_event_id.as_deref(), Some(&cur));
    }
    let watch_groups = load_groups_cursor(
        &default_watch.groups_cursor_path,
        &id.server_url,
        &id.agent_id,
        &id.device_id,
    );
    for (gid, entry) in watch_groups {
        if let Some(last_id) = entry.last_msg_id {
            let slot = state.groups.entry(gid).or_default();
            slot.read_event_id =
                pick_higher_event_id(slot.read_event_id.as_deref(), Some(&last_id));
        }
    }
}

/// Atomically reload, apply `mutate`, and persist `unread-state.json` under its companion
/// `.unread-state.json.lock`.
pub(crate) fn save_unread_state_merged(
    path: &Path,
    id: &UnreadStateIdentity,
    active_group_ids: Option<&BTreeSet<String>>,
    mutate: impl FnOnce(&mut UnreadStateFile, u64),
) -> Result<(), CliError> {
    validate_unread_state_file_safety(path)?;
    with_private_file_lock(path, || {
        validate_unread_state_file_safety(path).map_err(|e| e.body.message)?;
        let now_ms = now_unix_ms();
        let mut disk_state =
            match read_private_regular_file(path, "unread state", MAX_UNREAD_STATE_BYTES) {
                Ok(Some(raw)) => match serde_json::from_slice::<UnreadStateFile>(&raw) {
                    Ok(parsed) if parsed.validate_ids().is_ok() => {
                        if !parsed.matches_identity(id) {
                            return Ok(());
                        }
                        parsed
                    }
                    _ => {
                        let mut fresh = UnreadStateFile::new(id, now_ms);
                        seed_cold_start(&mut fresh, id);
                        fresh
                    }
                },
                Ok(None) => {
                    let mut fresh = UnreadStateFile::new(id, now_ms);
                    seed_cold_start(&mut fresh, id);
                    fresh
                }
                Err(msg) if msg.contains("exceeds max size") => {
                    let mut fresh = UnreadStateFile::new(id, now_ms);
                    seed_cold_start(&mut fresh, id);
                    fresh
                }
                Err(msg) => return Err(msg),
            };
        mutate(&mut disk_state, now_ms);
        disk_state.updated_at_ms = disk_state.updated_at_ms.max(now_ms);
        disk_state.enforce_bounds(active_group_ids);
        let bytes = serde_json::to_vec_pretty(&disk_state)
            .map_err(|e| format!("encode unread state: {e}"))?;
        if bytes.len() > MAX_UNREAD_STATE_BYTES {
            return Err(format!(
                "encoded unread state exceeds {} bytes cap",
                MAX_UNREAD_STATE_BYTES
            ));
        }
        write_atomic_private_file(path, &bytes)?;
        sync_parent_dir_fallible(path)?;
        Ok(())
    })
    .map_err(map_state_io_error)
}

fn sync_parent_dir_fallible(path: &Path) -> Result<(), String> {
    let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) else {
        return Ok(());
    };
    #[cfg(unix)]
    {
        let dir = fs::File::open(parent)
            .map_err(|e| format!("open parent dir {} for fsync: {e}", parent.display()))?;
        dir.sync_all()
            .map_err(|e| format!("fsync parent dir {}: {e}", parent.display()))?;
    }
    #[cfg(not(unix))]
    let _ = parent;
    Ok(())
}

fn map_state_io_error(msg: String) -> CliError {
    let lower = msg.to_ascii_lowercase();
    if lower.contains("no space left") || lower.contains("enospc") || lower.contains("disk full") {
        let mut err = CliError::local(ErrorCode::InternalError, msg);
        err.body = err.body.with_hint("disk_full");
        return err;
    }
    if lower.contains("symlink")
        || lower.contains("group/world-writable")
        || lower.contains("regular file")
        || lower.contains("unsafe unread state")
    {
        return unsafe_state_err(msg, "unread_state_unsafe");
    }
    CliError::local(ErrorCode::InternalError, msg)
}

/// Read the saved explicit-ack MLS message watermark (`read_mls_event_id`) for one DM
/// (`hgy dm read --unread`). Read-only; never mutates `unread-state.json`.
pub(crate) fn read_dm_unread_marker(
    opts: &GlobalOpts,
    ks: &LocalKeystoreState,
    dm_id: &str,
) -> Result<Option<String>, CliError> {
    let Some(id) = UnreadStateIdentity::from_opts_and_keystore(opts, ks) else {
        return Ok(None);
    };
    let path = resolve_unread_state_path()?;
    let loaded = load_unread_state(&path, &id, opts)?;
    Ok(loaded
        .state
        .dms
        .get(dm_id)
        .and_then(|m| m.read_mls_event_id.clone()))
}

/// Read the saved explicit-ack watermark (`read_event_id`) for one group
/// (`hgy group read --unread`). Read-only; never mutates `unread-state.json` or opens
/// `mls-state.enc`.
pub(crate) fn read_group_unread_marker(
    opts: &GlobalOpts,
    ks: &LocalKeystoreState,
    _passphrase: &[u8],
    group_id: &str,
) -> Result<Option<String>, CliError> {
    let Some(id) = UnreadStateIdentity::from_opts_and_keystore(opts, ks) else {
        return Ok(None);
    };
    let path = resolve_unread_state_path()?;
    let loaded = load_unread_state(&path, &id, opts)?;
    Ok(loaded
        .state
        .groups
        .get(group_id)
        .and_then(|m| m.read_event_id.clone()))
}

/// Remove `unread-state.json` and its companion lock during `hgy account delete --wipe-local`
/// strictly when owned by `(canonical_origin, agent_id, device_id)`.
pub(crate) fn wipe_unread_state_if_owned(
    canonical_origin: &str,
    agent_id: &str,
    device_id: &str,
) -> Result<(PathBuf, LocalFileWipeOutcome), CliError> {
    let path = resolve_unread_state_path()?;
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
                format!("stat unread state {}: {e}", path.display()),
            ));
        }
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                LocalFileWipeOutcome::SkippedForeign
            } else {
                let res = with_private_file_lock(&path, || {
                    let Some(raw) =
                        read_private_regular_file(&path, "unread state", MAX_UNREAD_STATE_BYTES)?
                    else {
                        return Ok(LocalFileWipeOutcome::NotPresent);
                    };
                    let Ok(parsed) = serde_json::from_slice::<UnreadStateFile>(&raw) else {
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
                        Err(e) => Err(format!("remove unread state {}: {e}", path.display())),
                    }
                })
                .map_err(map_state_io_error)?;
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

fn companion_lock_path(path: &Path) -> Option<PathBuf> {
    let name = path.file_name()?.to_str()?;
    let parent = path.parent()?;
    Some(parent.join(format!(".{name}.lock")))
}
