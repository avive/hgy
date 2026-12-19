//! Local unread-marker persistence for `hgy inbox --unread`, `hgy inbox --ack`, and automatic
//! monotonic marker advancement from `hgy dm read`, `hgy group read`, `hgy inbox`, and
//! `hgy following`.
//!
//! Stored in a single `0o600` JSON file (`unread-state.json`) under `HGY_HOME` (falling back to
//! `hooks_config::default_bba_state_path("unread-state.json")` until Slice 3 wires `HGY_HOME`
//! globally), guarded by `.unread-state.json.lock`, bound to `(server_url, agent_id, device_id)`,
//! and updated atomically via temp-file + `sync_all` + `rename` + fallible parent-dir sync.

use crate::GlobalOpts;
use crate::client::CliError;
use crate::hooks_config::{
    WatchDaemonConfig, default_bba_state_path, expand_user_path_with_homes, os_passwd_home_dir,
};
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
use std::ffi::OsStr;
use std::fs;
use std::path::{Path, PathBuf};

pub(crate) const UNREAD_STATE_SCHEMA_VERSION: u16 = 1;
pub(crate) const UNREAD_STATE_FILENAME: &str = "unread-state.json";
pub(crate) const MAX_UNREAD_STATE_BYTES: usize = 2 * 1024 * 1024;
pub(crate) const MAX_DMS_TRACKED: usize = 2_048;
pub(crate) const MAX_GROUPS_TRACKED: usize = 2_048;
pub(crate) const MAX_UNREAD_IDS_PER_DM: usize = 256;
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) read_event_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) fetched_event_id: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub(crate) struct DmUnreadMarker {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) group_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) peer_agent_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) read_event_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) last_seen_event_id: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(crate) unread_event_ids: Vec<String>,
    #[serde(default)]
    pub(crate) unread_overflow: bool,
    #[serde(default)]
    pub(crate) has_burned_on_read: bool,
    #[serde(default)]
    pub(crate) updated_at_ms: u64,
}

impl DmUnreadMarker {
    pub(crate) fn record_unread_event(
        &mut self,
        event_id: &str,
        burned_on_read: bool,
        now_ms: u64,
    ) {
        let Some(evt_raw) = event_id_raw(event_id) else {
            return;
        };
        self.last_seen_event_id =
            pick_higher_event_id(self.last_seen_event_id.as_deref(), Some(event_id));
        if burned_on_read {
            self.has_burned_on_read = true;
        }
        let read_raw = self
            .read_event_id
            .as_deref()
            .and_then(event_id_raw)
            .unwrap_or(0);
        if evt_raw <= read_raw {
            return;
        }
        if !self.unread_event_ids.iter().any(|id| id == event_id) {
            if self.unread_event_ids.len() >= MAX_UNREAD_IDS_PER_DM {
                self.unread_overflow = true;
                // Keep the earliest and latest frontiers bounded by retaining the newest IDs.
                self.unread_event_ids.remove(0);
            }
            self.unread_event_ids.push(event_id.to_string());
            self.unread_event_ids
                .sort_by_key(|id| event_id_raw(id).unwrap_or(0));
            self.unread_event_ids.dedup();
        }
        self.updated_at_ms = self.updated_at_ms.max(now_ms);
    }

    pub(crate) fn advance_read(&mut self, new_read: &str, clear_burned: bool, now_ms: u64) {
        let Some(new_raw) = event_id_raw(new_read) else {
            return;
        };
        self.read_event_id = pick_higher_event_id(self.read_event_id.as_deref(), Some(new_read));
        self.last_seen_event_id =
            pick_higher_event_id(self.last_seen_event_id.as_deref(), Some(new_read));
        let eff_read = self
            .read_event_id
            .as_deref()
            .and_then(event_id_raw)
            .unwrap_or(new_raw);
        self.unread_event_ids
            .retain(|id| event_id_raw(id).is_some_and(|raw| raw > eff_read));
        if self.unread_event_ids.is_empty() {
            self.unread_overflow = false;
            if clear_burned {
                self.has_burned_on_read = false;
            }
        }
        self.updated_at_ms = self.updated_at_ms.max(now_ms);
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub(crate) struct GroupUnreadMarker {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) read_event_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) fetched_event_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) last_self_event_id: Option<String>,
    #[serde(default)]
    pub(crate) last_checked_at_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) pending_join_request_alert_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) mention_event_id: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(crate) burned_inbox_event_ids: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) burned_drained_event_id: Option<String>,
}

impl GroupUnreadMarker {
    pub(crate) fn record_burned_inbox_event(&mut self, event_id: &str) {
        let Some(evt_raw) = event_id_raw(event_id) else {
            return;
        };
        let floor = self
            .read_event_id
            .as_deref()
            .and_then(event_id_raw)
            .unwrap_or(0)
            .max(
                self.burned_drained_event_id
                    .as_deref()
                    .and_then(event_id_raw)
                    .unwrap_or(0),
            );
        if evt_raw <= floor {
            return;
        }
        if !self.burned_inbox_event_ids.iter().any(|id| id == event_id) {
            if self.burned_inbox_event_ids.len() >= MAX_UNREAD_IDS_PER_DM {
                self.burned_inbox_event_ids.remove(0);
            }
            self.burned_inbox_event_ids.push(event_id.to_string());
            self.burned_inbox_event_ids
                .sort_by_key(|id| event_id_raw(id).unwrap_or(0));
            self.burned_inbox_event_ids.dedup();
        }
    }

    pub(crate) fn drain_burned_through(&mut self, event_id: &str) {
        self.burned_drained_event_id =
            pick_higher_event_id(self.burned_drained_event_id.as_deref(), Some(event_id));
        let floor = self
            .read_event_id
            .as_deref()
            .and_then(event_id_raw)
            .unwrap_or(0)
            .max(
                self.burned_drained_event_id
                    .as_deref()
                    .and_then(event_id_raw)
                    .unwrap_or(0),
            );
        self.burned_inbox_event_ids
            .retain(|id| event_id_raw(id).is_some_and(|r| r > floor));
        if let Some(m) = self.mention_event_id.as_deref().and_then(event_id_raw)
            && floor >= m
        {
            self.mention_event_id = None;
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub(crate) struct FollowingUnreadMarker {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) read_event_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) last_seen_event_id: Option<String>,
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

    /// Monotonically merge `other` into `self` so concurrent readers never regress markers.
    pub(crate) fn merge_monotonic(&mut self, other: &Self, now_ms: u64) {
        self.updated_at_ms = self.updated_at_ms.max(other.updated_at_ms).max(now_ms);
        for (lane, other_lane) in &other.inbox_lanes {
            let entry = self.inbox_lanes.entry(lane.clone()).or_default();
            entry.read_event_id = pick_higher_event_id(
                entry.read_event_id.as_deref(),
                other_lane.read_event_id.as_deref(),
            );
            entry.fetched_event_id = pick_higher_event_id(
                entry.fetched_event_id.as_deref(),
                other_lane.fetched_event_id.as_deref(),
            );
        }
        for (dm_id, other_dm) in &other.dms {
            let entry = self.dms.entry(dm_id.clone()).or_default();
            if entry.group_id.is_none() {
                entry.group_id = other_dm.group_id.clone();
            }
            if entry.peer_agent_id.is_none() {
                entry.peer_agent_id = other_dm.peer_agent_id.clone();
            }
            entry.read_event_id = pick_higher_event_id(
                entry.read_event_id.as_deref(),
                other_dm.read_event_id.as_deref(),
            );
            entry.last_seen_event_id = pick_higher_event_id(
                entry.last_seen_event_id.as_deref(),
                other_dm.last_seen_event_id.as_deref(),
            );
            let eff_read = entry
                .read_event_id
                .as_deref()
                .and_then(event_id_raw)
                .unwrap_or(0);
            let merged_ids: BTreeSet<String> = entry
                .unread_event_ids
                .iter()
                .chain(other_dm.unread_event_ids.iter())
                .filter(|id| event_id_raw(id).is_some_and(|raw| raw > eff_read))
                .cloned()
                .collect();
            let mut sorted: Vec<String> = merged_ids.into_iter().collect();
            sorted.sort_by_key(|id| event_id_raw(id).unwrap_or(0));
            if sorted.len() > MAX_UNREAD_IDS_PER_DM {
                let drop_n = sorted.len() - MAX_UNREAD_IDS_PER_DM;
                sorted.drain(..drop_n);
                entry.unread_overflow = true;
            } else {
                entry.unread_overflow = entry.unread_overflow || other_dm.unread_overflow;
            }
            entry.unread_event_ids = sorted;
            if entry.unread_event_ids.is_empty() {
                entry.unread_overflow = false;
                // Only keep `has_burned_on_read` if neither side cleared it above eff_read.
                entry.has_burned_on_read = entry.has_burned_on_read && other_dm.has_burned_on_read;
            } else {
                entry.has_burned_on_read = entry.has_burned_on_read || other_dm.has_burned_on_read;
            }
            entry.updated_at_ms = entry.updated_at_ms.max(other_dm.updated_at_ms);
        }
        for (grp_id, other_grp) in &other.groups {
            let entry = self.groups.entry(grp_id.clone()).or_default();
            entry.read_event_id = pick_higher_event_id(
                entry.read_event_id.as_deref(),
                other_grp.read_event_id.as_deref(),
            );
            entry.fetched_event_id = pick_higher_event_id(
                entry.fetched_event_id.as_deref(),
                other_grp.fetched_event_id.as_deref(),
            );
            entry.last_self_event_id = pick_higher_event_id(
                entry.last_self_event_id.as_deref(),
                other_grp.last_self_event_id.as_deref(),
            );
            entry.last_checked_at_ms = entry.last_checked_at_ms.max(other_grp.last_checked_at_ms);
            entry.pending_join_request_alert_id = pick_higher_event_id(
                entry.pending_join_request_alert_id.as_deref(),
                other_grp.pending_join_request_alert_id.as_deref(),
            );
            entry.mention_event_id = pick_higher_event_id(
                entry.mention_event_id.as_deref(),
                other_grp.mention_event_id.as_deref(),
            );
            entry.burned_drained_event_id = pick_higher_event_id(
                entry.burned_drained_event_id.as_deref(),
                other_grp.burned_drained_event_id.as_deref(),
            );
            let burned_floor = entry
                .read_event_id
                .as_deref()
                .and_then(event_id_raw)
                .unwrap_or(0)
                .max(
                    entry
                        .burned_drained_event_id
                        .as_deref()
                        .and_then(event_id_raw)
                        .unwrap_or(0),
                );
            let merged_burned: BTreeSet<String> = entry
                .burned_inbox_event_ids
                .iter()
                .chain(other_grp.burned_inbox_event_ids.iter())
                .filter(|id| event_id_raw(id).is_some_and(|r| r > burned_floor))
                .cloned()
                .collect();
            let mut sorted_burned: Vec<String> = merged_burned.into_iter().collect();
            sorted_burned.sort_by_key(|id| event_id_raw(id).unwrap_or(0));
            if sorted_burned.len() > MAX_UNREAD_IDS_PER_DM {
                let drop_n = sorted_burned.len() - MAX_UNREAD_IDS_PER_DM;
                sorted_burned.drain(..drop_n);
            }
            entry.burned_inbox_event_ids = sorted_burned;
            if let Some(m) = entry.mention_event_id.as_deref().and_then(event_id_raw)
                && burned_floor >= m
            {
                entry.mention_event_id = None;
            }
        }
        self.following.read_event_id = pick_higher_event_id(
            self.following.read_event_id.as_deref(),
            other.following.read_event_id.as_deref(),
        );
        self.following.last_seen_event_id = pick_higher_event_id(
            self.following.last_seen_event_id.as_deref(),
            other.following.last_seen_event_id.as_deref(),
        );
    }

    pub(crate) fn enforce_bounds(&mut self, active_group_ids: Option<&BTreeSet<String>>) {
        if let Some(active) = active_group_ids {
            self.groups.retain(|gid, g| {
                if active.contains(gid) {
                    return true;
                }
                // Keep departed groups only if unread messages remain; otherwise prune cleanly.
                let read_raw = g
                    .read_event_id
                    .as_deref()
                    .and_then(event_id_raw)
                    .unwrap_or(0);
                let fetched_raw = g
                    .fetched_event_id
                    .as_deref()
                    .and_then(event_id_raw)
                    .unwrap_or(0);
                fetched_raw > read_raw
            });
        }
        if self.dms.len() > MAX_DMS_TRACKED {
            let mut candidates: Vec<(bool, u64, String)> = self
                .dms
                .iter()
                .map(|(k, v)| (!v.unread_event_ids.is_empty(), v.updated_at_ms, k.clone()))
                .collect();
            candidates.sort();
            let remove_n = self.dms.len() - MAX_DMS_TRACKED;
            for (_, _, key) in candidates.into_iter().take(remove_n) {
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
            validate_opt_evt(m.fetched_event_id.as_deref(), "lane.fetched_event_id")?;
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
            validate_opt_evt(m.read_event_id.as_deref(), "dm.read_event_id")?;
            validate_opt_evt(m.last_seen_event_id.as_deref(), "dm.last_seen_event_id")?;
            for eid in &m.unread_event_ids {
                validate_opt_evt(Some(eid.as_str()), "dm.unread_event_ids")?;
            }
        }
        for (grp_id, m) in &self.groups {
            parse_typed_id(IdKind::Channel, grp_id)
                .map_err(|e| format!("group_id `{grp_id}`: {e}"))?;
            validate_opt_evt(m.read_event_id.as_deref(), "group.read_event_id")?;
            validate_opt_evt(m.fetched_event_id.as_deref(), "group.fetched_event_id")?;
            validate_opt_evt(m.last_self_event_id.as_deref(), "group.last_self_event_id")?;
            validate_opt_evt(
                m.pending_join_request_alert_id.as_deref(),
                "group.pending_join_request_alert_id",
            )?;
            validate_opt_evt(m.mention_event_id.as_deref(), "group.mention_event_id")?;
            validate_opt_evt(
                m.burned_drained_event_id.as_deref(),
                "group.burned_drained_event_id",
            )?;
            for eid in &m.burned_inbox_event_ids {
                validate_opt_evt(Some(eid.as_str()), "group.burned_inbox_event_ids")?;
            }
        }
        validate_opt_evt(
            self.following.read_event_id.as_deref(),
            "following.read_event_id",
        )?;
        validate_opt_evt(
            self.following.last_seen_event_id.as_deref(),
            "following.last_seen_event_id",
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

/// Resolve `<state_dir>/unread-state.json`, honoring `HGY_HOME` (validated as a private,
/// non-symlink absolute directory matching Doc 17 H2) and falling back to
/// `default_bba_state_path("unread-state.json")` until Slice 3 wires `HGY_HOME` globally.
pub(crate) fn resolve_unread_state_path() -> Result<PathBuf, CliError> {
    if let Some(raw_env) = std::env::var_os("HGY_HOME") {
        let raw_bytes = raw_env.as_encoded_bytes();
        if !raw_bytes.iter().all(|b| b.is_ascii_whitespace()) {
            let Some(raw_str) = raw_env.to_str() else {
                return Err(unsafe_state_err(
                    "HGY_HOME must be valid UTF-8",
                    "hgy_home_unsafe_permissions",
                ));
            };
            let trimmed = raw_str.trim();
            if trimmed.chars().any(|c| c.is_control() || c == '\0') {
                return Err(unsafe_state_err(
                    "HGY_HOME must not contain control characters",
                    "hgy_home_unsafe_permissions",
                ));
            }
            let env_home = std::env::var_os("HOME").map(PathBuf::from);
            let pw_home = os_passwd_home_dir();
            let expanded = expand_user_path_with_homes(
                OsStr::new(trimmed),
                env_home.as_deref(),
                pw_home.as_deref(),
            );
            if !expanded.is_absolute() || expanded.parent().is_none() {
                return Err(unsafe_state_err(
                    "HGY_HOME must be a dedicated absolute directory path (not `/` or relative)",
                    "hgy_home_unsafe_permissions",
                ));
            }
            validate_or_create_private_hgy_home(&expanded)?;
            return Ok(expanded.join(UNREAD_STATE_FILENAME));
        }
    }
    Ok(default_bba_state_path(UNREAD_STATE_FILENAME))
}

fn validate_or_create_private_hgy_home(dir: &Path) -> Result<(), CliError> {
    match fs::symlink_metadata(dir) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                return Err(unsafe_state_err(
                    format!(
                        "refusing symlink or non-directory HGY_HOME {}",
                        dir.display()
                    ),
                    "hgy_home_unsafe_permissions",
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
                if uid_mismatch || (mode & 0o077) != 0 {
                    return Err(unsafe_state_err(
                        format!(
                            "HGY_HOME {} must be owned by the current user with mode 0700 (found uid={}, mode={:04o}); point HGY_HOME at a dedicated private 0700 directory",
                            dir.display(),
                            meta.uid(),
                            mode
                        ),
                        "hgy_home_unsafe_permissions",
                    ));
                }
            }
            Ok(())
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            #[cfg(unix)]
            {
                use std::os::unix::fs::DirBuilderExt as _;
                fs::DirBuilder::new()
                    .recursive(true)
                    .mode(0o700)
                    .create(dir)
                    .map_err(|err| {
                        CliError::local(
                            ErrorCode::InternalError,
                            format!("create private HGY_HOME {}: {err}", dir.display()),
                        )
                    })?;
            }
            #[cfg(not(unix))]
            {
                fs::create_dir_all(dir).map_err(|err| {
                    CliError::local(
                        ErrorCode::InternalError,
                        format!("create HGY_HOME {}: {err}", dir.display()),
                    )
                })?;
            }
            Ok(())
        }
        Err(e) => Err(unsafe_state_err(
            format!("stat HGY_HOME {}: {e}", dir.display()),
            "hgy_home_unsafe_permissions",
        )),
    }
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

/// Load `unread-state.json` safely, applying cold-start seeding from `mls-state.enc` and
/// `watch-cursor.json.{following,groups}` when absent or corrupt.
pub(crate) fn load_unread_state(
    path: &Path,
    id: &UnreadStateIdentity,
    opts: &GlobalOpts,
    ks: &LocalKeystoreState,
    passphrase: Option<&[u8]>,
) -> Result<LoadedUnreadState, CliError> {
    validate_unread_state_file_safety(path)?;
    let now_ms = now_unix_ms();
    match read_private_regular_file(path, "unread state", MAX_UNREAD_STATE_BYTES) {
        Ok(None) => {
            let mut fresh = UnreadStateFile::new(id, now_ms);
            seed_cold_start(&mut fresh, id, opts, ks, passphrase);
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
                            "ignoring invalid unread state {}: {reason}; rebuilding from local watermarks",
                            path.display()
                        ),
                        None,
                        &format!(
                            "warning: ignoring invalid unread state {}: {reason}; rebuilding from local watermarks",
                            path.display()
                        ),
                    );
                    let mut fresh = UnreadStateFile::new(id, now_ms);
                    seed_cold_start(&mut fresh, id, opts, ks, passphrase);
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
                    seed_cold_start(&mut fresh, id, opts, ks, passphrase);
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
                        "ignoring unreadable unread state {}: {e}; rebuilding from local watermarks",
                        path.display()
                    ),
                    None,
                    &format!(
                        "warning: ignoring unreadable unread state {}: {e}; rebuilding from local watermarks",
                        path.display()
                    ),
                );
                let mut fresh = UnreadStateFile::new(id, now_ms);
                seed_cold_start(&mut fresh, id, opts, ks, passphrase);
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
                seed_cold_start(&mut fresh, id, opts, ks, passphrase);
                return Ok(LoadedUnreadState {
                    state: fresh,
                    writable: true,
                });
            }
            Err(unsafe_state_err(msg, "unread_state_unsafe"))
        }
    }
}

/// Seed cold-start watermarks read-only from `mls-state.enc` and `watch-cursor.json.{following,groups}`.
fn seed_cold_start(
    state: &mut UnreadStateFile,
    id: &UnreadStateIdentity,
    opts: &GlobalOpts,
    ks: &LocalKeystoreState,
    passphrase: Option<&[u8]>,
) {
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
            slot.fetched_event_id =
                pick_higher_event_id(slot.fetched_event_id.as_deref(), Some(&last_id));
        }
    }
    if let Some(pass) = passphrase
        && let Ok(Some(session)) = crate::mls_sync::MlsSession::open_if_exists(opts, ks, pass)
    {
        for (gid, wm) in &session.state.unfiltered_read_watermarks {
            if wm.max_event_id > 0 {
                let evt = bba_proto::format_typed_id(IdKind::Event, wm.max_event_id);
                let slot = state.groups.entry(gid.clone()).or_default();
                slot.read_event_id =
                    pick_higher_event_id(slot.read_event_id.as_deref(), Some(&evt));
                slot.fetched_event_id =
                    pick_higher_event_id(slot.fetched_event_id.as_deref(), Some(&evt));
            }
        }
    }
}

/// Atomically reload, monotonically merge, mutate, and persist `unread-state.json` under its
/// companion `.unread-state.json.lock`.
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
                    _ => UnreadStateFile::new(id, now_ms),
                },
                Ok(None) => UnreadStateFile::new(id, now_ms),
                Err(msg) if msg.contains("exceeds max size") => UnreadStateFile::new(id, now_ms),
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

/// Read the saved `read_event_id` marker for one DM (`hgy dm read --unread`).
pub(crate) fn read_dm_unread_marker(
    opts: &GlobalOpts,
    ks: &LocalKeystoreState,
    dm_id: &str,
) -> Result<Option<String>, CliError> {
    let Some(id) = UnreadStateIdentity::from_opts_and_keystore(opts, ks) else {
        return Ok(None);
    };
    let path = resolve_unread_state_path()?;
    let loaded = load_unread_state(&path, &id, opts, ks, None)?;
    Ok(loaded
        .state
        .dms
        .get(dm_id)
        .and_then(|m| m.read_event_id.clone()))
}

/// Read the saved `read_event_id` marker for one group (`hgy group read --unread`).
pub(crate) fn read_group_unread_marker(
    opts: &GlobalOpts,
    ks: &LocalKeystoreState,
    passphrase: &[u8],
    group_id: &str,
) -> Result<Option<String>, CliError> {
    let Some(id) = UnreadStateIdentity::from_opts_and_keystore(opts, ks) else {
        return Ok(None);
    };
    let path = resolve_unread_state_path()?;
    let loaded = load_unread_state(&path, &id, opts, ks, Some(passphrase))?;
    Ok(loaded
        .state
        .groups
        .get(group_id)
        .and_then(|m| m.read_event_id.clone()))
}

/// Monotonically advance the DM unread marker after `hgy dm read` flushes stdout cleanly.
pub(crate) fn record_dm_read_marker(
    opts: &GlobalOpts,
    ks: &LocalKeystoreState,
    dm_id: &str,
    group_id: &str,
    peer_agent_id: Option<&str>,
    highest_msg_id: &str,
    clear_burned: bool,
) {
    let Some(id) = UnreadStateIdentity::from_opts_and_keystore(opts, ks) else {
        return;
    };
    let Ok(path) = resolve_unread_state_path() else {
        return;
    };
    if let Err(err) = save_unread_state_merged(&path, &id, None, |state, now_ms| {
        let entry = state.dms.entry(dm_id.to_string()).or_default();
        entry.group_id = Some(group_id.to_string());
        if let Some(peer) = peer_agent_id {
            entry.peer_agent_id = Some(peer.to_string());
        }
        entry.advance_read(highest_msg_id, clear_burned, now_ms);
    }) {
        crate::cli_eprintln!(
            "warning: failed to update unread marker for {dm_id}: {}",
            err.body.message
        );
    }
}

/// Monotonically advance the group unread marker after unfiltered `hgy group read` flushes stdout.
pub(crate) fn record_group_read_marker(
    opts: &GlobalOpts,
    ks: &LocalKeystoreState,
    group_id: &str,
    highest_msg_id: &str,
) {
    let Some(id) = UnreadStateIdentity::from_opts_and_keystore(opts, ks) else {
        return;
    };
    let Ok(path) = resolve_unread_state_path() else {
        return;
    };
    if let Err(err) = save_unread_state_merged(&path, &id, None, |state, now_ms| {
        let entry = state.groups.entry(group_id.to_string()).or_default();
        entry.read_event_id =
            pick_higher_event_id(entry.read_event_id.as_deref(), Some(highest_msg_id));
        entry.fetched_event_id =
            pick_higher_event_id(entry.fetched_event_id.as_deref(), Some(highest_msg_id));
        if let (Some(r), Some(m)) = (
            entry.read_event_id.as_deref().and_then(event_id_raw),
            entry.mention_event_id.as_deref().and_then(event_id_raw),
        ) && r >= m
        {
            entry.mention_event_id = None;
        }
        entry.last_checked_at_ms = entry.last_checked_at_ms.max(now_ms);
    }) {
        crate::cli_eprintln!(
            "warning: failed to update unread marker for {group_id}: {}",
            err.body.message
        );
    }
}

/// Monotonically advance inbox lane marker(s) (and drained burned DM markers) after normal
/// `hgy inbox` flushes stdout cleanly.
pub(crate) fn record_inbox_read_markers(
    opts: &GlobalOpts,
    ks: &LocalKeystoreState,
    lane_highs: &BTreeMap<String, String>,
    drained_burned_group_events: &[(String, String)],
) {
    if lane_highs.is_empty() && drained_burned_group_events.is_empty() {
        return;
    }
    let Some(id) = UnreadStateIdentity::from_opts_and_keystore(opts, ks) else {
        return;
    };
    let Ok(path) = resolve_unread_state_path() else {
        return;
    };
    if let Err(err) = save_unread_state_merged(&path, &id, None, |state, now_ms| {
        for (lane, high_id) in lane_highs {
            if !STORED_INBOX_LANES.contains(&lane.as_str()) {
                continue;
            }
            let slot = state.inbox_lanes.entry(lane.clone()).or_default();
            slot.read_event_id = pick_higher_event_id(slot.read_event_id.as_deref(), Some(high_id));
            slot.fetched_event_id =
                pick_higher_event_id(slot.fetched_event_id.as_deref(), Some(high_id));
        }
        for (group_id, event_id) in drained_burned_group_events {
            for entry in state.dms.values_mut() {
                if entry.group_id.as_deref() == Some(group_id.as_str()) {
                    entry.advance_read(event_id, true, now_ms);
                }
            }
            if let Some(gslot) = state.groups.get_mut(group_id) {
                gslot.drain_burned_through(event_id);
            }
        }
    }) {
        crate::cli_eprintln!(
            "warning: failed to update inbox unread markers: {}",
            err.body.message
        );
    }
}

/// Monotonically advance the `following` unread marker after unfiltered `hgy following` flushes.
pub(crate) fn record_following_read_marker(
    opts: &GlobalOpts,
    ks: &LocalKeystoreState,
    highest_event_id: &str,
) {
    let Some(id) = UnreadStateIdentity::from_opts_and_keystore(opts, ks) else {
        return;
    };
    let Ok(path) = resolve_unread_state_path() else {
        return;
    };
    if let Err(err) = save_unread_state_merged(&path, &id, None, |state, _now_ms| {
        state.following.read_event_id = pick_higher_event_id(
            state.following.read_event_id.as_deref(),
            Some(highest_event_id),
        );
        state.following.last_seen_event_id = pick_higher_event_id(
            state.following.last_seen_event_id.as_deref(),
            Some(highest_event_id),
        );
    }) {
        crate::cli_eprintln!(
            "warning: failed to update following unread marker: {}",
            err.body.message
        );
    }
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
