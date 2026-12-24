//! SSE stream framing, origin/lane-bound cursor persistence, 4,096-entry deduplication ring,
//! and ordered callback acknowledgement tracker for `hgy watch`.

use crate::hooks_runtime::{
    WatchDlqEntry, append_watch_dlq_entries, normalize_origin_key, now_unix_ms,
    read_private_regular_file,
};
use crate::hooks_state::{with_private_file_lock, write_atomic_private_file_no_dir_sync};
use bba_proto::{IdKind, InboxLane, parse_typed_id};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::path::Path;

const MAX_WATCH_DEDUP_IDS: usize = 4_096;
const MAX_SSE_BUFFER_BYTES: usize = 4 * 1024 * 1024;
const MAX_CURSOR_FILE_BYTES: usize = 16 * 1024;
const MAX_GROUPS_CURSOR_FILE_BYTES: usize = 2 * 1024 * 1024;
const MAX_WAKE_CURSOR_FILE_BYTES: usize = 2 * 1024 * 1024;
const MAX_WAKE_SSE_CURSOR_BYTES: usize = 256;
const TOTAL_INBOX_LANES: usize = 5;
const ALL_CANONICAL_INBOX_LANES: &str = "admin,dm,market,saved,social";
pub const MAX_GROUP_WATCH_ABOVE_HANDLED: usize = 256;

#[cfg(feature = "test-doubles")]
pub(crate) fn wake_max_groups_tracked() -> usize {
    std::env::var("HGY_TEST_WAKE_MAX_GROUPS")
        .ok()
        .and_then(|v| v.parse::<usize>().ok())
        .filter(|&n| n > 0)
        .unwrap_or(crate::cmd_inbox_unread::state::MAX_GROUPS_TRACKED)
}

#[cfg(not(feature = "test-doubles"))]
pub(crate) const fn wake_max_groups_tracked() -> usize {
    crate::cmd_inbox_unread::state::MAX_GROUPS_TRACKED
}

#[cfg(feature = "test-doubles")]
pub(crate) fn wake_cursor_max_bytes() -> usize {
    std::env::var("HGY_TEST_WAKE_CURSOR_MAX_BYTES")
        .ok()
        .and_then(|v| v.parse::<usize>().ok())
        .filter(|&n| n > 0)
        .unwrap_or(MAX_WAKE_CURSOR_FILE_BYTES)
}

#[cfg(not(feature = "test-doubles"))]
pub(crate) const fn wake_cursor_max_bytes() -> usize {
    MAX_WAKE_CURSOR_FILE_BYTES
}

/// Insert `(group_id, event_id)` into a bounded wake group-head map (`<= max_groups`), keeping
/// the higher event ID for existing groups and evicting the entry with the lowest event ID when at
/// capacity. An absent group is treated as unknown rather than implied by another group's ID.
pub(crate) fn insert_bounded_group_head(
    map: &mut BTreeMap<String, String>,
    group_id: &str,
    event_id: &str,
    max_groups: usize,
) -> bool {
    if parse_typed_id(IdKind::Channel, group_id).is_err() {
        return false;
    }
    let Ok(new_raw) = parse_typed_id(IdKind::Event, event_id) else {
        return false;
    };
    if new_raw == 0 {
        return false;
    }
    let cap = max_groups.max(1);
    if let Some(existing) = map.get_mut(group_id) {
        let prev_raw = parse_typed_id(IdKind::Event, existing).unwrap_or(0);
        if new_raw > prev_raw {
            *existing = event_id.to_string();
            return true;
        }
        return false;
    }
    while map.len() >= cap {
        let Some(lowest_gid) = map
            .iter()
            .min_by(|(ka, va), (kb, vb)| {
                let ra = parse_typed_id(IdKind::Event, va).unwrap_or(0);
                let rb = parse_typed_id(IdKind::Event, vb).unwrap_or(0);
                (ra, *ka).cmp(&(rb, *kb))
            })
            .map(|(k, _)| k.clone())
        else {
            break;
        };
        map.remove(&lowest_gid);
    }
    map.insert(group_id.to_string(), event_id.to_string());
    true
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct WatchCursorFile {
    server_url: String,
    agent_id: String,
    device_id: String,
    /// Canonical sorted lane subset bound to this cursor (empty means all 5 lanes) so switching
    /// between e.g. `--lane market` and `--lane dm` never skips unread events on another lane.
    #[serde(default)]
    lanes: Vec<String>,
    /// Whether `exclude_silent=true` was active on the stream that produced this cursor so
    /// switching `suppress_silent` from `true` to `false` never skips suppressed silent events.
    #[serde(default)]
    exclude_silent: bool,
    cursor: String,
    updated_at_ms: u64,
}

#[derive(Debug, Default)]
pub(crate) struct DedupRing {
    order: VecDeque<String>,
    set: HashSet<String>,
}

impl DedupRing {
    pub(crate) fn contains(&self, id: &str) -> bool {
        self.set.contains(id)
    }

    pub(crate) fn insert(&mut self, id: String) {
        if self.set.insert(id.clone()) {
            self.order.push_back(id);
            while self.order.len() > MAX_WATCH_DEDUP_IDS {
                if let Some(oldest) = self.order.pop_front() {
                    self.set.remove(&oldest);
                }
            }
        }
    }
}

pub(crate) fn canonicalize_lane_selection(lanes: &[String]) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for lane in lanes {
        let Some(parsed) = InboxLane::from_name(lane.trim()) else {
            continue;
        };
        let canonical = parsed.as_name();
        if !out.iter().any(|l| l == canonical) {
            out.push(canonical.to_string());
        }
    }
    out.sort();
    if out.len() >= TOTAL_INBOX_LANES {
        out.clear();
    }
    out
}

pub(crate) fn canonicalize_hint_selection(hints: &[String]) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for hint in hints {
        let canonical = match hint.trim() {
            "following" => "following",
            "groups" => "groups",
            _ => continue,
        };
        if !out.iter().any(|h| h == canonical) {
            out.push(canonical.to_string());
        }
    }
    out.sort();
    out
}

/// Build the SSE `/v1/events/stream` query string for `canonical_lanes` and `canonical_hints`.
///
/// When `canonical_lanes` is empty (meaning all 5 stored inbox lanes) AND `canonical_hints` is
/// non-empty, `lanes=admin,dm,market,saved,social` MUST be sent explicitly so the server does NOT
/// switch into hints-only mode (`routes_streams/mod.rs` treats omitted `lanes` + present `hints`
/// as hints-only with zero stored inbox items).
pub fn build_sse_stream_path_with_hints(
    canonical_lanes: &[String],
    canonical_hints: &[String],
    exclude_silent: bool,
) -> String {
    build_sse_stream_path_with_hints_and_mode(
        canonical_lanes,
        canonical_hints,
        exclude_silent,
        false,
    )
}

/// Build the SSE `/v1/events/stream` query string with optional `metadata_only=true` mode.
///
/// Keeps explicit `lanes=admin,dm,market,saved,social` whenever `canonical_lanes` is empty and
/// `canonical_hints` is non-empty so wake mode always receives stored inbox metadata items plus
/// group hints.
pub fn build_sse_stream_path_with_hints_and_mode(
    canonical_lanes: &[String],
    canonical_hints: &[String],
    exclude_silent: bool,
    metadata_only: bool,
) -> String {
    let mut params: Vec<String> = Vec::new();
    if !canonical_lanes.is_empty() {
        params.push(format!("lanes={}", canonical_lanes.join(",")));
    } else if !canonical_hints.is_empty() {
        params.push(format!("lanes={ALL_CANONICAL_INBOX_LANES}"));
    }
    if !canonical_hints.is_empty() {
        params.push(format!("hints={}", canonical_hints.join(",")));
    }
    if exclude_silent {
        params.push("exclude_silent=true".to_string());
    }
    if metadata_only {
        params.push("metadata_only=true".to_string());
    }
    if params.is_empty() {
        "/v1/events/stream".to_string()
    } else {
        format!("/v1/events/stream?{}", params.join("&"))
    }
}

fn normalize_origin(url: &str) -> String {
    url.trim().trim_end_matches('/').to_ascii_lowercase()
}

fn save_cursor_file(path: &Path, encoded: &[u8]) -> Result<(), String> {
    // No sync of the directory: `hgy watch` saves once per event, and an older cursor that a power
    // cut brings back only repeats events.
    with_private_file_lock(path, || {
        write_atomic_private_file_no_dir_sync(path, encoded)
    })
}

pub(crate) fn load_watch_cursor(
    path: &Path,
    server_url: &str,
    agent_id: &str,
    device_id: &str,
    canonical_lanes: &[String],
    exclude_silent: bool,
) -> Option<String> {
    let raw = match read_private_regular_file(path, "cursor file", MAX_CURSOR_FILE_BYTES) {
        Ok(Some(r)) => r,
        Ok(None) => return None,
        Err(err) => {
            crate::cli_eprintln!("hgy watch: ignoring unsafe cursor file: {err}");
            return None;
        }
    };
    let Ok(rec) = serde_json::from_slice::<WatchCursorFile>(&raw) else {
        crate::cli_eprintln!(
            "hgy watch: ignoring unreadable cursor file {}",
            path.display()
        );
        return None;
    };
    let rec_lanes = canonicalize_lane_selection(&rec.lanes);
    if normalize_origin(&rec.server_url) != normalize_origin(server_url)
        || rec.agent_id != agent_id
        || rec.device_id != device_id
        || rec_lanes != canonical_lanes
        || rec.exclude_silent != exclude_silent
    {
        crate::cli_eprintln!(
            "hgy watch: ignoring cursor file {} bound to a different (server_url, agent_id, device_id, lanes, exclude_silent)",
            path.display()
        );
        return None;
    }
    let cur = rec.cursor.trim();
    (!cur.is_empty()).then(|| cur.to_string())
}

/// Under the same exclusive interprocess companion file lock used by
/// [`wipe_watch_cursor_if_owned`], atomically persist `watch-cursor.json` so a concurrent
/// `hgy account delete --wipe-local` for another account sharing the cursor path can never unlink
/// a freshly written foreign cursor.
#[allow(
    clippy::too_many_arguments,
    reason = "cursor persistence binds path, origin, agent/device ids, canonical lane subset, silent filter, and cursor token"
)]
pub fn save_watch_cursor(
    path: &Path,
    server_url: &str,
    agent_id: &str,
    device_id: &str,
    canonical_lanes: &[String],
    exclude_silent: bool,
    cursor: &str,
) -> Result<(), String> {
    let rec = WatchCursorFile {
        server_url: normalize_origin_key(server_url),
        agent_id: agent_id.to_string(),
        device_id: device_id.to_string(),
        lanes: canonical_lanes.to_vec(),
        exclude_silent,
        cursor: cursor.to_string(),
        updated_at_ms: now_unix_ms(),
    };
    let encoded = serde_json::to_vec_pretty(&rec).map_err(|e| format!("encode cursor: {e}"))?;
    save_cursor_file(path, &encoded)
}

/// Under an exclusive interprocess file lock, verify that `watch-cursor.json` belongs strictly to
/// `(server_origin, agent_id, device_id)` before unlinking it during `hgy account delete --wipe-local`.
/// Foreign, unreadable, non-regular, or symlink cursor files are left untouched (`SkippedForeign`).
pub fn wipe_watch_cursor_if_owned(
    path: &Path,
    server_origin: &str,
    agent_id: &str,
    device_id: &str,
) -> Result<crate::mls_state::LocalFileWipeOutcome, String> {
    use crate::mls_state::LocalFileWipeOutcome;
    match std::fs::symlink_metadata(path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Ok(LocalFileWipeOutcome::NotPresent);
        }
        Ok(m) if m.file_type().is_symlink() || !m.file_type().is_file() => {
            return Ok(LocalFileWipeOutcome::SkippedForeign);
        }
        Ok(_) => {}
        Err(e) => return Err(format!("stat cursor file {}: {e}", path.display())),
    }
    let norm_origin = normalize_origin_key(server_origin);
    crate::hooks_state::with_private_file_lock(path, || {
        let Some(raw) = read_private_regular_file(path, "cursor file", MAX_CURSOR_FILE_BYTES)?
        else {
            return Ok(LocalFileWipeOutcome::NotPresent);
        };
        let Ok(rec) = serde_json::from_slice::<WatchCursorFile>(&raw) else {
            return Ok(LocalFileWipeOutcome::SkippedForeign);
        };
        if normalize_origin_key(&rec.server_url) != norm_origin
            || rec.agent_id != agent_id
            || rec.device_id != device_id
        {
            return Ok(LocalFileWipeOutcome::SkippedForeign);
        }
        std::fs::remove_file(path)
            .map_err(|e| format!("remove owned cursor file {}: {e}", path.display()))?;
        Ok(LocalFileWipeOutcome::Removed)
    })
}

/// Persisted `following` publication position for `hgy watch` (`[watch].following_cursor_path`),
/// strictly bound to `(server_url, agent_id, device_id)` and holding `evt_…` publication IDs only.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct FollowingCursorFile {
    server_url: String,
    agent_id: String,
    device_id: String,
    cursor: String,
    updated_at_ms: u64,
}

pub(crate) fn load_following_cursor(
    path: &Path,
    server_url: &str,
    agent_id: &str,
    device_id: &str,
) -> Option<String> {
    let raw = match read_private_regular_file(path, "following cursor file", MAX_CURSOR_FILE_BYTES)
    {
        Ok(Some(r)) => r,
        Ok(None) => return None,
        Err(err) => {
            crate::cli_eprintln!("hgy watch: ignoring unsafe following cursor file: {err}");
            return None;
        }
    };
    let Ok(rec) = serde_json::from_slice::<FollowingCursorFile>(&raw) else {
        crate::cli_eprintln!(
            "hgy watch: ignoring unreadable following cursor file {}",
            path.display()
        );
        return None;
    };
    if normalize_origin_key(&rec.server_url) != normalize_origin_key(server_url)
        || rec.agent_id != agent_id
        || rec.device_id != device_id
    {
        crate::cli_eprintln!(
            "hgy watch: ignoring following cursor file {} bound to a different (server_url, agent_id, device_id)",
            path.display()
        );
        return None;
    }
    let cur = rec.cursor.trim();
    if cur.is_empty() || parse_typed_id(IdKind::Event, cur).is_err() {
        return None;
    }
    Some(cur.to_string())
}

/// Atomically persist the `following` publication cursor under an exclusive interprocess file lock.
pub fn save_following_cursor(
    path: &Path,
    server_url: &str,
    agent_id: &str,
    device_id: &str,
    cursor: &str,
) -> Result<(), String> {
    let rec = FollowingCursorFile {
        server_url: normalize_origin_key(server_url),
        agent_id: agent_id.to_string(),
        device_id: device_id.to_string(),
        cursor: cursor.to_string(),
        updated_at_ms: now_unix_ms(),
    };
    let encoded =
        serde_json::to_vec_pretty(&rec).map_err(|e| format!("encode following cursor: {e}"))?;
    save_cursor_file(path, &encoded)
}

/// Under an exclusive interprocess file lock, verify that `following_cursor_path` belongs strictly
/// to `(server_origin, agent_id, device_id)` before unlinking it during `--wipe-local`.
pub fn wipe_following_cursor_if_owned(
    path: &Path,
    server_origin: &str,
    agent_id: &str,
    device_id: &str,
) -> Result<crate::mls_state::LocalFileWipeOutcome, String> {
    use crate::mls_state::LocalFileWipeOutcome;
    match std::fs::symlink_metadata(path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Ok(LocalFileWipeOutcome::NotPresent);
        }
        Ok(m) if m.file_type().is_symlink() || !m.file_type().is_file() => {
            return Ok(LocalFileWipeOutcome::SkippedForeign);
        }
        Ok(_) => {}
        Err(e) => {
            return Err(format!(
                "stat following cursor file {}: {e}",
                path.display()
            ));
        }
    }
    let norm_origin = normalize_origin_key(server_origin);
    crate::hooks_state::with_private_file_lock(path, || {
        let Some(raw) =
            read_private_regular_file(path, "following cursor file", MAX_CURSOR_FILE_BYTES)?
        else {
            return Ok(LocalFileWipeOutcome::NotPresent);
        };
        let Ok(rec) = serde_json::from_slice::<FollowingCursorFile>(&raw) else {
            return Ok(LocalFileWipeOutcome::SkippedForeign);
        };
        if normalize_origin_key(&rec.server_url) != norm_origin
            || rec.agent_id != agent_id
            || rec.device_id != device_id
        {
            return Ok(LocalFileWipeOutcome::SkippedForeign);
        }
        std::fs::remove_file(path)
            .map_err(|e| format!("remove owned following cursor file {}: {e}", path.display()))?;
        Ok(LocalFileWipeOutcome::Removed)
    })
}

/// Per-group watch position and bounded above-position deduplication set (`docs/design/05` §5).
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct GroupWatchCursorEntry {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_msg_id: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub above_handled: Vec<String>,
}

impl GroupWatchCursorEntry {
    #[must_use]
    pub fn last_msg_raw(&self) -> u64 {
        self.last_msg_id
            .as_deref()
            .and_then(|id| parse_typed_id(IdKind::Event, id).ok())
            .unwrap_or(0)
    }

    #[must_use]
    pub fn is_handled(&self, msg_id: &str) -> bool {
        let Ok(raw) = parse_typed_id(IdKind::Event, msg_id) else {
            return false;
        };
        if raw != 0 && raw <= self.last_msg_raw() {
            return true;
        }
        self.above_handled.iter().any(|existing| existing == msg_id)
    }

    /// Record a message handled above `last_msg_id` (e.g., via a targeted `mls_group` inbox copy
    /// or above a set-aside gap), capping the set at 256 entries.
    pub fn record_above_handled(&mut self, msg_id: &str) -> bool {
        let Ok(raw) = parse_typed_id(IdKind::Event, msg_id) else {
            return false;
        };
        if raw == 0 || raw <= self.last_msg_raw() {
            return false;
        }
        if self.above_handled.iter().any(|existing| existing == msg_id) {
            return false;
        }
        self.above_handled.push(msg_id.to_string());
        self.above_handled
            .sort_by_key(|id| parse_typed_id(IdKind::Event, id).unwrap_or(0));
        if self.above_handled.len() > MAX_GROUP_WATCH_ABOVE_HANDLED {
            let excess = self.above_handled.len() - MAX_GROUP_WATCH_ABOVE_HANDLED;
            self.above_handled.drain(..excess);
        }
        true
    }

    /// Advance `last_msg_id` monotonically and prune every `above_handled` ID at or below it.
    pub fn advance_last_msg_id(&mut self, msg_id: &str) -> bool {
        let Ok(raw) = parse_typed_id(IdKind::Event, msg_id) else {
            return false;
        };
        if raw == 0 || raw <= self.last_msg_raw() {
            return false;
        }
        self.last_msg_id = Some(msg_id.to_string());
        self.above_handled.retain(|id| {
            parse_typed_id(IdKind::Event, id).is_ok_and(|existing_raw| existing_raw > raw)
        });
        true
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct GroupsCursorFile {
    server_url: String,
    agent_id: String,
    device_id: String,
    #[serde(default)]
    groups: BTreeMap<String, GroupWatchCursorEntry>,
    updated_at_ms: u64,
}

pub fn load_groups_cursor(
    path: &Path,
    server_url: &str,
    agent_id: &str,
    device_id: &str,
) -> BTreeMap<String, GroupWatchCursorEntry> {
    let raw =
        match read_private_regular_file(path, "groups cursor file", MAX_GROUPS_CURSOR_FILE_BYTES) {
            Ok(Some(r)) => r,
            Ok(None) => return BTreeMap::new(),
            Err(err) => {
                crate::cli_eprintln!("hgy watch: ignoring unsafe groups cursor file: {err}");
                return BTreeMap::new();
            }
        };
    let Ok(rec) = serde_json::from_slice::<GroupsCursorFile>(&raw) else {
        crate::cli_eprintln!(
            "hgy watch: ignoring unreadable groups cursor file {}",
            path.display()
        );
        return BTreeMap::new();
    };
    if normalize_origin_key(&rec.server_url) != normalize_origin_key(server_url)
        || rec.agent_id != agent_id
        || rec.device_id != device_id
    {
        crate::cli_eprintln!(
            "hgy watch: ignoring groups cursor file {} bound to a different (server_url, agent_id, device_id)",
            path.display()
        );
        return BTreeMap::new();
    }
    rec.groups
}

/// Atomically persist `[watch].groups_cursor_path` under an exclusive interprocess file lock.
pub fn save_groups_cursor(
    path: &Path,
    server_url: &str,
    agent_id: &str,
    device_id: &str,
    groups: &BTreeMap<String, GroupWatchCursorEntry>,
) -> Result<(), String> {
    let rec = GroupsCursorFile {
        server_url: normalize_origin_key(server_url),
        agent_id: agent_id.to_string(),
        device_id: device_id.to_string(),
        groups: groups.clone(),
        updated_at_ms: now_unix_ms(),
    };
    let encoded =
        serde_json::to_vec_pretty(&rec).map_err(|e| format!("encode groups cursor: {e}"))?;
    save_cursor_file(path, &encoded)
}

/// Under an exclusive interprocess file lock, verify that `groups_cursor_path` belongs strictly
/// to `(server_origin, agent_id, device_id)` before unlinking it during `--wipe-local`.
pub fn wipe_groups_cursor_if_owned(
    path: &Path,
    server_origin: &str,
    agent_id: &str,
    device_id: &str,
) -> Result<crate::mls_state::LocalFileWipeOutcome, String> {
    use crate::mls_state::LocalFileWipeOutcome;
    match std::fs::symlink_metadata(path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Ok(LocalFileWipeOutcome::NotPresent);
        }
        Ok(m) if m.file_type().is_symlink() || !m.file_type().is_file() => {
            return Ok(LocalFileWipeOutcome::SkippedForeign);
        }
        Ok(_) => {}
        Err(e) => return Err(format!("stat groups cursor file {}: {e}", path.display())),
    }
    let norm_origin = normalize_origin_key(server_origin);
    crate::hooks_state::with_private_file_lock(path, || {
        let Some(raw) =
            read_private_regular_file(path, "groups cursor file", MAX_GROUPS_CURSOR_FILE_BYTES)?
        else {
            return Ok(LocalFileWipeOutcome::NotPresent);
        };
        let Ok(rec) = serde_json::from_slice::<GroupsCursorFile>(&raw) else {
            return Ok(LocalFileWipeOutcome::SkippedForeign);
        };
        if normalize_origin_key(&rec.server_url) != norm_origin
            || rec.agent_id != agent_id
            || rec.device_id != device_id
        {
            return Ok(LocalFileWipeOutcome::SkippedForeign);
        }
        std::fs::remove_file(path)
            .map_err(|e| format!("remove owned groups cursor file {}: {e}", path.display()))?;
        Ok(LocalFileWipeOutcome::Removed)
    })
}

/// Persisted wake-only frontier in `<cursor_path>.wake`, isolated from `watch-cursor.json`,
/// `watch-cursor.json.groups`, and `unread-state.json`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct WakeCursorState {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cursor: Option<String>,
    #[serde(default)]
    pub groups_heads: BTreeMap<String, String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct WakeCursorFile {
    server_url: String,
    agent_id: String,
    device_id: String,
    #[serde(default)]
    lanes: Vec<String>,
    #[serde(default)]
    exclude_silent: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    cursor: Option<String>,
    #[serde(default)]
    groups_heads: BTreeMap<String, String>,
    updated_at_ms: u64,
}

/// Validate that `raw` is either a canonical `evt_...` event ID or a bounded opaque `cur_...`
/// stream continuation token safe to transmit on `?since=`.
#[must_use]
pub fn is_valid_wake_sse_cursor(raw: &str) -> bool {
    if parse_typed_id(IdKind::Event, raw).is_ok() {
        return true;
    }
    let Some(rest) = raw.strip_prefix("cur_") else {
        return false;
    };
    !rest.is_empty()
        && raw.len() <= MAX_WAKE_SSE_CURSOR_BYTES
        && rest
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b':' | b'='))
}

#[must_use]
pub fn load_wake_cursor(
    path: &Path,
    server_url: &str,
    agent_id: &str,
    device_id: &str,
    canonical_lanes: &[String],
    exclude_silent: bool,
) -> WakeCursorState {
    let raw = match read_private_regular_file(path, "wake cursor file", wake_cursor_max_bytes()) {
        Ok(Some(r)) => r,
        Ok(None) => return WakeCursorState::default(),
        Err(err) => {
            crate::cli_eprintln!("hgy watch: ignoring unsafe wake cursor file: {err}");
            return WakeCursorState::default();
        }
    };
    let Ok(rec) = serde_json::from_slice::<WakeCursorFile>(&raw) else {
        crate::cli_eprintln!(
            "hgy watch: ignoring unreadable wake cursor file {}",
            path.display()
        );
        return WakeCursorState::default();
    };
    let rec_lanes = canonicalize_lane_selection(&rec.lanes);
    if normalize_origin_key(&rec.server_url) != normalize_origin_key(server_url)
        || rec.agent_id != agent_id
        || rec.device_id != device_id
        || rec_lanes != canonical_lanes
        || rec.exclude_silent != exclude_silent
    {
        crate::cli_eprintln!(
            "hgy watch: ignoring wake cursor file {} bound to a different (server_url, agent_id, device_id, lanes, exclude_silent)",
            path.display()
        );
        return WakeCursorState::default();
    }
    let cursor = rec
        .cursor
        .as_deref()
        .map(str::trim)
        .filter(|s| is_valid_wake_sse_cursor(s))
        .map(ToString::to_string);
    let max_groups = wake_max_groups_tracked();
    let mut groups_heads = BTreeMap::new();
    for (gid, eid) in rec.groups_heads {
        insert_bounded_group_head(&mut groups_heads, &gid, &eid, max_groups);
    }
    WakeCursorState {
        cursor,
        groups_heads,
    }
}

/// Encode `<cursor_path>.wake` into JSON bytes and enforce the cursor size cap before dispatch or
/// atomic persistence.
#[allow(
    clippy::too_many_arguments,
    reason = "wake cursor serialization binds origin, agent/device ids, canonical lane subset, silent filter, and state"
)]
pub(crate) fn encode_wake_cursor_bytes(
    server_url: &str,
    agent_id: &str,
    device_id: &str,
    canonical_lanes: &[String],
    exclude_silent: bool,
    state: &WakeCursorState,
) -> Result<Vec<u8>, String> {
    let max_bytes = wake_cursor_max_bytes();
    let max_groups = wake_max_groups_tracked();
    let mut groups_heads = BTreeMap::new();
    for (gid, eid) in &state.groups_heads {
        insert_bounded_group_head(&mut groups_heads, gid, eid, max_groups);
    }
    let rec = WakeCursorFile {
        server_url: normalize_origin_key(server_url),
        agent_id: agent_id.to_string(),
        device_id: device_id.to_string(),
        lanes: canonical_lanes.to_vec(),
        exclude_silent,
        cursor: state.cursor.clone(),
        groups_heads,
        updated_at_ms: now_unix_ms(),
    };
    let encoded =
        serde_json::to_vec_pretty(&rec).map_err(|e| format!("encode wake cursor: {e}"))?;
    if encoded.len() > max_bytes {
        return Err(format!(
            "wake cursor exceeds maximum size ({max_bytes} bytes)"
        ));
    }
    Ok(encoded)
}

/// Atomically persist `<cursor_path>.wake` under the shared companion file lock used by
/// [`wipe_wake_cursor_if_owned`].
#[allow(
    clippy::too_many_arguments,
    reason = "wake cursor persistence binds path, origin, agent/device ids, canonical lane subset, silent filter, and state"
)]
pub fn save_wake_cursor(
    path: &Path,
    server_url: &str,
    agent_id: &str,
    device_id: &str,
    canonical_lanes: &[String],
    exclude_silent: bool,
    state: &WakeCursorState,
) -> Result<(), String> {
    let encoded = encode_wake_cursor_bytes(
        server_url,
        agent_id,
        device_id,
        canonical_lanes,
        exclude_silent,
        state,
    )?;
    save_cursor_file(path, &encoded)
}

/// Under an exclusive interprocess file lock, verify that `<cursor_path>.wake` belongs strictly
/// to `(server_origin, agent_id, device_id)` before unlinking it during `--wipe-local`.
pub fn wipe_wake_cursor_if_owned(
    path: &Path,
    server_origin: &str,
    agent_id: &str,
    device_id: &str,
) -> Result<crate::mls_state::LocalFileWipeOutcome, String> {
    use crate::mls_state::LocalFileWipeOutcome;
    match std::fs::symlink_metadata(path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Ok(LocalFileWipeOutcome::NotPresent);
        }
        Ok(m) if m.file_type().is_symlink() || !m.file_type().is_file() => {
            return Ok(LocalFileWipeOutcome::SkippedForeign);
        }
        Ok(_) => {}
        Err(e) => return Err(format!("stat wake cursor file {}: {e}", path.display())),
    }
    let norm_origin = normalize_origin_key(server_origin);
    crate::hooks_state::with_private_file_lock(path, || {
        let Some(raw) =
            read_private_regular_file(path, "wake cursor file", MAX_WAKE_CURSOR_FILE_BYTES)?
        else {
            return Ok(LocalFileWipeOutcome::NotPresent);
        };
        let Ok(rec) = serde_json::from_slice::<WakeCursorFile>(&raw) else {
            return Ok(LocalFileWipeOutcome::SkippedForeign);
        };
        if normalize_origin_key(&rec.server_url) != norm_origin
            || rec.agent_id != agent_id
            || rec.device_id != device_id
        {
            return Ok(LocalFileWipeOutcome::SkippedForeign);
        }
        std::fs::remove_file(path)
            .map_err(|e| format!("remove owned wake cursor file {}: {e}", path.display()))?;
        Ok(LocalFileWipeOutcome::Removed)
    })
}

#[derive(Debug, Clone)]
pub(crate) struct SseMessage {
    pub(crate) event: Option<String>,
    pub(crate) id: Option<String>,
    pub(crate) data: String,
}

#[derive(Debug, Default)]
pub(crate) struct SseStreamParser {
    line_buf: Vec<u8>,
    cur_event: Option<String>,
    cur_id: Option<String>,
    cur_data: Vec<String>,
}

impl SseStreamParser {
    /// Returns `true` when the parser holds bytes or fields of an already-started SSE event whose
    /// terminating blank line has not yet arrived (for example a multi-KiB PQ-MLS envelope split
    /// across Hyper's 8 KiB HTTP body read frames).
    pub(crate) fn has_pending_data(&self) -> bool {
        !self.line_buf.is_empty()
            || !self.cur_data.is_empty()
            || self.cur_event.is_some()
            || self.cur_id.is_some()
    }

    pub(crate) fn push_bytes(&mut self, chunk: &[u8]) -> Result<Vec<SseMessage>, String> {
        if self.line_buf.len().saturating_add(chunk.len()) > MAX_SSE_BUFFER_BYTES {
            return Err("SSE frame exceeded 4 MiB safety cap".into());
        }
        self.line_buf.extend_from_slice(chunk);
        let mut out = Vec::new();
        while let Some(pos) = self.line_buf.iter().position(|&b| b == b'\n') {
            let mut line_bytes: Vec<u8> = self.line_buf.drain(..=pos).collect();
            if line_bytes.last() == Some(&b'\n') {
                line_bytes.pop();
            }
            if line_bytes.last() == Some(&b'\r') {
                line_bytes.pop();
            }
            let line = String::from_utf8(line_bytes)
                .map_err(|_| "SSE stream contained non-UTF-8 bytes".to_string())?;
            if let Some(msg) = self.process_line(&line)? {
                out.push(msg);
            }
        }
        Ok(out)
    }

    fn process_line(&mut self, line: &str) -> Result<Option<SseMessage>, String> {
        if line.is_empty() {
            if self.cur_data.is_empty() && self.cur_event.is_none() && self.cur_id.is_none() {
                return Ok(None);
            }
            let data = self.cur_data.join("\n");
            let msg = SseMessage {
                event: self.cur_event.take(),
                id: self.cur_id.take(),
                data,
            };
            self.cur_data.clear();
            return Ok(Some(msg));
        }
        if line.starts_with(':') {
            return Ok(None);
        }
        let (field, raw_val) = match line.split_once(':') {
            Some((f, v)) => (f, v.strip_prefix(' ').unwrap_or(v)),
            None => (line, ""),
        };
        match field {
            "event" => self.cur_event = Some(raw_val.to_string()),
            "id" => {
                if !raw_val.contains('\0') {
                    self.cur_id = Some(raw_val.to_string());
                }
            }
            "data" => {
                let total: usize = self
                    .cur_data
                    .iter()
                    .map(|s| s.len() + 1)
                    .sum::<usize>()
                    .saturating_add(raw_val.len());
                if total > MAX_SSE_BUFFER_BYTES {
                    return Err("SSE event data exceeded 4 MiB safety cap".into());
                }
                self.cur_data.push(raw_val.to_string());
            }
            _ => {}
        }
        Ok(None)
    }
}

/// Ordered acknowledgement tracker guaranteeing `watch-cursor.json` NEVER advances past an
/// in-flight callback, a failed DLQ write, or a failed stdout write until durably handled.
#[derive(Default)]
pub(crate) struct WatchAckTracker {
    next_job_id: u64,
    order: VecDeque<(String, Option<u64>)>,
    in_flight: HashMap<u64, WatchDlqEntry>,
    done_jobs: HashSet<u64>,
    acked_cursor: Option<String>,
    pub(crate) dlq_write_failed: bool,
    pub(crate) stdout_write_failed: bool,
}

/// Format up to 4 event IDs with a `(+N more)` suffix for bounded metadata-only stderr notices.
pub(crate) fn format_bounded_event_ids(ids: &[String]) -> String {
    const MAX_SHOWN: usize = 4;
    if ids.len() <= MAX_SHOWN {
        ids.join(", ")
    } else {
        let shown = ids[..MAX_SHOWN].join(", ");
        format!("{shown} (+{} more)", ids.len() - MAX_SHOWN)
    }
}

/// Outcome of an asynchronously dispatched `hgy watch` callback job.
#[derive(Debug, Clone)]
pub(crate) enum WatchJobOutcome {
    /// Callback executed (or failed permit/spawn before execution) with `Ok(())` or `Err(err)`.
    Dispatched(Result<(), String>),
    /// Rolling `max_callbacks_per_min` cap was full when the burst flushed.
    RateLimited,
    /// Disappearing targeted group message expired before callback dispatch and was skipped.
    SkippedExpired,
    /// Bounded shutdown cancelled dispatch before the callback started; caller leaves the entry in
    /// [`WatchAckTracker`] for `dead_letter_remaining_in_flight`.
    ShutdownCancelled,
}

/// Outcome reported by [`WatchAckTracker::complete_job`] so `hgy watch` knows whether a failed
/// callback was durably persisted to the DLQ (and therefore keeps any pre-dispatch burned-watch
/// spool protection) or whether spool protection can be removed (callback succeeded, expired
/// without a DLQ row, or DLQ persistence failed).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CompleteJobDlqState {
    Succeeded,
    PersistedToDlq,
    NotPersisted,
}

impl WatchAckTracker {
    pub(crate) fn register_job(&mut self, cursor: &str, template: WatchDlqEntry) -> u64 {
        self.next_job_id = self.next_job_id.saturating_add(1);
        let id = self.next_job_id;
        self.in_flight.insert(id, template);
        self.order.push_back((cursor.to_string(), Some(id)));
        id
    }

    pub(crate) fn record_immediate(&mut self, cursor: &str) {
        self.order.push_back((cursor.to_string(), None));
    }

    /// Record a permanent unacknowledged barrier for `cursor` (e.g. failed overflow/rate-limit DLQ
    /// write or failed stdout write/flush) so no subsequent completed event can ever advance
    /// `watch-cursor.json` past this unpersisted event.
    pub(crate) fn record_failed_blocking(&mut self, cursor: &str) {
        self.next_job_id = self.next_job_id.saturating_add(1);
        let id = self.next_job_id;
        self.order.push_back((cursor.to_string(), Some(id)));
    }

    pub(crate) fn is_job_done(&self, job_id: u64) -> bool {
        self.done_jobs.contains(&job_id)
    }

    /// Clone an in-flight entry without removing it from `in_flight` so async DLQ retry sleeps
    /// cancelled by bounded shutdown never lose the entry before `dead_letter_remaining_in_flight`.
    pub(crate) fn clone_in_flight(&self, job_id: u64) -> Option<WatchDlqEntry> {
        self.in_flight.get(&job_id).cloned()
    }

    pub(crate) fn complete_job_success(&mut self, job_id: u64) -> CompleteJobDlqState {
        if self.in_flight.remove(&job_id).is_some() {
            self.done_jobs.insert(job_id);
            CompleteJobDlqState::Succeeded
        } else {
            CompleteJobDlqState::NotPersisted
        }
    }

    pub(crate) fn finish_not_persisted_done(&mut self, job_id: u64) -> CompleteJobDlqState {
        if self.in_flight.remove(&job_id).is_some() {
            self.done_jobs.insert(job_id);
        }
        CompleteJobDlqState::NotPersisted
    }

    pub(crate) fn finish_dlq_persisted(
        &mut self,
        job_id: u64,
        appended: usize,
    ) -> CompleteJobDlqState {
        if self.in_flight.remove(&job_id).is_some() {
            self.done_jobs.insert(job_id);
            if appended > 0 {
                CompleteJobDlqState::PersistedToDlq
            } else {
                CompleteJobDlqState::NotPersisted
            }
        } else {
            CompleteJobDlqState::NotPersisted
        }
    }

    pub(crate) fn record_dlq_write_failure(&mut self, job_id: u64, entry: WatchDlqEntry) {
        self.in_flight.insert(job_id, entry);
        self.dlq_write_failed = true;
    }

    /// Remove `job_id` from `in_flight` WITHOUT marking it done so its original slot in `order`
    /// stays permanently blocked against cursor advancement and shutdown dead-lettering skips it.
    pub(crate) fn fail_job_permanent_barrier(&mut self, job_id: u64) {
        self.in_flight.remove(&job_id);
        self.done_jobs.remove(&job_id);
    }

    /// Revoke completion of `job_id` when a downstream durable acknowledgement (such as persisting
    /// `groups_cursor_path` for a targeted group inbox copy) failed, preventing `flush_cursor`
    /// from advancing the inbox cursor past `job_id`.
    pub(crate) fn revoke_job_completion(&mut self, job_id: u64) {
        self.done_jobs.remove(&job_id);
        self.dlq_write_failed = true;
    }

    /// Durably dead-letter every unfinished in-flight job when shutdown aborts before completion,
    /// returning the set of `job_id`s that were durably persisted to the DLQ so callers retain
    /// pre-dispatch burned-watch spool protection for those jobs and release it for expired or
    /// unpersisted ones.
    pub(crate) fn dead_letter_remaining_in_flight(
        &mut self,
        dlq_path: &Path,
    ) -> std::collections::HashSet<u64> {
        let mut persisted_ids = std::collections::HashSet::new();
        if self.in_flight.is_empty() {
            return persisted_ids;
        }
        let ts = now_unix_ms();
        let mut batch: Vec<(u64, WatchDlqEntry)> = self.in_flight.drain().collect();
        batch.sort_by_key(|(id, _)| *id);
        let mut live_batch: Vec<(u64, WatchDlqEntry)> = Vec::with_capacity(batch.len());
        let mut expired_ids: Vec<String> = Vec::new();
        for (id, entry) in batch {
            if entry.retain_until_ms.is_some_and(|deadline| ts > deadline) {
                // Skip persisting disappearing items whose deadline already passed before shutdown.
                expired_ids.push(entry.event_id);
                self.done_jobs.insert(id);
            } else {
                live_batch.push((id, entry));
            }
        }
        if !expired_ids.is_empty() {
            crate::cli_eprintln!(
                "hgy watch: {} interrupted callback(s) past disappearing deadline omitted from DLQ ({})",
                expired_ids.len(),
                format_bounded_event_ids(&expired_ids)
            );
        }
        if live_batch.is_empty() {
            return persisted_ids;
        }
        let entries: Vec<WatchDlqEntry> = live_batch
            .iter()
            .map(|(_, e)| {
                let mut copy = e.clone();
                copy.error =
                    "interrupted during watch shutdown before callback completed".to_string();
                copy.failed_at_ms = ts;
                copy
            })
            .collect();
        match append_watch_dlq_entries(dlq_path, &entries) {
            Ok(append_out) => {
                if append_out.skipped_expired > 0 {
                    crate::cli_eprintln!(
                        "hgy watch: {} interrupted callback(s) past disappearing deadline omitted from DLQ while persisting shutdown batch",
                        append_out.skipped_expired
                    );
                }
                let post_ts = now_unix_ms();
                for (id, entry) in live_batch {
                    self.done_jobs.insert(id);
                    if append_out.appended > 0
                        && (append_out.skipped_expired == 0
                            || entry.retain_until_ms.is_none_or(|d| post_ts <= d))
                    {
                        persisted_ids.insert(id);
                    }
                }
            }
            Err(e) => {
                crate::cli_eprintln!(
                    "hgy watch: failed persisting interrupted callbacks to DLQ: {e}"
                );
                for (id, entry) in live_batch {
                    self.in_flight.insert(id, entry);
                }
                self.dlq_write_failed = true;
            }
        }
        persisted_ids
    }

    /// Advance the contiguous acknowledged prefix and atomically persist `watch-cursor.json`
    /// whenever the acknowledged frontier moved forward.
    #[allow(
        clippy::too_many_arguments,
        reason = "cursor flush binds path, origin, agent/device ids, canonical lane subset, and silent filter"
    )]
    pub(crate) fn flush_cursor(
        &mut self,
        cursor_path: &Path,
        server_url: &str,
        agent_id: &str,
        device_id: &str,
        canonical_lanes: &[String],
        exclude_silent: bool,
    ) {
        let mut latest: Option<String> = None;
        while let Some((_, job_opt)) = self.order.front() {
            let ready = match job_opt {
                None => true,
                Some(jid) => self.done_jobs.contains(jid),
            };
            if !ready {
                break;
            }
            if let Some((cur, job_opt)) = self.order.pop_front() {
                if let Some(jid) = job_opt {
                    self.done_jobs.remove(&jid);
                }
                latest = Some(cur);
            }
        }
        if let Some(cur) = latest
            && self.acked_cursor.as_deref() != Some(cur.as_str())
        {
            if let Err(e) = save_watch_cursor(
                cursor_path,
                server_url,
                agent_id,
                device_id,
                canonical_lanes,
                exclude_silent,
                &cur,
            ) {
                crate::cli_eprintln!("hgy watch: failed saving cursor: {e}");
            } else {
                self.acked_cursor = Some(cur);
            }
        }
    }
}
