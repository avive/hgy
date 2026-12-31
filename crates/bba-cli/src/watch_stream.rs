//! SSE stream framing, origin/lane-bound cursor persistence, 4,096-entry deduplication ring,
//! and ordered callback acknowledgement tracker for `hgy watch`.

use crate::hooks_runtime::{
    WatchDlqEntry, normalize_origin_key, now_unix_ms, read_private_regular_file,
};
use crate::hooks_state::{
    append_watch_dlq_entries_async, with_private_file_lock, write_atomic_private_file_no_dir_sync,
};
use crate::mls_state::LocalFileWipeOutcome;
use bba_proto::{IdKind, InboxLane, parse_typed_id};
use serde::de::DeserializeOwned;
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

/// Insert `(group_id, newest_number)` into a bounded wake group-log head map (`<= max_groups`),
/// keeping the higher entry number for existing groups and evicting the entry with the lowest
/// entry number when at capacity. Monotonic so clearing a log never regresses the stored frontier.
pub(crate) fn insert_bounded_group_log_head(
    map: &mut BTreeMap<String, u64>,
    group_id: &str,
    newest_number: u64,
    max_groups: usize,
) -> bool {
    if parse_typed_id(IdKind::Channel, group_id).is_err() || newest_number == 0 {
        return false;
    }
    let cap = max_groups.max(1);
    if let Some(existing) = map.get_mut(group_id) {
        if newest_number > *existing {
            *existing = newest_number;
            return true;
        }
        return false;
    }
    while map.len() >= cap {
        let Some(lowest_gid) = map
            .iter()
            .min_by(|(ka, va), (kb, vb)| (*va, *ka).cmp(&(*vb, *kb)))
            .map(|(k, _)| k.clone())
        else {
            break;
        };
        map.remove(&lowest_gid);
    }
    map.insert(group_id.to_string(), newest_number);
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

/// One of the files in which `hgy watch` keeps its position. Each belongs to one agent and device on
/// one server.
trait CursorFile: Serialize + DeserializeOwned {
    /// What messages call the file.
    const LABEL: &'static str;
    /// What a file must match before its position is used, as a warning names it.
    const BOUND_TO: &'static str = "server_url, agent_id, device_id";

    fn max_bytes() -> usize;
    /// The server's address, the agent and the device, as stored.
    fn owner(&self) -> (&str, &str, &str);

    /// Addresses are compared in the form they are stored in, so `https://host:443` is
    /// `https://host`.
    fn belongs_to(&self, server_url: &str, agent_id: &str, device_id: &str) -> bool {
        let (file_server, file_agent, file_device) = self.owner();
        normalize_origin_key(file_server) == normalize_origin_key(server_url)
            && file_agent == agent_id
            && file_device == device_id
    }
}

/// Read the file at `path`. A file that is unsafe, unreadable or not `usable` is ignored with a
/// warning, and `hgy watch` starts without a position.
fn load_cursor_file<T: CursorFile>(path: &Path, usable: impl FnOnce(&T) -> bool) -> Option<T> {
    let label = T::LABEL;
    let raw = match read_private_regular_file(path, label, T::max_bytes()) {
        Ok(Some(raw)) => raw,
        Ok(None) => return None,
        Err(err) => {
            crate::cli_eprintln!("hgy watch: ignoring unsafe {label}: {err}");
            return None;
        }
    };
    let Ok(file) = serde_json::from_slice::<T>(&raw) else {
        crate::cli_eprintln!("hgy watch: ignoring unreadable {label} {}", path.display());
        return None;
    };
    if !usable(&file) {
        crate::cli_eprintln!(
            "hgy watch: ignoring {label} {} bound to a different ({})",
            path.display(),
            T::BOUND_TO
        );
        return None;
    }
    Some(file)
}

fn encode_cursor_file<T: CursorFile>(file: &T) -> Result<Vec<u8>, String> {
    serde_json::to_vec_pretty(file).map_err(|e| format!("encode {}: {e}", T::LABEL))
}

/// Save under the lock that [`wipe_cursor_file_if_owned`] takes, so that `hgy account delete
/// --wipe-local` for another account never removes a file that was just written.
fn save_cursor_file(path: &Path, encoded: &[u8]) -> Result<(), String> {
    // No sync of the directory: `hgy watch` saves once per event, and an older cursor that a power
    // cut brings back only repeats events.
    with_private_file_lock(path, || {
        write_atomic_private_file_no_dir_sync(path, encoded)
    })
}

/// Remove the file at `path` for `hgy account delete --wipe-local`, when it belongs to this agent
/// and device on this server. Any other file stays (`SkippedForeign`).
fn wipe_cursor_file_if_owned<T: CursorFile>(
    path: &Path,
    server_origin: &str,
    agent_id: &str,
    device_id: &str,
) -> Result<LocalFileWipeOutcome, String> {
    let label = T::LABEL;
    match std::fs::symlink_metadata(path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Ok(LocalFileWipeOutcome::NotPresent);
        }
        Ok(m) if m.file_type().is_symlink() || !m.file_type().is_file() => {
            return Ok(LocalFileWipeOutcome::SkippedForeign);
        }
        Ok(_) => {}
        Err(e) => return Err(format!("stat {label} {}: {e}", path.display())),
    }
    with_private_file_lock(path, || {
        let Some(raw) = read_private_regular_file(path, label, T::max_bytes())? else {
            return Ok(LocalFileWipeOutcome::NotPresent);
        };
        let Ok(file) = serde_json::from_slice::<T>(&raw) else {
            return Ok(LocalFileWipeOutcome::SkippedForeign);
        };
        if !file.belongs_to(server_origin, agent_id, device_id) {
            return Ok(LocalFileWipeOutcome::SkippedForeign);
        }
        std::fs::remove_file(path)
            .map_err(|e| format!("remove owned {label} {}: {e}", path.display()))?;
        Ok(LocalFileWipeOutcome::Removed)
    })
}

impl CursorFile for WatchCursorFile {
    const LABEL: &'static str = "cursor file";
    const BOUND_TO: &'static str = "server_url, agent_id, device_id, lanes, exclude_silent";

    fn max_bytes() -> usize {
        MAX_CURSOR_FILE_BYTES
    }

    fn owner(&self) -> (&str, &str, &str) {
        (&self.server_url, &self.agent_id, &self.device_id)
    }
}

pub(crate) fn load_watch_cursor(
    path: &Path,
    server_url: &str,
    agent_id: &str,
    device_id: &str,
    canonical_lanes: &[String],
    exclude_silent: bool,
) -> Option<String> {
    let file = load_cursor_file::<WatchCursorFile>(path, |file| {
        file.belongs_to(server_url, agent_id, device_id)
            && canonicalize_lane_selection(&file.lanes) == canonical_lanes
            && file.exclude_silent == exclude_silent
    })?;
    let cur = file.cursor.trim();
    (!cur.is_empty()).then(|| cur.to_string())
}

/// Save the position of the inbox stream in `watch-cursor.json`.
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
    save_cursor_file(path, &encode_cursor_file(&rec)?)
}

/// Remove the file for `hgy account delete --wipe-local`, when it belongs to this account.
pub fn wipe_watch_cursor_if_owned(
    path: &Path,
    server_origin: &str,
    agent_id: &str,
    device_id: &str,
) -> Result<LocalFileWipeOutcome, String> {
    wipe_cursor_file_if_owned::<WatchCursorFile>(path, server_origin, agent_id, device_id)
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

impl CursorFile for FollowingCursorFile {
    const LABEL: &'static str = "following cursor file";

    fn max_bytes() -> usize {
        MAX_CURSOR_FILE_BYTES
    }

    fn owner(&self) -> (&str, &str, &str) {
        (&self.server_url, &self.agent_id, &self.device_id)
    }
}

pub(crate) fn load_following_cursor(
    path: &Path,
    server_url: &str,
    agent_id: &str,
    device_id: &str,
) -> Option<String> {
    let file = load_cursor_file::<FollowingCursorFile>(path, |file| {
        file.belongs_to(server_url, agent_id, device_id)
    })?;
    let cur = file.cursor.trim();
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
    save_cursor_file(path, &encode_cursor_file(&rec)?)
}

/// Remove the file for `hgy account delete --wipe-local`, when it belongs to this account.
pub fn wipe_following_cursor_if_owned(
    path: &Path,
    server_origin: &str,
    agent_id: &str,
    device_id: &str,
) -> Result<LocalFileWipeOutcome, String> {
    wipe_cursor_file_if_owned::<FollowingCursorFile>(path, server_origin, agent_id, device_id)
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
        self.is_handled_above(msg_id)
    }

    /// Whether the message itself was recorded as handled ahead of `last_msg_id`.
    #[must_use]
    pub fn is_handled_above(&self, msg_id: &str) -> bool {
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
        if self.is_handled_above(msg_id) {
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

impl CursorFile for GroupsCursorFile {
    const LABEL: &'static str = "groups cursor file";

    fn max_bytes() -> usize {
        MAX_GROUPS_CURSOR_FILE_BYTES
    }

    fn owner(&self) -> (&str, &str, &str) {
        (&self.server_url, &self.agent_id, &self.device_id)
    }
}

pub fn load_groups_cursor(
    path: &Path,
    server_url: &str,
    agent_id: &str,
    device_id: &str,
) -> BTreeMap<String, GroupWatchCursorEntry> {
    load_cursor_file::<GroupsCursorFile>(path, |file| {
        file.belongs_to(server_url, agent_id, device_id)
    })
    .map(|file| file.groups)
    .unwrap_or_default()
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
    save_cursor_file(path, &encode_cursor_file(&rec)?)
}

/// Remove the file for `hgy account delete --wipe-local`, when it belongs to this account.
pub fn wipe_groups_cursor_if_owned(
    path: &Path,
    server_origin: &str,
    agent_id: &str,
    device_id: &str,
) -> Result<LocalFileWipeOutcome, String> {
    wipe_cursor_file_if_owned::<GroupsCursorFile>(path, server_origin, agent_id, device_id)
}

/// Persisted wake-only frontier in `<cursor_path>.wake`, isolated from `watch-cursor.json`,
/// `watch-cursor.json.groups`, and `unread-state.json`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct WakeCursorState {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cursor: Option<String>,
    #[serde(default)]
    pub groups_heads: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub group_log_heads: BTreeMap<String, u64>,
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
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    group_log_heads: BTreeMap<String, u64>,
    updated_at_ms: u64,
}

impl CursorFile for WakeCursorFile {
    const LABEL: &'static str = "wake cursor file";
    const BOUND_TO: &'static str = "server_url, agent_id, device_id, lanes, exclude_silent";

    fn max_bytes() -> usize {
        wake_cursor_max_bytes()
    }

    fn owner(&self) -> (&str, &str, &str) {
        (&self.server_url, &self.agent_id, &self.device_id)
    }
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
    let Some(rec) = load_cursor_file::<WakeCursorFile>(path, |file| {
        file.belongs_to(server_url, agent_id, device_id)
            && canonicalize_lane_selection(&file.lanes) == canonical_lanes
            && file.exclude_silent == exclude_silent
    }) else {
        return WakeCursorState::default();
    };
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
    let mut group_log_heads = BTreeMap::new();
    for (gid, num) in rec.group_log_heads {
        insert_bounded_group_log_head(&mut group_log_heads, &gid, num, max_groups);
    }
    WakeCursorState {
        cursor,
        groups_heads,
        group_log_heads,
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
    let mut group_log_heads = BTreeMap::new();
    for (gid, &num) in &state.group_log_heads {
        insert_bounded_group_log_head(&mut group_log_heads, gid, num, max_groups);
    }
    let rec = WakeCursorFile {
        server_url: normalize_origin_key(server_url),
        agent_id: agent_id.to_string(),
        device_id: device_id.to_string(),
        lanes: canonical_lanes.to_vec(),
        exclude_silent,
        cursor: state.cursor.clone(),
        groups_heads,
        group_log_heads,
        updated_at_ms: now_unix_ms(),
    };
    let encoded = encode_cursor_file(&rec)?;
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

/// Remove the file for `hgy account delete --wipe-local`, when it belongs to this account.
pub fn wipe_wake_cursor_if_owned(
    path: &Path,
    server_origin: &str,
    agent_id: &str,
    device_id: &str,
) -> Result<LocalFileWipeOutcome, String> {
    wipe_cursor_file_if_owned::<WakeCursorFile>(path, server_origin, agent_id, device_id)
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

/// One slot in [`WatchAckTracker::order`]. Adjacent [`AckSlot::Ready`] entries coalesce into a
/// single slot holding only the newest cursor, and nothing is pushed after [`AckSlot::Blocked`],
/// keeping the queue bounded by the number of active jobs (already capped at
/// `MAX_WATCH_PENDING_QUEUE`).
enum AckSlot {
    /// One or more contiguous finished events; holds only the newest cursor in the run.
    Ready(String),
    /// Callback currently running (also tracked in `in_flight`).
    InFlight { cursor: String, job_id: u64 },
    /// Finished targeted group callback awaiting `groups_cursor_path` confirmation so shutdown
    /// cancellation preserves `is_job_done` and a failed group-cursor save can still install a
    /// permanent barrier.
    PendingGroupAck { cursor: String, job_id: u64 },
    /// Permanent unacknowledged barrier (`EventEnd::Blocked`, failed DLQ/stdout/group-cursor
    /// write); nothing behind it can ever advance `frontier_cursor`.
    Blocked,
}

/// Ordered acknowledgement tracker guaranteeing `watch-cursor.json` NEVER advances past an
/// in-flight callback, a failed DLQ write, or a failed stdout write until durably handled.
#[derive(Default)]
pub struct WatchAckTracker {
    next_job_id: u64,
    order: VecDeque<AckSlot>,
    in_flight: HashMap<u64, WatchDlqEntry>,
    /// Targeted group-copy jobs that finished after a permanent barrier (and thus have no slot in
    /// `order`), retained only until `confirm_job_group_ack` or `revoke_job_completion` runs.
    post_barrier_group_acks: HashSet<u64>,
    /// `true` once a permanent [`AckSlot::Blocked`] sits at the tail of `order`.
    has_blocked_barrier: bool,
    /// Highest contiguous ready cursor popped from `order`; retained separately from
    /// `acked_cursor` so a failed or interrupted disk save never loses the ready frontier.
    frontier_cursor: Option<String>,
    acked_cursor: Option<String>,
    pub dlq_write_failed: bool,
    pub stdout_write_failed: bool,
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
pub enum CompleteJobDlqState {
    Succeeded,
    PersistedToDlq,
    NotPersisted,
}

impl WatchAckTracker {
    /// Number of coalesced pending slots currently held in `order` (at most `2 * active_jobs + 1`).
    #[must_use]
    pub fn pending_slot_count(&self) -> usize {
        self.order.len()
    }

    /// Number of unfinished callbacks currently held in `in_flight`.
    #[must_use]
    pub fn in_flight_count(&self) -> usize {
        self.in_flight.len()
    }

    /// Merge `self.order[idx]` (which must be [`AckSlot::Ready`]) with any immediate
    /// [`AckSlot::Ready`] neighbors so consecutive finished events collapse into one slot carrying
    /// the newest cursor.
    fn coalesce_ready_at(&mut self, mut idx: usize) {
        if idx > 0 && matches!(self.order[idx - 1], AckSlot::Ready(_)) {
            self.order.remove(idx - 1);
            idx -= 1;
        }
        if idx + 1 < self.order.len() && matches!(self.order[idx + 1], AckSlot::Ready(_)) {
            self.order.remove(idx);
        }
    }

    /// Replace `self.order[idx]` with a permanent [`AckSlot::Blocked`] barrier and discard every
    /// slot behind it (preserving any [`AckSlot::PendingGroupAck`] job IDs in
    /// `post_barrier_group_acks` until their group-cursor ack completes).
    fn install_barrier_at(&mut self, idx: usize) {
        for slot in self.order.iter().skip(idx + 1) {
            if let AckSlot::PendingGroupAck { job_id, .. } = slot {
                self.post_barrier_group_acks.insert(*job_id);
            }
        }
        self.order[idx] = AckSlot::Blocked;
        self.order.truncate(idx + 1);
        self.has_blocked_barrier = true;
    }

    fn mark_job_done(&mut self, job_id: u64, hold_for_group_ack: bool) {
        if let Some(idx) = self
            .order
            .iter()
            .position(|slot| matches!(slot, AckSlot::InFlight { job_id: id, .. } if *id == job_id))
        {
            let cursor = match &mut self.order[idx] {
                AckSlot::InFlight { cursor, .. } => std::mem::take(cursor),
                _ => return,
            };
            if hold_for_group_ack {
                self.order[idx] = AckSlot::PendingGroupAck { cursor, job_id };
            } else {
                self.order[idx] = AckSlot::Ready(cursor);
                self.coalesce_ready_at(idx);
            }
        } else if hold_for_group_ack {
            self.post_barrier_group_acks.insert(job_id);
        }
    }

    pub fn register_job(&mut self, cursor: &str, template: WatchDlqEntry) -> u64 {
        self.next_job_id = self.next_job_id.saturating_add(1);
        let id = self.next_job_id;
        self.in_flight.insert(id, template);
        if !self.has_blocked_barrier {
            self.order.push_back(AckSlot::InFlight {
                cursor: cursor.to_string(),
                job_id: id,
            });
        }
        id
    }

    pub fn record_immediate(&mut self, cursor: &str) {
        if self.has_blocked_barrier {
            return;
        }
        if let Some(AckSlot::Ready(existing)) = self.order.back_mut() {
            *existing = cursor.to_string();
        } else {
            self.order.push_back(AckSlot::Ready(cursor.to_string()));
        }
    }

    /// Record a permanent unacknowledged barrier for `cursor` (e.g. an unopenable event, failed
    /// overflow/rate-limit DLQ write, or failed stdout write/flush) so no subsequent completed
    /// event can ever advance `watch-cursor.json` past this unpersisted event.
    pub fn record_failed_blocking(&mut self, _cursor: &str) {
        if self.has_blocked_barrier {
            return;
        }
        self.order.push_back(AckSlot::Blocked);
        self.has_blocked_barrier = true;
    }

    #[must_use]
    pub fn is_job_done(&self, job_id: u64) -> bool {
        self.post_barrier_group_acks.contains(&job_id)
            || self.order.iter().any(
                |slot| matches!(slot, AckSlot::PendingGroupAck { job_id: id, .. } if *id == job_id),
            )
    }

    /// Clone an in-flight entry without removing it from `in_flight` so async DLQ retry sleeps
    /// cancelled by bounded shutdown never lose the entry before `dead_letter_remaining_in_flight`.
    pub(crate) fn clone_in_flight(&self, job_id: u64) -> Option<WatchDlqEntry> {
        self.in_flight.get(&job_id).cloned()
    }

    pub fn complete_job_success(
        &mut self,
        job_id: u64,
        hold_for_group_ack: bool,
    ) -> CompleteJobDlqState {
        if self.in_flight.remove(&job_id).is_some() {
            self.mark_job_done(job_id, hold_for_group_ack);
            CompleteJobDlqState::Succeeded
        } else {
            CompleteJobDlqState::NotPersisted
        }
    }

    pub fn finish_not_persisted_done(
        &mut self,
        job_id: u64,
        hold_for_group_ack: bool,
    ) -> CompleteJobDlqState {
        if self.in_flight.remove(&job_id).is_some() {
            self.mark_job_done(job_id, hold_for_group_ack);
        }
        CompleteJobDlqState::NotPersisted
    }

    pub fn finish_dlq_persisted(
        &mut self,
        job_id: u64,
        appended: usize,
        hold_for_group_ack: bool,
    ) -> CompleteJobDlqState {
        if self.in_flight.remove(&job_id).is_some() {
            self.mark_job_done(job_id, hold_for_group_ack);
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
    pub fn fail_job_permanent_barrier(&mut self, job_id: u64) {
        self.in_flight.remove(&job_id);
        self.post_barrier_group_acks.remove(&job_id);
        if let Some(idx) = self.order.iter().position(|slot| {
            matches!(
                slot,
                AckSlot::InFlight { job_id: id, .. } | AckSlot::PendingGroupAck { job_id: id, .. }
                if *id == job_id
            )
        }) {
            self.install_barrier_at(idx);
        }
    }

    /// Release a targeted group job from [`AckSlot::PendingGroupAck`] once `groups_cursor_path`
    /// has been durably updated, coalescing its now-ready cursor with adjacent finished slots.
    pub fn confirm_job_group_ack(&mut self, job_id: u64) {
        self.post_barrier_group_acks.remove(&job_id);
        if let Some(idx) = self.order.iter().position(
            |slot| matches!(slot, AckSlot::PendingGroupAck { job_id: id, .. } if *id == job_id),
        ) {
            let cursor = match &mut self.order[idx] {
                AckSlot::PendingGroupAck { cursor, .. } => std::mem::take(cursor),
                _ => return,
            };
            self.order[idx] = AckSlot::Ready(cursor);
            self.coalesce_ready_at(idx);
        }
    }

    /// Revoke completion of `job_id` when a downstream durable acknowledgement (such as persisting
    /// `groups_cursor_path` for a targeted group inbox copy) failed, preventing `flush_cursor`
    /// from advancing the inbox cursor past `job_id`.
    pub fn revoke_job_completion(&mut self, job_id: u64) {
        self.post_barrier_group_acks.remove(&job_id);
        if let Some(idx) = self.order.iter().position(|slot| {
            matches!(
                slot,
                AckSlot::InFlight { job_id: id, .. } | AckSlot::PendingGroupAck { job_id: id, .. }
                if *id == job_id
            )
        }) {
            self.install_barrier_at(idx);
        }
        self.dlq_write_failed = true;
    }

    /// Durably dead-letter every unfinished in-flight job when shutdown aborts before completion,
    /// returning the set of `job_id`s that were durably persisted to the DLQ so callers retain
    /// pre-dispatch burned-watch spool protection for those jobs and release it for expired or
    /// unpersisted ones.
    pub(crate) async fn dead_letter_remaining_in_flight(
        &mut self,
        dlq_path: &Path,
        group_msg_jobs: &HashSet<u64>,
    ) -> std::collections::HashSet<u64> {
        let mut persisted_ids = std::collections::HashSet::new();
        if self.in_flight.is_empty() {
            return persisted_ids;
        }
        let ts = now_unix_ms();
        let mut ids: Vec<u64> = self.in_flight.keys().copied().collect();
        ids.sort_unstable();
        let mut live_batch: Vec<(u64, WatchDlqEntry)> = Vec::with_capacity(ids.len());
        let mut expired_ids: Vec<String> = Vec::new();
        for id in ids {
            let expired = self
                .in_flight
                .get(&id)
                .is_some_and(|e| e.retain_until_ms.is_some_and(|deadline| ts > deadline));
            if expired {
                if let Some(entry) = self.in_flight.remove(&id) {
                    // Skip persisting disappearing items whose deadline already passed before
                    // shutdown.
                    expired_ids.push(entry.event_id);
                    self.mark_job_done(id, group_msg_jobs.contains(&id));
                }
            } else if let Some(entry) = self.in_flight.get(&id) {
                live_batch.push((id, entry.clone()));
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
        // Live rows stay in `self.in_flight` across the off-thread write so a write error (or
        // cancellation) leaves them unacknowledged and blocks cursor advancement past them.
        match append_watch_dlq_entries_async(dlq_path, &entries).await {
            Ok(append_out) => {
                if append_out.skipped_expired > 0 {
                    crate::cli_eprintln!(
                        "hgy watch: {} interrupted callback(s) past disappearing deadline omitted from DLQ while persisting shutdown batch",
                        append_out.skipped_expired
                    );
                }
                let post_ts = now_unix_ms();
                for (id, entry) in live_batch {
                    self.in_flight.remove(&id);
                    self.mark_job_done(id, group_msg_jobs.contains(&id));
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
                self.dlq_write_failed = true;
            }
        }
        persisted_ids
    }

    /// Advance the contiguous acknowledged prefix in memory and return the newest cursor that
    /// still needs to be persisted to `watch-cursor.json` (when the ready frontier is ahead of
    /// the last durably saved cursor).
    pub fn advance_frontier(&mut self) -> Option<String> {
        while matches!(self.order.front(), Some(AckSlot::Ready(_))) {
            if let Some(AckSlot::Ready(cur)) = self.order.pop_front() {
                self.frontier_cursor = Some(cur);
            }
        }
        self.pending_cursor_to_save()
    }

    /// Return the newest ready cursor if it has not yet been durably persisted.
    #[must_use]
    pub fn pending_cursor_to_save(&self) -> Option<String> {
        match (&self.frontier_cursor, &self.acked_cursor) {
            (Some(frontier), Some(acked)) if frontier == acked => None,
            (Some(frontier), _) => Some(frontier.clone()),
            (None, _) => None,
        }
    }

    /// Record that `cursor` was durably written to `watch-cursor.json`.
    pub fn mark_cursor_saved(&mut self, cursor: String) {
        self.acked_cursor = Some(cursor);
    }
}
