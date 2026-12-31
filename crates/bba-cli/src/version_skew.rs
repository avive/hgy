//! Run-time CLI/server version-skew detection, per-origin caching (`~/.hgy/server-versions.json`),
//! one-time `cli_outdated` warning emission, and single-flight per-origin `CLI_OUTDATED` refusal
//! (`docs/agent-docs-site-spec.md` §10.7, `docs/api-spec.md` §9).

use crate::client::CliError;
use crate::hooks_state::write_atomic_private_file_no_dir_sync;
use crate::stderr_out::{StderrLevel, emit_structured};
use bba_proto::ErrorCode;
use bba_proto::docs::docs_url;
use bba_proto::versions::{
    HEADER_HGY_LATEST, HEADER_HGY_MIN, HEADER_SERVER_VERSION, VersionSkewStatus,
    classify_cli_version, compare_semver, parse_semver,
};
use http::HeaderMap;
use serde::{Deserialize, Serialize};
use std::cmp::Ordering;
use std::collections::BTreeMap;
use std::fs;
use std::io::Read as _;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use std::sync::atomic::{AtomicBool, Ordering as AtomicOrdering};
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::sync::watch;

pub(crate) const CLI_VERSION: &str = env!("CARGO_PKG_VERSION");
const CACHE_SCHEMA_VERSION: u8 = 1;
const MAX_CACHE_BYTES: u64 = 256 * 1024;
const MAX_CACHED_ORIGINS: usize = 64;
const MAX_CACHED_LOOPBACK_ORIGINS: usize = 16;
const INSTALL_DOCS_PATH: &str = "/start/quickstart/#install-the-cli";

/// Returns `true` when `origin` names a loopback host (`127.0.0.1`, `[::1]`, `localhost`, or
/// `*.localhost`), so ephemeral loopback test servers share their own bounded cache bucket and
/// cannot evict real remote origins.
fn is_loopback_origin(origin: &str) -> bool {
    let lower = origin.trim().to_ascii_lowercase();
    let rest = lower
        .strip_prefix("http://")
        .or_else(|| lower.strip_prefix("https://"))
        .unwrap_or(lower.as_str());
    let authority = rest.split('/').next().unwrap_or("");
    if authority.is_empty() || authority.contains('@') {
        return false;
    }
    if authority.starts_with('[') {
        authority == "[::1]" || authority.starts_with("[::1]:")
    } else {
        let host = authority.split(':').next().unwrap_or("");
        host == "127.0.0.1"
            || host == "localhost"
            || (host.len() > ".localhost".len() && host.ends_with(".localhost"))
    }
}

/// Process-wide guard ensuring the `cli_outdated` warning prints at most once per CLI invocation.
static OUTDATED_WARNED: AtomicBool = AtomicBool::new(false);

/// Single-flight per-origin pre-request compatibility decision shared across all sequential and
/// concurrent requests in one CLI process. Once an origin resolves to `Refused`, every subsequent
/// or waiting request in the same process refuses with `CLI_OUTDATED` even if an optional lookup
/// swallows an earlier error.
#[derive(Debug, Clone, PartialEq, Eq)]
enum PrecheckSlot {
    InFlight,
    Allowed,
    Refused { min: String, latest: String },
}

static PRECHECK_STATE: OnceLock<watch::Sender<BTreeMap<String, PrecheckSlot>>> = OnceLock::new();

fn precheck_state() -> &'static watch::Sender<BTreeMap<String, PrecheckSlot>> {
    PRECHECK_STATE.get_or_init(|| watch::channel(BTreeMap::new()).0)
}

/// Reset per-invocation version-skew guards at CLI entry.
pub(crate) fn reset_process_state() {
    OUTDATED_WARNED.store(false, AtomicOrdering::Release);
    precheck_state().send_modify(|map| map.clear());
}

/// Drop guard that clears an `InFlight` slot if the probing task returns early, errors transiently,
/// or is cancelled before completing a decision.
pub(crate) struct PrecheckInFlightGuard {
    origin: String,
    completed: bool,
}

impl PrecheckInFlightGuard {
    pub(crate) fn finish_allowed(mut self) {
        self.completed = true;
        precheck_state().send_modify(|map| {
            map.insert(self.origin.clone(), PrecheckSlot::Allowed);
        });
    }

    pub(crate) fn finish_refused(mut self, min: String, latest: String) {
        self.completed = true;
        precheck_state().send_modify(|map| {
            map.insert(self.origin.clone(), PrecheckSlot::Refused { min, latest });
        });
    }
}

impl Drop for PrecheckInFlightGuard {
    fn drop(&mut self) {
        if !self.completed {
            precheck_state().send_modify(|map| {
                if matches!(map.get(&self.origin), Some(PrecheckSlot::InFlight)) {
                    map.remove(&self.origin);
                }
            });
        }
    }
}

/// Outcome of claiming the single-flight pre-request compatibility slot for `origin`.
pub(crate) enum PrecheckClaim {
    Allowed,
    Refused { min: String, latest: String },
    RunProbe(PrecheckInFlightGuard),
}

enum SlotStep {
    Allowed,
    Refused { min: String, latest: String },
    RunProbe,
    Wait,
}

/// Claim or await the single-flight per-origin compatibility decision before dispatching a
/// business HTTP request.
pub(crate) async fn claim_precheck_slot(origin: &str) -> PrecheckClaim {
    let tx = precheck_state();
    loop {
        // Subscribe BEFORE inspecting the map so a concurrent completion can never be missed.
        let mut rx = tx.subscribe();
        let mut step = SlotStep::Wait;
        tx.send_if_modified(|map| match map.get(origin) {
            Some(PrecheckSlot::Allowed) => {
                step = SlotStep::Allowed;
                false
            }
            Some(PrecheckSlot::Refused { min, latest }) => {
                step = SlotStep::Refused {
                    min: min.clone(),
                    latest: latest.clone(),
                };
                false
            }
            Some(PrecheckSlot::InFlight) => {
                step = SlotStep::Wait;
                false
            }
            None => {
                if cached_report_for_origin(origin).status == VersionSkewStatus::Unsupported {
                    map.insert(origin.to_string(), PrecheckSlot::InFlight);
                    step = SlotStep::RunProbe;
                } else {
                    map.insert(origin.to_string(), PrecheckSlot::Allowed);
                    step = SlotStep::Allowed;
                }
                true
            }
        });
        match step {
            SlotStep::Allowed => return PrecheckClaim::Allowed,
            SlotStep::Refused { min, latest } => return PrecheckClaim::Refused { min, latest },
            SlotStep::RunProbe => {
                return PrecheckClaim::RunProbe(PrecheckInFlightGuard {
                    origin: origin.to_string(),
                    completed: false,
                });
            }
            SlotStep::Wait => {
                if rx.changed().await.is_err() {
                    return PrecheckClaim::Allowed;
                }
            }
        }
    }
}

fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// One server origin's cached compatibility snapshot stored inside `~/.hgy/server-versions.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServerVersionEntry {
    pub origin: String,
    pub server_version: Option<String>,
    pub hgy_latest: Option<String>,
    pub hgy_min_compatible: Option<String>,
    pub checked_at_ms: u64,
}

/// On-disk schema for `~/.hgy/server-versions.json` (`0o600`).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct ServerVersionsCacheFile {
    v: u8,
    #[serde(default)]
    origins: BTreeMap<String, ServerVersionEntry>,
}

/// Machine-readable `server` block emitted by `hgy version --json` (`docs/api-spec.md` §9).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServerVersionReport {
    pub origin: String,
    pub server_version: Option<String>,
    pub hgy_latest: Option<String>,
    pub hgy_min_compatible: Option<String>,
    pub checked_at_ms: Option<u64>,
    pub status: VersionSkewStatus,
}

impl ServerVersionReport {
    pub(crate) fn unknown(origin: &str) -> Self {
        Self {
            origin: origin.to_string(),
            server_version: None,
            hgy_latest: None,
            hgy_min_compatible: None,
            checked_at_ms: None,
            status: VersionSkewStatus::Unknown,
        }
    }

    pub(crate) fn from_entry(entry: &ServerVersionEntry) -> Self {
        let status = classify_cli_version(
            CLI_VERSION,
            entry.server_version.as_deref(),
            entry.hgy_latest.as_deref(),
            entry.hgy_min_compatible.as_deref(),
        );
        Self {
            origin: entry.origin.clone(),
            server_version: entry.server_version.clone(),
            hgy_latest: entry.hgy_latest.clone(),
            hgy_min_compatible: entry.hgy_min_compatible.clone(),
            checked_at_ms: Some(entry.checked_at_ms),
            status,
        }
    }
}

/// Validated version headers extracted from an HTTP response.
#[derive(Debug, Clone, Default)]
pub(crate) struct ExtractedVersionHeaders {
    pub(crate) server_version: Option<String>,
    pub(crate) hgy_latest: Option<String>,
    pub(crate) hgy_min_compatible: Option<String>,
}

impl ExtractedVersionHeaders {
    /// Returns `true` strictly when all three version headers are present and valid SemVer 2.0.
    pub(crate) fn is_complete(&self) -> bool {
        self.server_version.is_some()
            && self.hgy_latest.is_some()
            && self.hgy_min_compatible.is_some()
    }
}

fn parse_header_semver(headers: &HeaderMap, name: &'static str) -> Option<String> {
    let raw = headers.get(name)?.to_str().ok()?.trim();
    parse_semver(raw)?;
    Some(raw.to_string())
}

pub(crate) fn extract_version_headers(headers: &HeaderMap) -> ExtractedVersionHeaders {
    ExtractedVersionHeaders {
        server_version: parse_header_semver(headers, HEADER_SERVER_VERSION),
        hgy_latest: parse_header_semver(headers, HEADER_HGY_LATEST),
        hgy_min_compatible: parse_header_semver(headers, HEADER_HGY_MIN),
    }
}

/// The minimum and the latest `hgy` that one answer names, when the minimum is above this `hgy`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MinimumAboveThisHgy {
    pub(crate) min: String,
    pub(crate) latest: String,
}

/// `None` too when the answer lacks one of the three headers: then nothing is known.
pub(crate) fn minimum_above_this_hgy(headers: &HeaderMap) -> Option<MinimumAboveThisHgy> {
    let extracted = extract_version_headers(headers);
    let server_version = extracted.server_version?;
    let (min, latest) = (extracted.hgy_min_compatible?, extracted.hgy_latest?);
    let status = classify_cli_version(
        CLI_VERSION,
        Some(&server_version),
        Some(&latest),
        Some(&min),
    );
    (status == VersionSkewStatus::Unsupported).then_some(MinimumAboveThisHgy { min, latest })
}

fn cache_path_no_create(require_existing_hgy_home: bool) -> Option<PathBuf> {
    match crate::hooks_config::resolve_hgy_home_dir_no_create() {
        Ok(Some(hgy_home)) => {
            if require_existing_hgy_home
                && !fs::symlink_metadata(&hgy_home).is_ok_and(|m| m.file_type().is_dir())
            {
                return None;
            }
            Some(hgy_home.join("server-versions.json"))
        }
        Ok(None) => std::env::var_os("HOME")
            .filter(|h| !h.is_empty())
            .map(|home| {
                PathBuf::from(home)
                    .join(".hgy")
                    .join("server-versions.json")
            }),
        Err(_) => None,
    }
}

fn read_cache_from(path: &Path) -> ServerVersionsCacheFile {
    let Ok(meta) = fs::symlink_metadata(path) else {
        return ServerVersionsCacheFile {
            v: CACHE_SCHEMA_VERSION,
            origins: BTreeMap::new(),
        };
    };
    if meta.file_type().is_symlink() || !meta.file_type().is_file() || meta.len() > MAX_CACHE_BYTES
    {
        return ServerVersionsCacheFile {
            v: CACHE_SCHEMA_VERSION,
            origins: BTreeMap::new(),
        };
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        if meta.permissions().mode() & 0o022 != 0 {
            return ServerVersionsCacheFile {
                v: CACHE_SCHEMA_VERSION,
                origins: BTreeMap::new(),
            };
        }
    }
    let Ok(f) = fs::File::open(path) else {
        return ServerVersionsCacheFile {
            v: CACHE_SCHEMA_VERSION,
            origins: BTreeMap::new(),
        };
    };
    let mut raw = Vec::new();
    if f.take(MAX_CACHE_BYTES + 1).read_to_end(&mut raw).is_err()
        || raw.len() as u64 > MAX_CACHE_BYTES
    {
        return ServerVersionsCacheFile {
            v: CACHE_SCHEMA_VERSION,
            origins: BTreeMap::new(),
        };
    }
    serde_json::from_slice::<ServerVersionsCacheFile>(&raw)
        .ok()
        .filter(|c| c.v == CACHE_SCHEMA_VERSION)
        .unwrap_or_else(|| ServerVersionsCacheFile {
            v: CACHE_SCHEMA_VERSION,
            origins: BTreeMap::new(),
        })
}

fn upsert_cache_entry_at(path: &Path, entry: ServerVersionEntry) {
    let mut cache = read_cache_from(path);
    cache.v = CACHE_SCHEMA_VERSION;
    cache.origins.insert(entry.origin.clone(), entry);
    let mut loopback_count = cache
        .origins
        .keys()
        .filter(|k| is_loopback_origin(k))
        .count();
    while loopback_count > MAX_CACHED_LOOPBACK_ORIGINS {
        let oldest_loopback = cache
            .origins
            .iter()
            .filter(|(k, _)| is_loopback_origin(k))
            .min_by_key(|(k, v)| (v.checked_at_ms, (*k).as_str()))
            .map(|(k, _)| k.clone());
        match oldest_loopback {
            Some(k) => {
                cache.origins.remove(&k);
                loopback_count -= 1;
            }
            None => break,
        }
    }
    let mut real_count = cache
        .origins
        .keys()
        .filter(|k| !is_loopback_origin(k))
        .count();
    while real_count > MAX_CACHED_ORIGINS {
        let oldest_real = cache
            .origins
            .iter()
            .filter(|(k, _)| !is_loopback_origin(k))
            .min_by_key(|(k, v)| (v.checked_at_ms, (*k).as_str()))
            .map(|(k, _)| k.clone());
        match oldest_real {
            Some(k) => {
                cache.origins.remove(&k);
                real_count -= 1;
            }
            None => break,
        }
    }
    if let Ok(mut bytes) = serde_json::to_vec_pretty(&cache) {
        bytes.push(b'\n');
        let _ = write_atomic_private_file_no_dir_sync(path, &bytes);
    }
}

fn upsert_cache_entry(entry: ServerVersionEntry) {
    let Some(path) = cache_path_no_create(true) else {
        return;
    };
    upsert_cache_entry_at(&path, entry);
}

fn existing_parent_dir_is_private(path: &Path) -> bool {
    let Some(parent) = path.parent() else {
        return false;
    };
    // `resolve_hgy_home_dir_no_create` already refuses symlinked `HGY_HOME`; using `fs::metadata`
    // here permits symlinked `~/.hgy -> /persistent/dir` while still verifying the target is a
    // private directory owned by the caller.
    let Ok(meta) = fs::metadata(parent) else {
        return false;
    };
    if !meta.is_dir() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
        if meta.permissions().mode() & 0o022 != 0 {
            return false;
        }
        let Ok(euid) = crate::hooks_config::current_effective_uid() else {
            return false;
        };
        if meta.uid() != euid {
            return false;
        }
    }
    true
}

fn existing_cache_file_is_writable_regular(path: &Path) -> bool {
    let Ok(meta) = fs::symlink_metadata(path) else {
        return false;
    };
    if meta.file_type().is_symlink() || !meta.file_type().is_file() || meta.len() > MAX_CACHE_BYTES
    {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        if meta.permissions().mode() & 0o022 != 0 {
            return false;
        }
    }
    true
}

/// After `hgy upgrade` commits a binary replacement (or confirms `already_current` without
/// `--dry-run`), refresh `origin`'s cached entry in `server-versions.json` from the live `GET /v1`
/// headers already fetched — or drop any stale entry for `origin` when `--version` skipped
/// `GET /v1` or the response lacked complete version headers — so `hgy --version` immediately
/// reflects the new latest version instead of stale pre-upgrade cache data.
///
/// Never creates a missing `HGY_HOME` or `~/.hgy` directory, never overwrites a symlinked or
/// group/world-writable cache file, and never emits an outdated warning for the retiring binary.
/// When `only_if_origin_cached` is `true` (the `already_current` path), leaves disk untouched
/// unless `server-versions.json` already exists and holds an entry for `origin`.
pub(crate) fn refresh_or_drop_cache_after_upgrade(
    origin: &str,
    headers: Option<&ExtractedVersionHeaders>,
    only_if_origin_cached: bool,
) {
    let Some(path) = cache_path_no_create(true) else {
        return;
    };
    if !existing_parent_dir_is_private(&path) {
        return;
    }
    let file_exists = fs::symlink_metadata(&path).is_ok();
    if file_exists && !existing_cache_file_is_writable_regular(&path) {
        return;
    }
    if only_if_origin_cached {
        if !file_exists {
            return;
        }
        let cache = read_cache_from(&path);
        if !cache.origins.contains_key(origin) {
            return;
        }
    }
    if let Some(extracted) = headers
        && extracted.is_complete()
    {
        let entry = ServerVersionEntry {
            origin: origin.to_string(),
            server_version: extracted.server_version.clone(),
            hgy_latest: extracted.hgy_latest.clone(),
            hgy_min_compatible: extracted.hgy_min_compatible.clone(),
            checked_at_ms: now_unix_ms(),
        };
        upsert_cache_entry_at(&path, entry);
        return;
    }
    if file_exists {
        let mut cache = read_cache_from(&path);
        if cache.origins.remove(origin).is_some()
            && let Ok(mut bytes) = serde_json::to_vec_pretty(&cache)
        {
            bytes.push(b'\n');
            let _ = write_atomic_private_file_no_dir_sync(&path, &bytes);
        }
    }
}

/// Read the cached compatibility report for `origin` without touching the network or creating `HGY_HOME`.
pub(crate) fn cached_report_for_origin(origin: &str) -> ServerVersionReport {
    let Some(path) = cache_path_no_create(false) else {
        return ServerVersionReport::unknown(origin);
    };
    let cache = read_cache_from(&path);
    match cache.origins.get(origin) {
        Some(entry) => ServerVersionReport::from_entry(entry),
        None => ServerVersionReport::unknown(origin),
    }
}

/// Emit the once-per-process `cli_outdated` warning line when all three headers are valid SemVer
/// and this `hgy` is older than `Hgy-Latest-Version` (or `Hgy-Min-Version`).
pub(crate) fn maybe_emit_outdated_warning_once(
    origin: &str,
    server_version: Option<&str>,
    hgy_latest: Option<&str>,
    hgy_min: Option<&str>,
) {
    let status = classify_cli_version(CLI_VERSION, server_version, hgy_latest, hgy_min);
    if !matches!(
        status,
        VersionSkewStatus::Outdated | VersionSkewStatus::Unsupported
    ) {
        return;
    }
    let message = if let Some(latest) = hgy_latest
        && compare_semver(CLI_VERSION, latest) == Some(Ordering::Less)
    {
        format!("hgy {CLI_VERSION} is older than hgy {latest}, the latest for {origin}")
    } else if let Some(min) = hgy_min
        && compare_semver(CLI_VERSION, min) == Some(Ordering::Less)
    {
        format!("hgy {CLI_VERSION} is older than hgy {min}, the minimum required by {origin}")
    } else {
        return;
    };
    if OUTDATED_WARNED.swap(true, AtomicOrdering::AcqRel) {
        return;
    }
    let install_url = docs_url(INSTALL_DOCS_PATH);
    let hint =
        format!("upgrade: hgy upgrade (or {install_url}); check with hgy version --check --json");
    let plain = format!("warning: {message} ({hint})");
    emit_structured(
        StderrLevel::Warn,
        Some("cli_outdated"),
        &message,
        Some(&hint),
        &plain,
    );
}

/// Observe version headers from any non-redirect HTTP response already received by `hgy`
/// (zero extra requests): update `~/.hgy/server-versions.json` strictly when all three headers
/// are present and valid SemVer 2.0, and emit at most one `cli_outdated` warning per process when
/// behind. Partial or malformed headers never poison the cache or trigger warnings/refusals.
pub(crate) fn observe_response_headers(origin: &str, headers: &HeaderMap) {
    let extracted = extract_version_headers(headers);
    if !extracted.is_complete() {
        return;
    }
    let entry = ServerVersionEntry {
        origin: origin.to_string(),
        server_version: extracted.server_version,
        hgy_latest: extracted.hgy_latest,
        hgy_min_compatible: extracted.hgy_min_compatible,
        checked_at_ms: now_unix_ms(),
    };
    maybe_emit_outdated_warning_once(
        origin,
        entry.server_version.as_deref(),
        entry.hgy_latest.as_deref(),
        entry.hgy_min_compatible.as_deref(),
    );
    upsert_cache_entry(entry);
}

/// Parse a successful (`2xx`) live `GET /v1` response's version headers into a
/// [`ServerVersionReport`] strictly in memory without creating or updating `server-versions.json`.
pub(crate) fn report_live_probe_read_only(
    origin: &str,
    headers: &HeaderMap,
) -> ServerVersionReport {
    let extracted = extract_version_headers(headers);
    let entry = if extracted.is_complete() {
        ServerVersionEntry {
            origin: origin.to_string(),
            server_version: extracted.server_version,
            hgy_latest: extracted.hgy_latest,
            hgy_min_compatible: extracted.hgy_min_compatible,
            checked_at_ms: now_unix_ms(),
        }
    } else {
        ServerVersionEntry {
            origin: origin.to_string(),
            server_version: None,
            hgy_latest: None,
            hgy_min_compatible: None,
            checked_at_ms: now_unix_ms(),
        }
    };
    ServerVersionReport::from_entry(&entry)
}

/// Persist the result of a successful (`2xx`) explicit `GET /v1` version probe (`hgy version
/// --check` or the pre-request live recheck). If any of the three headers is missing or malformed,
/// overwrites the cached entry with `None` fields so any stale `unsupported` status clears to
/// `unknown`.
pub(crate) fn record_live_probe_success(origin: &str, headers: &HeaderMap) -> ServerVersionReport {
    let extracted = extract_version_headers(headers);
    let entry = if extracted.is_complete() {
        ServerVersionEntry {
            origin: origin.to_string(),
            server_version: extracted.server_version,
            hgy_latest: extracted.hgy_latest,
            hgy_min_compatible: extracted.hgy_min_compatible,
            checked_at_ms: now_unix_ms(),
        }
    } else {
        ServerVersionEntry {
            origin: origin.to_string(),
            server_version: None,
            hgy_latest: None,
            hgy_min_compatible: None,
            checked_at_ms: now_unix_ms(),
        }
    };
    let report = ServerVersionReport::from_entry(&entry);
    upsert_cache_entry(entry);
    report
}

/// Construct the deterministic CLI-local `CLI_OUTDATED` refusal error (exit `2`, `retryable: false`,
/// `doc_url: {DOCS_ORIGIN}/errors/cli-outdated/`).
pub(crate) fn cli_outdated_error(
    origin: &str,
    hgy_min: &str,
    hgy_latest: Option<&str>,
) -> CliError {
    let install_url = docs_url(INSTALL_DOCS_PATH);
    let target = hgy_latest.unwrap_or(hgy_min);
    let mut err = CliError::local(
        ErrorCode::CliOutdated,
        format!("hgy {CLI_VERSION} is older than hgy {hgy_min}, the minimum required by {origin}"),
    );
    err.body.hint = Some(format!(
        "upgrade hgy to {target} or later: hgy upgrade (or {install_url}); check with hgy version --check --json"
    ));
    err
}
