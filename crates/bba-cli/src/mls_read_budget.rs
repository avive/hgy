//! Device-wide dual-store space budget ledger (`<mls-state-filename>.budget`) for consuming
//! PQ-MLS group and DM reads (`docs/design/05-groups-private-communities-and-fees.md` §4.3).
//!
//! Before issuing a consuming `GET /messages` fetch, readers reserve room for the fetched page
//! across both local irreplaceable stores:
//! - Kept set (`pending_undecrypted`): 256 messages and 8 MiB per group, 24 MiB device-wide.
//! - Muted store (`inbox-filtered-recovery.enc`): 32 messages and 2 MiB per source, 256 messages
//!   and 12 MiB device-wide.
//!
//! Locking discipline:
//! - Callers ALWAYS acquire the group / MLS state lock BEFORE acquiring `.budget.lock`, never the
//!   reverse, and NEVER hold `.budget.lock` across any HTTP request.
//! - Group / state files are the source of truth: dead-PID or expired-lease (`10 min`)
//!   reservations are dropped by the next reader after recounting from the files, and a missing or
//!   unreadable ledger is rebuilt cleanly from the files.

use crate::client::CliError;
use crate::inbox_recovery::{
    MAX_INBOX_RECOVERY_IRREPLACEABLE_BYTES, MAX_INBOX_RECOVERY_IRREPLACEABLE_ITEMS,
    MAX_INBOX_RECOVERY_TIER1_BYTES_PER_SOURCE, MAX_INBOX_RECOVERY_TIER1_ITEMS_PER_SOURCE,
};
use crate::mls_state::{
    LocalMlsStateV2, MAX_PENDING_UNDECRYPTED_PER_CHANNEL,
    MAX_PENDING_UNDECRYPTED_PER_CHANNEL_BYTES, MAX_PENDING_UNDECRYPTED_TOTAL_BYTES,
    PersistedPendingUndecryptedMessage, SERVER_MAX_MESSAGES_PAGE_BYTES, TOPIC_READ_RESERVED_BYTES,
    TOPIC_READ_RESERVED_SLOTS, WORST_CASE_PENDING_MSG_JSON_BYTES,
};
use crate::private_file::{replace, temp_path, write_new};
#[cfg(unix)]
use crate::secret_file::apply_safe_secret_open_flags;
use bba_crypto::random_bytes;
use bba_proto::ErrorCode;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsString;
use std::fs::{File, OpenOptions};
use std::io::Read as _;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

/// Current on-disk schema version for `<mls-state-filename>.budget`.
pub const BUDGET_LEDGER_SCHEMA_VERSION: u16 = 1;
/// Reservation lease duration (10 minutes) before another reader may drop a stalled reservation.
pub const BUDGET_LEASE_MS: u64 = 10 * 60 * 1_000;
/// Bounded wait acquiring `<mls-state-filename>.budget.lock`.
pub const BUDGET_LOCK_TIMEOUT: Duration = Duration::from_secs(10);
/// Hard ceiling when reading `<mls-state-filename>.budget` (4 MiB).
const MAX_BUDGET_LEDGER_BYTES: u64 = 4 * 1024 * 1024;

/// Per-group actual held usage across the kept set and the muted store.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct GroupStoreUsage {
    pub kept_msgs: usize,
    pub kept_bytes: usize,
    pub muted_msgs: usize,
    pub muted_bytes: usize,
}

/// Device-wide actual held usage snapshot recounted from local MLS and recovery files.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DeviceStoreUsageSnapshot {
    pub groups: BTreeMap<String, GroupStoreUsage>,
    /// Non-group irreplaceable muted items held in `inbox-filtered-recovery.enc` (e.g., DM
    /// requests or inbox alerts) that share the 256-item / 12 MiB device-wide muted store ceiling.
    pub other_muted_msgs: usize,
    pub other_muted_bytes: usize,
}

/// Active space reservation held by one reader process while a consuming fetch is in flight.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BudgetReservationRecord {
    pub id: String,
    pub group_id: String,
    pub pid: u32,
    pub created_at_ms: u64,
    pub expires_at_ms: u64,
    pub kept_msgs: usize,
    pub kept_bytes: usize,
    pub muted_msgs: usize,
    pub muted_bytes: usize,
}

/// Persisted JSON ledger stored at `<mls-state-filename>.budget`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BudgetLedgerV1 {
    pub version: u16,
    #[serde(default)]
    pub groups: BTreeMap<String, GroupStoreUsage>,
    #[serde(default)]
    pub other_muted_msgs: usize,
    #[serde(default)]
    pub other_muted_bytes: usize,
    #[serde(default)]
    pub reservations: Vec<BudgetReservationRecord>,
}

impl Default for BudgetLedgerV1 {
    fn default() -> Self {
        Self {
            version: BUDGET_LEDGER_SCHEMA_VERSION,
            groups: BTreeMap::new(),
            other_muted_msgs: 0,
            other_muted_bytes: 0,
            reservations: Vec::new(),
        }
    }
}

/// Parameters for reserving page space for one group before a consuming `GET /messages` call.
#[derive(Debug, Clone, Copy)]
pub struct BudgetReserveRequest<'a> {
    pub group_id: &'a str,
    pub requested_limit: usize,
    pub topic_filtered: bool,
    pub reserve_muted: bool,
    pub now_ms: u64,
    /// Caller PID recorded on the reservation (defaults to `std::process::id()`).
    pub pid: u32,
    /// Lease duration in milliseconds (defaults to [`BUDGET_LEASE_MS`]).
    pub lease_ms: u64,
}

impl<'a> BudgetReserveRequest<'a> {
    #[must_use]
    pub fn new(
        group_id: &'a str,
        requested_limit: usize,
        topic_filtered: bool,
        reserve_muted: bool,
        now_ms: u64,
    ) -> Self {
        Self {
            group_id,
            requested_limit,
            topic_filtered,
            reserve_muted,
            now_ms,
            pid: std::process::id(),
            lease_ms: BUDGET_LEASE_MS,
        }
    }
}

/// Active reservation handle returned by [`reserve_group_read_budget`], settled after step 4.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BudgetReservationHandle {
    pub id: String,
    pub group_id: String,
    pub allowed_msgs: usize,
    pub kept_reserved_msgs: usize,
    pub kept_reserved_bytes: usize,
    pub muted_reserved_msgs: usize,
    pub muted_reserved_bytes: usize,
    pub rebuilt_ledger: bool,
    pub dropped_stale_reservations: usize,
}

/// Outcome of pre-fetch dual-store budget reservation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BudgetReserveOutcome {
    Reserved(BudgetReservationHandle),
    NoSpace {
        reason: &'static str,
        kept_avail_slots: usize,
        kept_avail_bytes: usize,
        muted_avail_slots: usize,
        muted_avail_bytes: usize,
        rebuilt_ledger: bool,
        dropped_stale_reservations: usize,
    },
}

/// Path to `<mls-state-filename>.budget`.
#[must_use]
pub fn budget_ledger_path(mls_state_path: &Path) -> PathBuf {
    let mut os: OsString = mls_state_path.as_os_str().to_os_string();
    os.push(".budget");
    PathBuf::from(os)
}

/// Path to `<mls-state-filename>.budget.lock`.
#[must_use]
pub fn budget_lock_path(mls_state_path: &Path) -> PathBuf {
    let mut os: OsString = mls_state_path.as_os_str().to_os_string();
    os.push(".budget.lock");
    PathBuf::from(os)
}

/// Effective byte footprint of one kept-set entry (wire envelope + optional decrypted plaintext).
#[must_use]
pub fn pending_entry_kept_bytes(entry: &PersistedPendingUndecryptedMessage) -> usize {
    entry.wire_dto_json.len().saturating_add(
        entry
            .decrypted_plaintext
            .as_ref()
            .map_or(0, std::vec::Vec::len),
    )
}

/// Recount live per-group kept-set usage from `LocalMlsStateV2::pending_undecrypted_messages`.
#[must_use]
pub fn recount_kept_usage_from_state(
    state: &LocalMlsStateV2,
    now_ms: u64,
) -> BTreeMap<String, (usize, usize)> {
    let mut by_group: BTreeMap<String, (usize, usize)> = BTreeMap::new();
    for (chn_id, list) in &state.pending_undecrypted_messages {
        let mut msgs = 0usize;
        let mut bytes = 0usize;
        for entry in list {
            if entry.retain_until_ms <= now_ms {
                continue;
            }
            if !state.is_irreplaceable_pending(entry) && entry.decrypted_plaintext.is_none() {
                continue;
            }
            msgs = msgs.saturating_add(1);
            bytes = bytes.saturating_add(pending_entry_kept_bytes(entry));
        }
        if msgs > 0 || bytes > 0 {
            by_group.insert(chn_id.clone(), (msgs, bytes));
        }
    }
    by_group
}

/// Combine recounted kept-set usage and muted-store usage into one [`DeviceStoreUsageSnapshot`].
#[must_use]
pub fn build_device_usage_snapshot(
    kept_by_group: &BTreeMap<String, (usize, usize)>,
    muted_by_group: &BTreeMap<String, (usize, usize)>,
    other_muted_msgs: usize,
    other_muted_bytes: usize,
) -> DeviceStoreUsageSnapshot {
    let mut groups: BTreeMap<String, GroupStoreUsage> = BTreeMap::new();
    for (g, &(km, kb)) in kept_by_group {
        let e = groups.entry(g.clone()).or_default();
        e.kept_msgs = km;
        e.kept_bytes = kb;
    }
    for (g, &(mm, mb)) in muted_by_group {
        let e = groups.entry(g.clone()).or_default();
        e.muted_msgs = mm;
        e.muted_bytes = mb;
    }
    DeviceStoreUsageSnapshot {
        groups,
        other_muted_msgs,
        other_muted_bytes,
    }
}

struct BudgetLock {
    _file: File,
}

fn ensure_parent_dir(parent: &Path) -> Result<(), CliError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt as _;
        if !parent.exists() {
            std::fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(parent)
                .map_err(|e| {
                    CliError::local(
                        ErrorCode::InternalError,
                        format!("create budget dir {}: {e}", parent.display()),
                    )
                })?;
        }
    }
    #[cfg(not(unix))]
    std::fs::create_dir_all(parent).map_err(|e| {
        CliError::local(
            ErrorCode::InternalError,
            format!("create budget dir {}: {e}", parent.display()),
        )
    })?;
    Ok(())
}

fn acquire_budget_lock(lock_path: &Path) -> Result<BudgetLock, CliError> {
    let parent = lock_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    ensure_parent_dir(parent)?;
    match std::fs::symlink_metadata(lock_path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(CliError::local(
                    ErrorCode::InvalidInput,
                    format!("refusing symlink budget lock {}", lock_path.display()),
                ));
            }
            if !meta.file_type().is_file() {
                return Err(CliError::local(
                    ErrorCode::InvalidInput,
                    format!("budget lock {} must be a regular file", lock_path.display()),
                ));
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => {
            return Err(CliError::local(
                ErrorCode::InternalError,
                format!("stat budget lock {}: {e}", lock_path.display()),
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
    let file = opts.open(lock_path).map_err(|e| {
        CliError::local(
            ErrorCode::InternalError,
            format!("open budget lock {}: {e}", lock_path.display()),
        )
    })?;
    let meta = file.metadata().map_err(|e| {
        CliError::local(
            ErrorCode::InternalError,
            format!("fstat budget lock {}: {e}", lock_path.display()),
        )
    })?;
    if !meta.file_type().is_file() {
        return Err(CliError::local(
            ErrorCode::InvalidInput,
            format!("budget lock {} must be a regular file", lock_path.display()),
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = meta.permissions().mode() & 0o777;
        if mode & 0o177 != 0 {
            return Err(CliError::local(
                ErrorCode::InvalidInput,
                format!(
                    "refusing insecure budget lock {} (mode {:04o}; expected 0600)",
                    lock_path.display(),
                    mode
                ),
            ));
        }
    }
    let deadline = Instant::now() + BUDGET_LOCK_TIMEOUT;
    loop {
        match file.try_lock() {
            Ok(()) => return Ok(BudgetLock { _file: file }),
            Err(std::fs::TryLockError::WouldBlock) => {
                if Instant::now() >= deadline {
                    return Err(CliError::local(
                        ErrorCode::Conflict,
                        format!(
                            "timed out after {}s waiting for budget lock {}",
                            BUDGET_LOCK_TIMEOUT.as_secs(),
                            lock_path.display()
                        ),
                    ));
                }
                std::thread::park_timeout(Duration::from_millis(5));
            }
            Err(std::fs::TryLockError::Error(e)) => {
                return Err(CliError::local(
                    ErrorCode::InternalError,
                    format!("lock budget file {}: {e}", lock_path.display()),
                ));
            }
        }
    }
}

/// Probe whether `pid` is still alive on this host without using `unsafe` FFI.
#[must_use]
pub fn is_pid_alive(pid: u32) -> bool {
    if pid == 0 {
        return false;
    }
    if pid == std::process::id() {
        return true;
    }
    #[cfg(target_os = "linux")]
    {
        return Path::new(&format!("/proc/{pid}")).exists();
    }
    #[cfg(all(unix, not(target_os = "linux")))]
    {
        std::process::Command::new("/bin/kill")
            .args(["-0", &pid.to_string()])
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .is_ok_and(|st| st.success())
    }
    #[cfg(not(unix))]
    {
        let _ = pid;
        true
    }
}

/// Verify that the MLS state parent directory is writable (via create + fsync + unlink of a
/// sibling `0o600` probe file).
///
/// Returns `Ok(true)` when writable and `Err` on permission/symlink/I/O failures.
pub fn probe_budget_dir_writable_and_space(
    mls_state_path: &Path,
    _required_bytes: usize,
) -> Result<bool, CliError> {
    let parent = mls_state_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    ensure_parent_dir(parent)?;
    temp_path(parent, ".bba-budget-probe-")
        .and_then(|probe| {
            write_new(&probe, b"ok")?;
            let _ = std::fs::remove_file(&probe);
            Ok(())
        })
        .map_err(|e| {
            CliError::local(
                ErrorCode::InternalError,
                format!(
                    "local MLS directory {} is not writable: {e}",
                    parent.display()
                ),
            )
        })?;
    Ok(true)
}

fn load_ledger_locked(ledger_path: &Path, _lock: &BudgetLock) -> Option<BudgetLedgerV1> {
    let meta = std::fs::symlink_metadata(ledger_path).ok()?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return None;
    }
    if meta.len() > MAX_BUDGET_LEDGER_BYTES {
        return None;
    }
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    apply_safe_secret_open_flags(&mut opts);
    let mut file = opts.open(ledger_path).ok()?;
    let fmeta = file.metadata().ok()?;
    if !fmeta.file_type().is_file() || fmeta.len() > MAX_BUDGET_LEDGER_BYTES {
        return None;
    }
    let mut buf = Vec::with_capacity(usize::try_from(fmeta.len()).unwrap_or(0));
    file.read_to_end(&mut buf).ok()?;
    let parsed: BudgetLedgerV1 = serde_json::from_slice(&buf).ok()?;
    (parsed.version == BUDGET_LEDGER_SCHEMA_VERSION).then_some(parsed)
}

fn save_ledger_locked(
    ledger_path: &Path,
    ledger: &BudgetLedgerV1,
    _lock: &BudgetLock,
) -> Result<(), CliError> {
    let parent = ledger_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    ensure_parent_dir(parent)?;
    if let Ok(meta) = std::fs::symlink_metadata(ledger_path)
        && meta.file_type().is_symlink()
    {
        return Err(CliError::local(
            ErrorCode::InvalidInput,
            format!("refusing symlink budget ledger {}", ledger_path.display()),
        ));
    }
    let encoded = serde_json::to_vec(ledger).map_err(|e| {
        CliError::local(
            ErrorCode::InternalError,
            format!("serialize budget ledger: {e}"),
        )
    })?;
    replace(ledger_path, ".bba-budget-", &encoded)
        .map_err(|e| CliError::local(ErrorCode::InternalError, format!("save budget ledger: {e}")))
}

fn new_reservation_id(pid: u32, now_ms: u64) -> Result<String, CliError> {
    let rnd = random_bytes::<8>()
        .map_err(|e| CliError::local(ErrorCode::InternalError, e.to_string()))?;
    let mut hex = String::with_capacity(16);
    for b in rnd {
        use std::fmt::Write as _;
        let _ = write!(&mut hex, "{b:02x}");
    }
    Ok(format!("res-{pid}-{now_ms}-{hex}"))
}

fn apply_snapshot_to_ledger(ledger: &mut BudgetLedgerV1, snapshot: &DeviceStoreUsageSnapshot) {
    ledger.groups = snapshot.groups.clone();
    ledger.other_muted_msgs = snapshot.other_muted_msgs;
    ledger.other_muted_bytes = snapshot.other_muted_bytes;
}

fn prune_stale_reservations(
    ledger: &mut BudgetLedgerV1,
    now_ms: u64,
    pid_alive: &impl Fn(u32) -> bool,
) -> (usize, BTreeSet<String>) {
    let mut dropped = 0usize;
    let mut dropped_groups = BTreeSet::new();
    ledger.reservations.retain(|r| {
        let stale = r.expires_at_ms <= now_ms || !pid_alive(r.pid);
        if stale {
            dropped += 1;
            dropped_groups.insert(r.group_id.clone());
            false
        } else {
            true
        }
    });
    (dropped, dropped_groups)
}

/// Reserve device-wide dual-store space for one consuming group/DM read before any HTTP fetch.
///
/// Callers MUST hold the group / MLS state lock while calling this function; `.budget.lock` is
/// acquired briefly inside and released before returning.
pub fn reserve_group_read_budget(
    mls_state_path: &Path,
    req: &BudgetReserveRequest<'_>,
    snapshot: &DeviceStoreUsageSnapshot,
) -> Result<BudgetReserveOutcome, CliError> {
    reserve_group_read_budget_with_liveness(mls_state_path, req, snapshot, &is_pid_alive)
}

/// Deterministic test hook allowing callers to inject custom PID liveness probes.
pub fn reserve_group_read_budget_with_liveness(
    mls_state_path: &Path,
    req: &BudgetReserveRequest<'_>,
    snapshot: &DeviceStoreUsageSnapshot,
    pid_alive: &impl Fn(u32) -> bool,
) -> Result<BudgetReserveOutcome, CliError> {
    let ledger_path = budget_ledger_path(mls_state_path);
    let lock_path = budget_lock_path(mls_state_path);
    let lock = acquire_budget_lock(&lock_path)?;

    let (mut ledger, rebuilt_ledger) = match load_ledger_locked(&ledger_path, &lock) {
        Some(existing) => (existing, false),
        None => {
            let mut fresh = BudgetLedgerV1::default();
            apply_snapshot_to_ledger(&mut fresh, snapshot);
            (fresh, true)
        }
    };

    let (dropped_stale_reservations, dropped_groups) =
        prune_stale_reservations(&mut ledger, req.now_ms, pid_alive);
    if !rebuilt_ledger {
        // Refresh usage for any group whose stale reservation was dropped AND for the group this
        // reader holds the state lock for, plus device-level `other_muted_*` counts.
        ledger.other_muted_msgs = snapshot.other_muted_msgs;
        ledger.other_muted_bytes = snapshot.other_muted_bytes;
        for g in dropped_groups
            .iter()
            .map(String::as_str)
            .chain(std::iter::once(req.group_id))
        {
            if let Some(usage) = snapshot.groups.get(g) {
                ledger.groups.insert(g.to_string(), *usage);
            } else {
                ledger.groups.remove(g);
            }
        }
        // Also merge any groups present in the live recount that have no active reservation from
        // another process so the ledger stays synchronized with single-file MLS state.
        let active_reserved_groups: BTreeSet<&str> = ledger
            .reservations
            .iter()
            .map(|r| r.group_id.as_str())
            .collect();
        for (g, usage) in &snapshot.groups {
            if !active_reserved_groups.contains(g.as_str()) {
                ledger.groups.insert(g.clone(), *usage);
            }
        }
        ledger.groups.retain(|g, _| {
            snapshot.groups.contains_key(g) || active_reserved_groups.contains(g.as_str())
        });
    }

    // Sum held + reserved across the device and for `req.group_id`.
    let group_held = ledger.groups.get(req.group_id).copied().unwrap_or_default();
    let held_kept_device_bytes: usize = ledger
        .groups
        .values()
        .map(|u| u.kept_bytes)
        .fold(0usize, usize::saturating_add);
    let held_muted_device_msgs: usize = ledger
        .groups
        .values()
        .map(|u| u.muted_msgs)
        .fold(ledger.other_muted_msgs, usize::saturating_add);
    let held_muted_device_bytes: usize = ledger
        .groups
        .values()
        .map(|u| u.muted_bytes)
        .fold(ledger.other_muted_bytes, usize::saturating_add);

    let mut res_kept_group_msgs = 0usize;
    let mut res_kept_group_bytes = 0usize;
    let mut res_kept_device_bytes = 0usize;
    let mut res_muted_group_msgs = 0usize;
    let mut res_muted_group_bytes = 0usize;
    let mut res_muted_device_msgs = 0usize;
    let mut res_muted_device_bytes = 0usize;
    for r in &ledger.reservations {
        res_kept_device_bytes = res_kept_device_bytes.saturating_add(r.kept_bytes);
        res_muted_device_msgs = res_muted_device_msgs.saturating_add(r.muted_msgs);
        res_muted_device_bytes = res_muted_device_bytes.saturating_add(r.muted_bytes);
        if r.group_id == req.group_id {
            res_kept_group_msgs = res_kept_group_msgs.saturating_add(r.kept_msgs);
            res_kept_group_bytes = res_kept_group_bytes.saturating_add(r.kept_bytes);
            res_muted_group_msgs = res_muted_group_msgs.saturating_add(r.muted_msgs);
            res_muted_group_bytes = res_muted_group_bytes.saturating_add(r.muted_bytes);
        }
    }

    let raw_kept_avail_slots = MAX_PENDING_UNDECRYPTED_PER_CHANNEL
        .saturating_sub(group_held.kept_msgs.saturating_add(res_kept_group_msgs));
    let raw_kept_avail_group_bytes = MAX_PENDING_UNDECRYPTED_PER_CHANNEL_BYTES
        .saturating_sub(group_held.kept_bytes.saturating_add(res_kept_group_bytes));
    let raw_kept_avail_device_bytes = MAX_PENDING_UNDECRYPTED_TOTAL_BYTES
        .saturating_sub(held_kept_device_bytes.saturating_add(res_kept_device_bytes));
    let raw_kept_avail_bytes = raw_kept_avail_group_bytes.min(raw_kept_avail_device_bytes);

    let kept_avail_slots = if req.topic_filtered {
        raw_kept_avail_slots.saturating_sub(TOPIC_READ_RESERVED_SLOTS)
    } else {
        raw_kept_avail_slots
    };
    let kept_avail_bytes = if req.topic_filtered {
        raw_kept_avail_bytes.saturating_sub(TOPIC_READ_RESERVED_BYTES)
    } else {
        raw_kept_avail_bytes
    };

    let muted_avail_group_slots = MAX_INBOX_RECOVERY_TIER1_ITEMS_PER_SOURCE
        .saturating_sub(group_held.muted_msgs.saturating_add(res_muted_group_msgs));
    let muted_avail_group_bytes = MAX_INBOX_RECOVERY_TIER1_BYTES_PER_SOURCE
        .saturating_sub(group_held.muted_bytes.saturating_add(res_muted_group_bytes));
    let muted_avail_device_slots = MAX_INBOX_RECOVERY_IRREPLACEABLE_ITEMS
        .saturating_sub(held_muted_device_msgs.saturating_add(res_muted_device_msgs));
    let muted_avail_device_bytes = MAX_INBOX_RECOVERY_IRREPLACEABLE_BYTES
        .saturating_sub(held_muted_device_bytes.saturating_add(res_muted_device_bytes));
    let muted_avail_slots = muted_avail_group_slots.min(muted_avail_device_slots);
    let muted_avail_bytes = muted_avail_group_bytes.min(muted_avail_device_bytes);

    let max_msgs_kept = if kept_avail_bytes >= SERVER_MAX_MESSAGES_PAGE_BYTES {
        kept_avail_slots
    } else {
        kept_avail_slots.min(kept_avail_bytes / WORST_CASE_PENDING_MSG_JSON_BYTES)
    };
    let max_msgs_muted = if !req.reserve_muted {
        usize::MAX
    } else if muted_avail_bytes >= SERVER_MAX_MESSAGES_PAGE_BYTES {
        muted_avail_slots
    } else {
        muted_avail_slots.min(muted_avail_bytes / WORST_CASE_PENDING_MSG_JSON_BYTES)
    };

    let allowed_msgs = req.requested_limit.min(max_msgs_kept).min(max_msgs_muted);
    if allowed_msgs == 0 {
        if rebuilt_ledger || dropped_stale_reservations > 0 {
            let _ = save_ledger_locked(&ledger_path, &ledger, &lock);
        }
        let reason = if max_msgs_kept == 0 {
            "kept_store_full"
        } else {
            "muted_store_full"
        };
        return Ok(BudgetReserveOutcome::NoSpace {
            reason,
            kept_avail_slots,
            kept_avail_bytes,
            muted_avail_slots,
            muted_avail_bytes,
            rebuilt_ledger,
            dropped_stale_reservations,
        });
    }

    let kept_reserved_bytes = allowed_msgs
        .saturating_mul(WORST_CASE_PENDING_MSG_JSON_BYTES)
        .min(SERVER_MAX_MESSAGES_PAGE_BYTES)
        .min(kept_avail_bytes);
    let (muted_reserved_msgs, muted_reserved_bytes) = if req.reserve_muted {
        let bytes = allowed_msgs
            .saturating_mul(WORST_CASE_PENDING_MSG_JSON_BYTES)
            .min(SERVER_MAX_MESSAGES_PAGE_BYTES)
            .min(muted_avail_bytes);
        (allowed_msgs, bytes)
    } else {
        (0, 0)
    };

    let total_disk_needed = kept_reserved_bytes.saturating_add(muted_reserved_bytes);
    if !probe_budget_dir_writable_and_space(mls_state_path, total_disk_needed)? {
        if rebuilt_ledger || dropped_stale_reservations > 0 {
            let _ = save_ledger_locked(&ledger_path, &ledger, &lock);
        }
        return Ok(BudgetReserveOutcome::NoSpace {
            reason: "disk_full",
            kept_avail_slots,
            kept_avail_bytes,
            muted_avail_slots,
            muted_avail_bytes,
            rebuilt_ledger,
            dropped_stale_reservations,
        });
    }

    let res_id = new_reservation_id(req.pid, req.now_ms)?;
    ledger.reservations.push(BudgetReservationRecord {
        id: res_id.clone(),
        group_id: req.group_id.to_string(),
        pid: req.pid,
        created_at_ms: req.now_ms,
        expires_at_ms: req.now_ms.saturating_add(req.lease_ms),
        kept_msgs: allowed_msgs,
        kept_bytes: kept_reserved_bytes,
        muted_msgs: muted_reserved_msgs,
        muted_bytes: muted_reserved_bytes,
    });
    save_ledger_locked(&ledger_path, &ledger, &lock)?;

    Ok(BudgetReserveOutcome::Reserved(BudgetReservationHandle {
        id: res_id,
        group_id: req.group_id.to_string(),
        allowed_msgs,
        kept_reserved_msgs: allowed_msgs,
        kept_reserved_bytes,
        muted_reserved_msgs,
        muted_reserved_bytes,
        rebuilt_ledger,
        dropped_stale_reservations,
    }))
}

/// Settle a reservation after step 4 (or on early error/failed-write exit), updating the ledger's
/// held counts for the finished group and removing the reservation record.
pub fn settle_group_read_budget(
    mls_state_path: &Path,
    handle: &BudgetReservationHandle,
    snapshot: &DeviceStoreUsageSnapshot,
    now_ms: u64,
) -> Result<(), CliError> {
    let ledger_path = budget_ledger_path(mls_state_path);
    let lock_path = budget_lock_path(mls_state_path);
    let lock = acquire_budget_lock(&lock_path)?;

    let mut ledger = match load_ledger_locked(&ledger_path, &lock) {
        Some(existing) => existing,
        None => {
            let mut fresh = BudgetLedgerV1::default();
            apply_snapshot_to_ledger(&mut fresh, snapshot);
            fresh
        }
    };
    ledger.reservations.retain(|r| r.id != handle.id);
    let _ = prune_stale_reservations(&mut ledger, now_ms, &is_pid_alive);
    ledger.other_muted_msgs = snapshot.other_muted_msgs;
    ledger.other_muted_bytes = snapshot.other_muted_bytes;
    if let Some(usage) = snapshot.groups.get(&handle.group_id) {
        ledger.groups.insert(handle.group_id.clone(), *usage);
    } else {
        ledger.groups.remove(&handle.group_id);
    }
    let active_reserved_groups: BTreeSet<&str> = ledger
        .reservations
        .iter()
        .map(|r| r.group_id.as_str())
        .collect();
    for (g, usage) in &snapshot.groups {
        if !active_reserved_groups.contains(g.as_str()) {
            ledger.groups.insert(g.clone(), *usage);
        }
    }
    ledger.groups.retain(|g, _| {
        snapshot.groups.contains_key(g) || active_reserved_groups.contains(g.as_str())
    });

    save_ledger_locked(&ledger_path, &ledger, &lock)
}

/// Read the current `<mls-state-filename>.budget` ledger if present (primarily for diagnostics and
/// tests).
pub fn read_budget_ledger_for_inspection(mls_state_path: &Path) -> Option<BudgetLedgerV1> {
    let ledger_path = budget_ledger_path(mls_state_path);
    let lock_path = budget_lock_path(mls_state_path);
    let lock = acquire_budget_lock(&lock_path).ok()?;
    load_ledger_locked(&ledger_path, &lock)
}

/// Remove `<mls-state-filename>.budget`, `.budget.lock`, and any sibling `.bba-budget-*.tmp`
/// files during `hgy account delete --wipe-local` or device-recovery cleanup.
pub fn wipe_budget_ledger_files(mls_state_path: &Path) {
    let _ = std::fs::remove_file(budget_ledger_path(mls_state_path));
    let _ = std::fs::remove_file(budget_lock_path(mls_state_path));
    if let Some(parent) = mls_state_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        && let Ok(entries) = std::fs::read_dir(parent)
    {
        for entry in entries.flatten() {
            if let Some(name) = entry.file_name().to_str()
                && name.starts_with(".bba-budget-")
                && name.ends_with(".tmp")
            {
                let _ = std::fs::remove_file(entry.path());
            }
        }
    }
}
