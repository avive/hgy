//! Lock-independent encrypted spool for burned-on-read `hgy watch` MLS deliveries plus the
//! pre-advance materializer that protects both staged `hgy inbox` and staged `hgy watch` burned
//! MLS rows before any OpenMLS ratchet or epoch advancement retires their decryption keys.
//!
//! Lock ordering invariant (deadlock-free, matching `<mls-state>.budget.lock`):
//! - `hgy watch` acquires ONLY `<mls-state>.burned-watch.lock` briefly while `.bba-mls-state.lock`
//!   may be held by another `hgy` process, never waiting on `.bba-mls-state.lock`.
//! - `MlsGroupStore::persist_dirty_groups_and_state` and `MlsSession` ALWAYS already hold
//!   `.bba-mls-state.lock` BEFORE acquiring `<mls-state>.burned-watch.lock`, never the reverse.

use super::caches::{
    BURNED_INBOX_FILTERED_SIGNING_DOMAIN, BURNED_INBOX_SIGNING_DOMAIN, BURNED_WATCH_SIGNING_DOMAIN,
    is_burned_inbox_pending_entry, is_burned_watch_pending_entry, is_staged_burned_pending_entry,
};
use super::group_store::canonical_group_id;
use super::io::{apply_safe_secret_open_flags, ensure_private_parent_dir, sync_parent_dir};
use super::types::{
    LocalMlsStateV2, MAX_PENDING_UNDECRYPTED_PER_CHANNEL,
    MAX_PENDING_UNDECRYPTED_PER_CHANNEL_BYTES, MAX_PENDING_UNDECRYPTED_TOTAL_BYTES, MlsStateError,
    PersistedPendingUndecryptedMessage,
};
use crate::hooks_state::normalize_origin_key;
use bba_crypto::{
    InboxRecoveryKeyCache, MlsAgentClient, PersistedMlsGroupSnapshot, SealedKeystore,
    inspect_private_application_message_header, is_scheduled_dm_exporter_wire,
    open_watch_dlq_copy_cached, random_bytes, seal_watch_dlq_copy_cached,
};
use bba_proto::{
    EncryptedGroupMessageViewDto, ErrorCode, IdKind, SealedInboxItemDto, WIRE_PROTOCOL_VERSION_V2,
    b64_decode, format_typed_id, parse_typed_id,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::fs::{File, OpenOptions};
use std::io::{Read as _, Write as _};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};
use zeroize::Zeroizing;

const BURNED_WATCH_SPOOL_SCHEMA_VERSION: u16 = 1;
/// Maximum live entries (watch deliveries + suppressed watch deliveries combined) retained in
/// `<mls-state>.burned-watch.enc`, matching the 4,096-entry dead-letter queue ceiling so a watch
/// backlog can never outgrow its MLS-advancement protection.
pub const MAX_BURNED_WATCH_SPOOL_ENTRIES: usize = 4096;
/// Maximum unencrypted JSON payload bytes across all live entries in `<mls-state>.burned-watch.enc`
/// (12 MiB, providing headroom above the 10 MiB dead-letter queue cap).
pub const MAX_BURNED_WATCH_SPOOL_PLAIN_BYTES: usize = 12 * 1024 * 1024;
/// Maximum on-disk sealed container bytes for `<mls-state>.burned-watch.enc` (accounting for
/// base64 + JSON envelope overhead on top of `MAX_BURNED_WATCH_SPOOL_PLAIN_BYTES`).
pub const MAX_BURNED_WATCH_SPOOL_FILE_BYTES: u64 = 20 * 1024 * 1024;
const BURNED_WATCH_SPOOL_LOCK_TIMEOUT: Duration = Duration::from_secs(5);
const KEPT_GROUP_MSG_ID_KEY: &str = "group_msg_id";
const KEPT_SERVER_RETAIN_UNTIL_MS_KEY: &str = "hgy_server_retain_until_ms";

#[cfg(feature = "test-doubles")]
fn configured_spool_caps() -> (usize, usize, u64) {
    let max_entries = std::env::var("HGY_TEST_BURNED_SPOOL_MAX_ENTRIES")
        .ok()
        .and_then(|v| v.parse::<usize>().ok())
        .filter(|&n| n > 0)
        .unwrap_or(MAX_BURNED_WATCH_SPOOL_ENTRIES);
    let max_plain_bytes = std::env::var("HGY_TEST_BURNED_SPOOL_MAX_PLAIN_BYTES")
        .ok()
        .and_then(|v| v.parse::<usize>().ok())
        .filter(|&n| n > 0)
        .unwrap_or(MAX_BURNED_WATCH_SPOOL_PLAIN_BYTES);
    (
        max_entries,
        max_plain_bytes,
        MAX_BURNED_WATCH_SPOOL_FILE_BYTES,
    )
}

#[cfg(not(feature = "test-doubles"))]
const fn configured_spool_caps() -> (usize, usize, u64) {
    (
        MAX_BURNED_WATCH_SPOOL_ENTRIES,
        MAX_BURNED_WATCH_SPOOL_PLAIN_BYTES,
        MAX_BURNED_WATCH_SPOOL_FILE_BYTES,
    )
}

/// One encrypted-wire burned-on-read MLS inbox item spooled by `hgy watch` when it could not
/// acquire `.bba-mls-state.lock` (or could not locally seal plaintext) so the next MLS state
/// advancement decrypts and seals its payload inside `mls-state.enc` before retiring its key.
#[derive(Clone, Serialize, Deserialize)]
pub struct BurnedWatchSpoolEntry {
    pub channel_id: String,
    pub event_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub group_msg_id: Option<String>,
    pub retain_until_ms: u64,
    /// Original receipt-anchored server-clock cutoff (`received_server_now + slack + 15 min`, or
    /// `item.expires_at_ms + 15 min` for burn-on-read envelopes) carried through spool storage and
    /// absorption so filtered/watch retained rows enforce server deadlines independently of local
    /// clock steps.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub server_retain_until_ms: Option<u64>,
    pub item: SealedInboxItemDto,
}

#[derive(Clone, Serialize, Deserialize)]
struct BurnedWatchSpoolV1 {
    schema_version: u16,
    agent_id: String,
    device_id: String,
    trusted_origin: String,
    entries: Vec<BurnedWatchSpoolEntry>,
    /// Burned-on-read MLS envelopes suppressed by `hgy watch` mute/filter rules. Absorbed into
    /// `BURNED_INBOX_FILTERED_SIGNING_DOMAIN` on MLS advancement so `hgy inbox --include-filtered`
    /// still recovers their decrypted text within 15 minutes while default reads stay quiet.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    filtered_entries: Vec<BurnedWatchSpoolEntry>,
}

/// Summary of entries absorbed from `<mls-state>.burned-watch.enc` into `LocalMlsStateV2` so
/// `MlsGroupStore::persist_dirty_groups_and_state` cleans up the spool strictly AFTER
/// `mls-state.enc` commits on disk, and refuses advancing any group whose current epoch still has
/// an unabsorbed live entry blocked by the per-channel or global kept-set ceiling.
#[derive(Debug, Default, Clone)]
pub(crate) struct AbsorbedBurnedWatchSpool {
    pub watch_event_ids: HashSet<String>,
    pub filtered_event_ids: HashSet<String>,
    pub saw_expired: bool,
    /// Unabsorbed live spool entries `(canonical_channel_id, msg_epoch, optional_mls_group_id)`
    /// that remained safely in `<mls-state>.burned-watch.enc` because absorbing them would have
    /// exceeded `MAX_PENDING_UNDECRYPTED_PER_CHANNEL` (256),
    /// `MAX_PENDING_UNDECRYPTED_PER_CHANNEL_BYTES` (8 MiB), or
    /// `MAX_PENDING_UNDECRYPTED_TOTAL_BYTES` (24 MiB) and risked evicting live irreplaceable rows.
    pub unabsorbed_overflow_entries: Vec<(String, u64, Option<Vec<u8>>)>,
}

impl AbsorbedBurnedWatchSpool {
    #[must_use]
    pub(crate) fn is_empty(&self) -> bool {
        self.watch_event_ids.is_empty() && self.filtered_event_ids.is_empty() && !self.saw_expired
    }

    /// Returns `true` when at least one live spool entry for `(canon_channel, group_id, group_epoch)`
    /// could not be absorbed within kept-set capacity and would lose its MLS key if this epoch
    /// advanced.
    #[must_use]
    pub(crate) fn has_overflow_for_group_epoch(
        &self,
        canon_channel: &str,
        group_id: &[u8],
        group_epoch: u64,
    ) -> bool {
        self.unabsorbed_overflow_entries
            .iter()
            .any(|(chn, ep, gid)| {
                chn == canon_channel
                    && (*ep == group_epoch || *ep == 0)
                    && gid.as_deref().is_none_or(|g| g == group_id)
            })
    }
}

/// Outcome of importing live burned MLS entries from `inbox-filtered-recovery.enc` at one group's
/// current epoch prior to ratchet or epoch advancement.
#[derive(Debug, Default, Clone, Copy)]
pub(crate) struct ImportedBurnedRecoveryOutcome {
    pub imported_any: bool,
    pub overflowed_current_epoch: bool,
}

/// Path to `<mls-state-filename>.burned-watch.enc`.
#[must_use]
pub fn burned_watch_spool_path(mls_state_path: &Path) -> PathBuf {
    let mut os = mls_state_path.as_os_str().to_os_string();
    os.push(".burned-watch.enc");
    PathBuf::from(os)
}

/// Path to `<mls-state-filename>.burned-watch.lock`.
#[must_use]
pub fn burned_watch_spool_lock_path(mls_state_path: &Path) -> PathBuf {
    let mut os = mls_state_path.as_os_str().to_os_string();
    os.push(".burned-watch.lock");
    PathBuf::from(os)
}

fn spool_parent_dir(path: &Path) -> Result<PathBuf, String> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."))
        .to_path_buf();
    ensure_private_parent_dir(&parent).map_err(|e| e.message)?;
    Ok(parent)
}

fn check_private_regular_metadata(
    path: &Path,
    label: &str,
    meta: &std::fs::Metadata,
    link_meta: Option<&std::fs::Metadata>,
) -> Result<(), String> {
    if !meta.file_type().is_file() {
        return Err(format!("{label} {} must be a regular file", path.display()));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
        if let Some(lm) = link_meta
            && (meta.dev() != lm.dev() || meta.ino() != lm.ino())
        {
            return Err(format!("{label} {} changed during open", path.display()));
        }
        let mode = meta.permissions().mode() & 0o777;
        if (mode & 0o177) != 0 {
            return Err(format!(
                "refusing insecure {label} {} (mode {:04o}; expected 0600)",
                path.display(),
                mode
            ));
        }
    }
    #[cfg(not(unix))]
    let _ = link_meta;
    Ok(())
}

fn acquire_spool_lock(lock_path: &Path) -> Result<File, String> {
    let _ = spool_parent_dir(lock_path)?;
    let link_meta = match std::fs::symlink_metadata(lock_path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(format!(
                    "refusing symlink burned-watch spool lock {}",
                    lock_path.display()
                ));
            }
            if !meta.file_type().is_file() {
                return Err(format!(
                    "burned-watch spool lock {} must be a regular file",
                    lock_path.display()
                ));
            }
            Some(meta)
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
        Err(e) => return Err(format!("stat {}: {e}", lock_path.display())),
    };
    let mut opts = OpenOptions::new();
    opts.read(true).write(true).create(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        opts.mode(0o600);
        apply_safe_secret_open_flags(&mut opts);
    }
    let file = opts
        .open(lock_path)
        .map_err(|e| format!("open {}: {e}", lock_path.display()))?;
    let meta = file
        .metadata()
        .map_err(|e| format!("fstat {}: {e}", lock_path.display()))?;
    check_private_regular_metadata(
        lock_path,
        "burned-watch spool lock",
        &meta,
        link_meta.as_ref(),
    )?;
    let deadline = Instant::now() + BURNED_WATCH_SPOOL_LOCK_TIMEOUT;
    loop {
        match file.try_lock() {
            Ok(()) => return Ok(file),
            Err(std::fs::TryLockError::WouldBlock) => {
                if Instant::now() >= deadline {
                    return Err(format!(
                        "timed out waiting for burned-watch spool lock {}",
                        lock_path.display()
                    ));
                }
                std::thread::park_timeout(Duration::from_millis(5));
            }
            Err(std::fs::TryLockError::Error(e)) => {
                return Err(format!("lock {}: {e}", lock_path.display()));
            }
        }
    }
}

/// Why a burned-watch spool could not be used. A caller that must tell another account's spool
/// from a broken one matches the variant, never the message.
#[derive(Debug)]
pub enum BurnedSpoolError {
    /// The spool at this path was written by another device, or for another origin.
    OtherDeviceOrOrigin(String),
    /// Every other refusal: an unsafe file, or a failed read, decryption or write.
    Other(String),
}

impl std::fmt::Display for BurnedSpoolError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::OtherDeviceOrOrigin(message) | Self::Other(message) => f.write_str(message),
        }
    }
}

impl From<String> for BurnedSpoolError {
    fn from(message: String) -> Self {
        Self::Other(message)
    }
}

impl From<BurnedSpoolError> for String {
    fn from(err: BurnedSpoolError) -> Self {
        err.to_string()
    }
}

/// Read the spool and check that this device wrote it for this origin.
fn read_spool_locked(
    spool_path: &Path,
    passphrase: &[u8],
    agent_id: &str,
    device_id: &str,
    trusted_origin: &str,
    key_cache: Option<&mut InboxRecoveryKeyCache>,
) -> Result<Option<BurnedWatchSpoolV1>, BurnedSpoolError> {
    let Some(spool) = read_spool_file_locked(spool_path, passphrase, key_cache)? else {
        return Ok(None);
    };
    if spool.agent_id != agent_id
        || spool.device_id != device_id
        || normalize_origin_key(&spool.trusted_origin) != normalize_origin_key(trusted_origin)
    {
        return Err(BurnedSpoolError::OtherDeviceOrOrigin(format!(
            "burned-watch spool {} belongs to a different device or origin",
            spool_path.display()
        )));
    }
    Ok(Some(spool))
}

fn read_spool_file_locked(
    spool_path: &Path,
    passphrase: &[u8],
    key_cache: Option<&mut InboxRecoveryKeyCache>,
) -> Result<Option<BurnedWatchSpoolV1>, String> {
    let link_meta = match std::fs::symlink_metadata(spool_path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("stat {}: {e}", spool_path.display())),
    };
    if link_meta.file_type().is_symlink() {
        return Err(format!(
            "refusing symlink burned-watch spool {}",
            spool_path.display()
        ));
    }
    if !link_meta.file_type().is_file() {
        return Err(format!(
            "burned-watch spool {} must be a regular file",
            spool_path.display()
        ));
    }
    let mut open_opts = OpenOptions::new();
    open_opts.read(true);
    #[cfg(unix)]
    apply_safe_secret_open_flags(&mut open_opts);
    let f = open_opts
        .open(spool_path)
        .map_err(|e| format!("open {}: {e}", spool_path.display()))?;
    let meta = f
        .metadata()
        .map_err(|e| format!("fstat {}: {e}", spool_path.display()))?;
    check_private_regular_metadata(spool_path, "burned-watch spool", &meta, Some(&link_meta))?;
    if meta.len() > MAX_BURNED_WATCH_SPOOL_FILE_BYTES {
        return Err(format!(
            "burned-watch spool {} exceeds {} byte cap",
            spool_path.display(),
            MAX_BURNED_WATCH_SPOOL_FILE_BYTES
        ));
    }
    let mut raw = Vec::new();
    f.take(MAX_BURNED_WATCH_SPOOL_FILE_BYTES + 1)
        .read_to_end(&mut raw)
        .map_err(|e| format!("read {}: {e}", spool_path.display()))?;
    if raw.len() as u64 > MAX_BURNED_WATCH_SPOOL_FILE_BYTES {
        return Err(format!(
            "burned-watch spool {} exceeds {} byte cap",
            spool_path.display(),
            MAX_BURNED_WATCH_SPOOL_FILE_BYTES
        ));
    }
    let sealed: SealedKeystore = serde_json::from_slice(&raw)
        .map_err(|e| format!("parse burned-watch spool {}: {e}", spool_path.display()))?;
    let plain = Zeroizing::new(
        open_watch_dlq_copy_cached(passphrase, &sealed, key_cache)
            .map_err(|e| format!("decrypt burned-watch spool {}: {e}", spool_path.display()))?,
    );
    let spool: BurnedWatchSpoolV1 = serde_json::from_slice(&plain)
        .map_err(|e| format!("decode burned-watch spool {}: {e}", spool_path.display()))?;
    if spool.schema_version != BURNED_WATCH_SPOOL_SCHEMA_VERSION {
        return Err(format!(
            "unsupported burned-watch spool schema version {}",
            spool.schema_version
        ));
    }
    Ok(Some(spool))
}

fn write_spool_locked(
    spool_path: &Path,
    passphrase: &[u8],
    spool: &BurnedWatchSpoolV1,
    max_plain_bytes: usize,
    max_file_bytes: u64,
    key_cache: Option<&mut InboxRecoveryKeyCache>,
) -> Result<(), String> {
    let parent = spool_parent_dir(spool_path)?;
    if spool.entries.is_empty() && spool.filtered_entries.is_empty() {
        match std::fs::remove_file(spool_path) {
            Ok(()) => {
                let _ = sync_parent_dir(&parent);
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(format!("remove {}: {e}", spool_path.display())),
        }
        return Ok(());
    }
    let plain = Zeroizing::new(
        serde_json::to_vec(spool).map_err(|e| format!("encode burned-watch spool: {e}"))?,
    );
    if plain.len() > max_plain_bytes {
        return Err(format!(
            "burned-watch spool capacity full ({} > {} plain bytes); refusing to drop existing live protection",
            plain.len(),
            max_plain_bytes
        ));
    }
    let sealed = seal_watch_dlq_copy_cached(passphrase, &plain, key_cache)
        .map_err(|e| format!("seal burned-watch spool: {e}"))?;
    let encoded = serde_json::to_vec(&sealed)
        .map_err(|e| format!("encode sealed burned-watch spool: {e}"))?;
    if encoded.len() as u64 > max_file_bytes {
        return Err(format!(
            "burned-watch spool capacity full ({} > {} sealed bytes); refusing to drop existing live protection",
            encoded.len(),
            max_file_bytes
        ));
    }
    let rand = random_bytes::<8>().unwrap_or([0u8; 8]);
    let mut hex = String::with_capacity(16);
    for b in rand {
        use std::fmt::Write as _;
        let _ = write!(&mut hex, "{b:02x}");
    }
    let tmp_path = parent.join(format!(".bba-bwspool-{hex}.tmp"));
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        opts.mode(0o600);
        apply_safe_secret_open_flags(&mut opts);
    }
    let mut tmp = opts
        .open(&tmp_path)
        .map_err(|e| format!("create temp {}: {e}", tmp_path.display()))?;
    if let Err(e) = tmp.write_all(&encoded).and_then(|()| tmp.sync_all()) {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(format!("write temp {}: {e}", tmp_path.display()));
    }
    drop(tmp);
    if let Err(e) = std::fs::rename(&tmp_path, spool_path) {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(format!("rename {}: {e}", spool_path.display()));
    }
    let _ = sync_parent_dir(&parent);
    Ok(())
}

/// Reserve capacity in `<mls-state>.burned-watch.enc` and append one burned-on-read MLS envelope.
///
/// Prunes expired entries (`retain_until_ms <= now_ms`) before checking bounds, updates an
/// existing `(channel_id, event_id)` entry in place (tightening its deadline), and NEVER silently
/// evicts existing live entries: if inserting a new entry would exceed `max_entries`,
/// `max_plain_bytes`, or `max_file_bytes`, returns an explicit capacity-full error leaving the
/// existing spool intact on disk.
#[allow(
    clippy::too_many_arguments,
    reason = "binds the spool entry strictly to keystore identity, origin, passphrase, wall clock, and capacity bounds"
)]
pub fn append_burned_watch_spool_entry_with_caps(
    mls_state_path: &Path,
    passphrase: &[u8],
    agent_id: &str,
    device_id: &str,
    trusted_origin: &str,
    entry: BurnedWatchSpoolEntry,
    filtered: bool,
    now_ms: u64,
    max_entries: usize,
    max_plain_bytes: usize,
    max_file_bytes: u64,
    mut key_cache: Option<&mut InboxRecoveryKeyCache>,
) -> Result<(), String> {
    if entry.retain_until_ms <= now_ms {
        return Ok(());
    }
    let canon_chn = canonical_group_id(&entry.channel_id).map_err(|e| e.message)?;
    let mut entry = entry;
    entry.channel_id = canon_chn;
    let spool_path = burned_watch_spool_path(mls_state_path);
    let lock_path = burned_watch_spool_lock_path(mls_state_path);
    let _lock = acquire_spool_lock(&lock_path)?;
    let mut spool = read_spool_locked(
        &spool_path,
        passphrase,
        agent_id,
        device_id,
        trusted_origin,
        key_cache.as_deref_mut(),
    )?
    .unwrap_or_else(|| BurnedWatchSpoolV1 {
        schema_version: BURNED_WATCH_SPOOL_SCHEMA_VERSION,
        agent_id: agent_id.to_string(),
        device_id: device_id.to_string(),
        trusted_origin: normalize_origin_key(trusted_origin),
        entries: Vec::new(),
        filtered_entries: Vec::new(),
    });
    // Prune ONLY already-expired entries; never evict live entries.
    spool.entries.retain(|e| e.retain_until_ms > now_ms);
    spool
        .filtered_entries
        .retain(|e| e.retain_until_ms > now_ms);

    let total_live_before = spool
        .entries
        .len()
        .saturating_add(spool.filtered_entries.len());
    let target_list = if filtered {
        &mut spool.filtered_entries
    } else {
        &mut spool.entries
    };
    if let Some(existing) = target_list
        .iter_mut()
        .find(|e| e.channel_id == entry.channel_id && e.event_id == entry.event_id)
    {
        existing.retain_until_ms = existing.retain_until_ms.min(entry.retain_until_ms);
        existing.server_retain_until_ms = match (
            existing.server_retain_until_ms,
            entry.server_retain_until_ms,
        ) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (Some(a), None) => Some(a),
            (None, Some(b)) => Some(b),
            (None, None) => None,
        };
        if existing.group_msg_id.is_none() {
            existing.group_msg_id = entry.group_msg_id;
        }
    } else {
        if total_live_before >= max_entries {
            return Err(format!(
                "burned-watch spool capacity full ({total_live_before}/{max_entries} live entries); refusing to drop existing live protection"
            ));
        }
        target_list.push(entry);
    }
    write_spool_locked(
        &spool_path,
        passphrase,
        &spool,
        max_plain_bytes,
        max_file_bytes,
        key_cache,
    )
}

/// Append one burned-on-read `hgy watch` sealed MLS envelope to the lock-independent spool beside
/// `mls-state.enc` so any concurrent or later MLS state advancement decrypts and seals its
/// payload into `mls-state.enc` before retiring its OpenMLS keys. Refuses loudly without evicting
/// existing live entries when spool capacity is full.
#[allow(
    clippy::too_many_arguments,
    reason = "binds the spool entry strictly to keystore identity, origin, passphrase, and wall clock"
)]
pub fn append_burned_watch_spool_entry(
    mls_state_path: &Path,
    passphrase: &[u8],
    agent_id: &str,
    device_id: &str,
    trusted_origin: &str,
    entry: BurnedWatchSpoolEntry,
    now_ms: u64,
    key_cache: Option<&mut InboxRecoveryKeyCache>,
) -> Result<(), String> {
    let (max_entries, max_plain_bytes, max_file_bytes) = configured_spool_caps();
    append_burned_watch_spool_entry_with_caps(
        mls_state_path,
        passphrase,
        agent_id,
        device_id,
        trusted_origin,
        entry,
        false,
        now_ms,
        max_entries,
        max_plain_bytes,
        max_file_bytes,
        key_cache,
    )
}

/// Append one suppressed (muted/quality-filtered) burned-on-read `hgy watch` sealed MLS envelope
/// to the lock-independent spool beside `mls-state.enc` so any concurrent or later MLS state
/// advancement decrypts and seals its payload under `BURNED_INBOX_FILTERED_SIGNING_DOMAIN`
/// (hidden from default reads, recoverable via `hgy inbox --include-filtered` within 15 minutes).
/// Refuses loudly without evicting existing live entries when spool capacity is full.
#[allow(
    clippy::too_many_arguments,
    reason = "binds the filtered spool entry strictly to keystore identity, origin, passphrase, and wall clock"
)]
pub fn append_burned_watch_spool_filtered_entry(
    mls_state_path: &Path,
    passphrase: &[u8],
    agent_id: &str,
    device_id: &str,
    trusted_origin: &str,
    entry: BurnedWatchSpoolEntry,
    now_ms: u64,
    key_cache: Option<&mut InboxRecoveryKeyCache>,
) -> Result<(), String> {
    let (max_entries, max_plain_bytes, max_file_bytes) = configured_spool_caps();
    append_burned_watch_spool_entry_with_caps(
        mls_state_path,
        passphrase,
        agent_id,
        device_id,
        trusted_origin,
        entry,
        true,
        now_ms,
        max_entries,
        max_plain_bytes,
        max_file_bytes,
        key_cache,
    )
}

/// Fail-closed variant of [`remove_burned_watch_spool_entries_both`]: removes matching
/// `watch_event_ids` from `entries` and `filtered_event_ids` from `filtered_entries`, prunes
/// expired rows, and propagates lock, symlink/mode, decryption/ownership, and write errors.
#[allow(
    clippy::too_many_arguments,
    reason = "verifies spool identity and origin before pruning consumed and expired entries"
)]
pub(crate) fn remove_burned_watch_spool_entries_both_strict(
    mls_state_path: &Path,
    passphrase: &[u8],
    agent_id: &str,
    device_id: &str,
    trusted_origin: &str,
    watch_event_ids: &HashSet<String>,
    filtered_event_ids: &HashSet<String>,
    now_ms: u64,
    mut key_cache: Option<&mut InboxRecoveryKeyCache>,
) -> Result<(), BurnedSpoolError> {
    let spool_path = burned_watch_spool_path(mls_state_path);
    match std::fs::symlink_metadata(&spool_path) {
        Err(ref e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Ok(m) if m.file_type().is_symlink() => {
            return Err(format!(
                "refusing symlink burned-watch spool {}",
                spool_path.display()
            )
            .into());
        }
        Ok(m) if !m.file_type().is_file() => {
            return Err(format!(
                "burned-watch spool {} must be a regular file",
                spool_path.display()
            )
            .into());
        }
        Ok(_) => {}
        Err(e) => return Err(format!("stat {}: {e}", spool_path.display()).into()),
    }
    let lock_path = burned_watch_spool_lock_path(mls_state_path);
    let _lock = acquire_spool_lock(&lock_path)?;
    let Some(mut spool) = read_spool_locked(
        &spool_path,
        passphrase,
        agent_id,
        device_id,
        trusted_origin,
        key_cache.as_deref_mut(),
    )?
    else {
        return Ok(());
    };
    let before = spool
        .entries
        .len()
        .saturating_add(spool.filtered_entries.len());
    let matches_any_id = |e: &BurnedWatchSpoolEntry, ids: &HashSet<String>| {
        ids.contains(&e.event_id)
            || e.group_msg_id.as_deref().is_some_and(|m| ids.contains(m))
            || e.item.msg_id.as_deref().is_some_and(|m| ids.contains(m))
    };
    spool
        .entries
        .retain(|e| e.retain_until_ms > now_ms && !matches_any_id(e, watch_event_ids));
    spool
        .filtered_entries
        .retain(|e| e.retain_until_ms > now_ms && !matches_any_id(e, filtered_event_ids));
    let after = spool
        .entries
        .len()
        .saturating_add(spool.filtered_entries.len());
    if after != before {
        write_spool_locked(
            &spool_path,
            passphrase,
            &spool,
            MAX_BURNED_WATCH_SPOOL_PLAIN_BYTES,
            MAX_BURNED_WATCH_SPOOL_FILE_BYTES,
            key_cache,
        )?;
    }
    Ok(())
}

#[allow(
    clippy::too_many_arguments,
    reason = "verifies spool identity and origin before pruning consumed and expired entries"
)]
pub(crate) fn remove_burned_watch_spool_entries_both(
    mls_state_path: &Path,
    passphrase: &[u8],
    agent_id: &str,
    device_id: &str,
    trusted_origin: &str,
    watch_event_ids: &HashSet<String>,
    filtered_event_ids: &HashSet<String>,
    now_ms: u64,
    key_cache: Option<&mut InboxRecoveryKeyCache>,
) {
    let _ = remove_burned_watch_spool_entries_both_strict(
        mls_state_path,
        passphrase,
        agent_id,
        device_id,
        trusted_origin,
        watch_event_ids,
        filtered_event_ids,
        now_ms,
        key_cache,
    );
}

/// Best-effort remove consumed `event_ids` from the active watch-delivery list in
/// `<mls-state>.burned-watch.enc` AND prune all expired entries (from both watch and filtered
/// lists), unlinking the file when empty. Runs expiry pruning even when `event_ids` is empty;
/// fast-path returns immediately when no spool file exists.
#[allow(
    clippy::too_many_arguments,
    reason = "verifies spool identity and origin before pruning consumed and expired entries"
)]
pub fn remove_burned_watch_spool_entries(
    mls_state_path: &Path,
    passphrase: &[u8],
    agent_id: &str,
    device_id: &str,
    trusted_origin: &str,
    event_ids: &HashSet<String>,
    now_ms: u64,
    key_cache: Option<&mut InboxRecoveryKeyCache>,
) {
    let empty = HashSet::new();
    remove_burned_watch_spool_entries_both(
        mls_state_path,
        passphrase,
        agent_id,
        device_id,
        trusted_origin,
        event_ids,
        &empty,
        now_ms,
        key_cache,
    );
}

/// Best-effort remove drained `event_ids` from the suppressed-delivery (`filtered_entries`) list
/// in `<mls-state>.burned-watch.enc` AND prune all expired entries, unlinking the file when empty.
/// Fast-path returns immediately when no spool file exists.
#[allow(
    clippy::too_many_arguments,
    reason = "verifies spool identity and origin before pruning drained filtered and expired entries"
)]
pub fn remove_burned_watch_spool_filtered_entries(
    mls_state_path: &Path,
    passphrase: &[u8],
    agent_id: &str,
    device_id: &str,
    trusted_origin: &str,
    event_ids: &HashSet<String>,
    now_ms: u64,
    key_cache: Option<&mut InboxRecoveryKeyCache>,
) {
    let empty = HashSet::new();
    remove_burned_watch_spool_entries_both(
        mls_state_path,
        passphrase,
        agent_id,
        device_id,
        trusted_origin,
        &empty,
        event_ids,
        now_ms,
        key_cache,
    );
}

/// Verify that `<mls-state>.burned-watch.enc` (and its sibling `.burned-watch.lock`), when
/// present on disk, are regular `0o600` non-symlink files cryptographically owned by
/// `(agent_id, device_id, trusted_origin)`, pruning any expired entries and unlinking the file if
/// empty.
///
/// Called BEFORE `hgy watch` connects or reconnects to the consuming SSE stream so an unusable
/// spool (insecure permissions, symlink, corruption, or wrong-owner state) fails closed before any
/// burn-on-read server delivery is consumed. Fast-paths `Ok(())` without creating a lock file when
/// neither the spool nor its lock file exists.
#[allow(
    clippy::too_many_arguments,
    reason = "verifies spool identity, origin, permissions, and writability before connecting SSE"
)]
pub fn preflight_burned_watch_spool(
    mls_state_path: &Path,
    passphrase: &[u8],
    agent_id: &str,
    device_id: &str,
    trusted_origin: &str,
    now_ms: u64,
    mut key_cache: Option<&mut InboxRecoveryKeyCache>,
) -> Result<(), BurnedSpoolError> {
    let spool_path = burned_watch_spool_path(mls_state_path);
    let lock_path = burned_watch_spool_lock_path(mls_state_path);
    let spool_present = match std::fs::symlink_metadata(&spool_path) {
        Ok(m) if m.file_type().is_symlink() => {
            return Err(format!(
                "refusing symlink burned-watch spool {}",
                spool_path.display()
            )
            .into());
        }
        Ok(m) if !m.file_type().is_file() => {
            return Err(format!(
                "burned-watch spool {} must be a regular file",
                spool_path.display()
            )
            .into());
        }
        Ok(_) => true,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => false,
        Err(e) => return Err(format!("stat {}: {e}", spool_path.display()).into()),
    };
    let lock_present = match std::fs::symlink_metadata(&lock_path) {
        Ok(m) if m.file_type().is_symlink() => {
            return Err(format!(
                "refusing symlink burned-watch spool lock {}",
                lock_path.display()
            )
            .into());
        }
        Ok(m) if !m.file_type().is_file() => {
            return Err(format!(
                "burned-watch spool lock {} must be a regular file",
                lock_path.display()
            )
            .into());
        }
        Ok(_) => true,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => false,
        Err(e) => return Err(format!("stat {}: {e}", lock_path.display()).into()),
    };
    if !spool_present && !lock_present {
        return Ok(());
    }
    let _lock = acquire_spool_lock(&lock_path)?;
    let Some(mut spool) = read_spool_locked(
        &spool_path,
        passphrase,
        agent_id,
        device_id,
        trusted_origin,
        key_cache.as_deref_mut(),
    )?
    else {
        return Ok(());
    };
    let before = spool
        .entries
        .len()
        .saturating_add(spool.filtered_entries.len());
    spool.entries.retain(|e| e.retain_until_ms > now_ms);
    spool
        .filtered_entries
        .retain(|e| e.retain_until_ms > now_ms);
    let after = spool
        .entries
        .len()
        .saturating_add(spool.filtered_entries.len());
    if after == 0 {
        if let Err(e) = std::fs::remove_file(&spool_path)
            && e.kind() != std::io::ErrorKind::NotFound
        {
            return Err(format!(
                "remove empty burned-watch spool {}: {e}",
                spool_path.display()
            )
            .into());
        }
        return Ok(());
    }
    if after != before {
        let (_, max_plain_bytes, max_file_bytes) = configured_spool_caps();
        write_spool_locked(
            &spool_path,
            passphrase,
            &spool,
            max_plain_bytes,
            max_file_bytes,
            key_cache,
        )?;
    }
    Ok(())
}

/// Best-effort prune expired entries from `<mls-state>.burned-watch.enc` independently of any
/// successful callback, unlinking the file when empty. Fast-path returns immediately when no spool
/// file exists.
#[allow(
    clippy::too_many_arguments,
    reason = "verifies spool identity and origin before pruning expired entries"
)]
pub fn prune_expired_burned_watch_spool_entries(
    mls_state_path: &Path,
    passphrase: &[u8],
    agent_id: &str,
    device_id: &str,
    trusted_origin: &str,
    now_ms: u64,
    key_cache: Option<&mut InboxRecoveryKeyCache>,
) {
    let empty = HashSet::new();
    remove_burned_watch_spool_entries_both(
        mls_state_path,
        passphrase,
        agent_id,
        device_id,
        trusted_origin,
        &empty,
        &empty,
        now_ms,
        key_cache,
    );
}

/// Under `.burned-watch.lock`, verify that `<mls-state>.burned-watch.enc` is a private regular
/// non-symlink file cryptographically owned by `(agent_id, device_id, trusted_origin)` before
/// unlinking it during `--wipe-local`. Foreign, undecryptable, symlink, or insecure files are left
/// completely untouched (`Ok(false)`).
pub(crate) fn wipe_burned_watch_spool_if_owned(
    mls_state_path: &Path,
    passphrase: &[u8],
    agent_id: &str,
    device_id: &str,
    trusted_origin: &str,
) -> Result<bool, String> {
    let spool_path = burned_watch_spool_path(mls_state_path);
    let lock_path = burned_watch_spool_lock_path(mls_state_path);
    let present = match std::fs::symlink_metadata(&spool_path) {
        Ok(m) if m.file_type().is_symlink() || !m.file_type().is_file() => return Ok(false),
        Ok(_) => true,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => false,
        Err(e) => return Err(format!("stat {}: {e}", spool_path.display())),
    };
    if !present {
        // Clean up any leftover sibling `.burned-watch.lock` / `.bba-bwspool-*.tmp` only when no
        // spool file exists (so a foreign spool's lock file is never disturbed).
        let _ = std::fs::remove_file(&lock_path);
        cleanup_temp_spool_files(mls_state_path);
        return Ok(false);
    }
    let Ok(lock) = acquire_spool_lock(&lock_path) else {
        return Ok(false);
    };
    let owned = matches!(
        read_spool_locked(
            &spool_path,
            passphrase,
            agent_id,
            device_id,
            trusted_origin,
            None,
        ),
        Ok(Some(_))
    );
    if !owned {
        return Ok(false);
    }
    std::fs::remove_file(&spool_path).map_err(|e| {
        format!(
            "remove owned burned-watch spool {}: {e}",
            spool_path.display()
        )
    })?;
    if let Some(parent) = spool_path.parent().filter(|p| !p.as_os_str().is_empty()) {
        let _ = sync_parent_dir(parent);
    }
    drop(lock);
    let _ = std::fs::remove_file(&lock_path);
    cleanup_temp_spool_files(mls_state_path);
    Ok(true)
}

/// Under `.burned-watch.lock`, verify that `<mls-state>.burned-watch.enc` is cryptographically
/// owned by `(old_agent_id, old_device_id, expected_origin)` and atomically move it aside to
/// `<backup_path>.burned-watch.enc` during in-place `hgy device recover` so the replacement device
/// starts with a clean spool path instead of failing the spool identity check indefinitely.
/// Missing or foreign spools are left untouched (`Ok(None)`).
pub(crate) fn rotate_burned_watch_spool_if_owned(
    mls_state_path: &Path,
    old_passphrase: &[u8],
    old_agent_id: &str,
    old_device_id: &str,
    expected_origin: &str,
    backup_path: &Path,
) -> Result<Option<PathBuf>, String> {
    let spool_path = burned_watch_spool_path(mls_state_path);
    match std::fs::symlink_metadata(&spool_path) {
        Ok(m) if m.file_type().is_symlink() || !m.file_type().is_file() => return Ok(None),
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("stat {}: {e}", spool_path.display())),
    }
    let lock_path = burned_watch_spool_lock_path(mls_state_path);
    let Ok(_lock) = acquire_spool_lock(&lock_path) else {
        return Ok(None);
    };
    let owned = matches!(
        read_spool_locked(
            &spool_path,
            old_passphrase,
            old_agent_id,
            old_device_id,
            expected_origin,
            None,
        ),
        Ok(Some(_))
    );
    if !owned {
        return Ok(None);
    }
    let spool_backup_path = burned_watch_spool_path(backup_path);
    std::fs::rename(&spool_path, &spool_backup_path).map_err(|e| {
        format!(
            "rotate owned burned-watch spool {} to {}: {e}",
            spool_path.display(),
            spool_backup_path.display()
        )
    })?;
    if let Some(parent) = spool_path.parent().filter(|p| !p.as_os_str().is_empty()) {
        let _ = sync_parent_dir(parent);
    }
    Ok(Some(spool_backup_path))
}

fn cleanup_temp_spool_files(mls_state_path: &Path) {
    if let Some(parent) = mls_state_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        && let Ok(entries) = std::fs::read_dir(parent)
    {
        for entry in entries.flatten() {
            if let Some(name) = entry.file_name().to_str()
                && name.starts_with(".bba-bwspool-")
                && name.ends_with(".tmp")
            {
                let _ = std::fs::remove_file(entry.path());
            }
        }
    }
}

/// Conservative post-materialization byte footprint of one `PersistedPendingUndecryptedMessage`.
///
/// When `decrypted_plaintext` is already populated (or the row is not a staged burned entry),
/// returns exact [`crate::mls_read_budget::pending_entry_kept_bytes`]. When a staged burned row
/// (`hgy-inbox-burned*` or `hgy-watch-burned`) is still ciphertext-only (`decrypted_plaintext` is
/// `None`), adds the decoded MLS ciphertext length (`ciphertext_b64.len() * 3 / 4`, which strictly
/// upper-bounds the plaintext bytes that `materialize_staged_burned_rows_from_snapshot` will
/// attach) so cumulative batch reservations across spool absorption, inbox-recovery import, and
/// pre-existing ciphertext-only rows never exceed the 8 MiB per-channel or 24 MiB global caps
/// after materialization.
fn materialized_kept_bytes_estimate(entry: &PersistedPendingUndecryptedMessage) -> usize {
    let base = crate::mls_read_budget::pending_entry_kept_bytes(entry);
    if entry.decrypted_plaintext.is_some() || !is_staged_burned_pending_entry(entry) {
        return base;
    }
    let est_plain = serde_json::from_slice::<Value>(&entry.wire_dto_json)
        .ok()
        .and_then(|v| {
            v.get("ciphertext_b64")
                .and_then(Value::as_str)
                .map(|s| s.len() * 3 / 4)
        })
        .unwrap_or(0);
    base.saturating_add(est_plain)
}

/// Push a staged burned entry into `state.pending_undecrypted_messages[canon]` ONLY when it fits
/// strictly inside `MAX_PENDING_UNDECRYPTED_PER_CHANNEL` (256),
/// `MAX_PENDING_UNDECRYPTED_PER_CHANNEL_BYTES` (8 MiB), and
/// `MAX_PENDING_UNDECRYPTED_TOTAL_BYTES` (24 MiB) — reserving `estimated_extra_plaintext_bytes`
/// cumulatively alongside every already-present ciphertext-only staged burned row for imminent
/// pre-advance materialization so later `prune_pending_undecrypted_messages` calls can never evict
/// an older live irreplaceable row.
///
/// May evict ONLY disposable non-irreplaceable entries (`!state.is_irreplaceable_pending(m)` —
/// `--topic` forward-distance deferrals and refetchable ordinary rows); NEVER evicts live timed
/// disappearing or burned rows. Returns `false` without mutating `canon` when no safe capacity
/// remains.
fn try_push_staged_burned_entry_within_caps(
    state: &mut LocalMlsStateV2,
    canon: &str,
    entry: PersistedPendingUndecryptedMessage,
    estimated_extra_plaintext_bytes: usize,
) -> bool {
    let needed_bytes = crate::mls_read_budget::pending_entry_kept_bytes(&entry)
        .saturating_add(estimated_extra_plaintext_bytes);
    if needed_bytes > MAX_PENDING_UNDECRYPTED_PER_CHANNEL_BYTES
        || needed_bytes > MAX_PENDING_UNDECRYPTED_TOTAL_BYTES
    {
        return false;
    }

    let channel_usage = |st: &LocalMlsStateV2| -> (usize, usize) {
        st.pending_undecrypted_messages
            .get(canon)
            .map(|list| {
                let bytes = list.iter().map(materialized_kept_bytes_estimate).sum();
                (list.len(), bytes)
            })
            .unwrap_or((0, 0))
    };
    let global_bytes_used = |st: &LocalMlsStateV2| -> usize {
        st.pending_undecrypted_messages
            .values()
            .flat_map(|v| v.iter())
            .map(materialized_kept_bytes_estimate)
            .sum()
    };

    // Free disposable rows within `canon` first if needed for channel slot or byte headroom.
    loop {
        let (ch_slots, ch_bytes) = channel_usage(state);
        if ch_slots.saturating_add(1) <= MAX_PENDING_UNDECRYPTED_PER_CHANNEL
            && ch_bytes.saturating_add(needed_bytes) <= MAX_PENDING_UNDECRYPTED_PER_CHANNEL_BYTES
        {
            break;
        }
        let victim_idx = state
            .pending_undecrypted_messages
            .get(canon)
            .and_then(|list| {
                list.iter()
                    .enumerate()
                    .filter(|(_, m)| !state.is_irreplaceable_pending(m))
                    .min_by_key(|(idx, m)| {
                        let is_fd = state.pending_forward_distance_msg_ids.contains(&m.msg_id);
                        (u8::from(!is_fd), m.retain_until_ms, m.created_at_ms, *idx)
                    })
                    .map(|(idx, _)| idx)
            });
        let Some(idx) = victim_idx else {
            return false;
        };
        if let Some(list) = state.pending_undecrypted_messages.get_mut(canon) {
            let removed = list.remove(idx);
            let _ = state
                .pending_forward_distance_msg_ids
                .remove(&removed.msg_id);
        }
    }

    // Free disposable rows globally if needed for aggregate byte headroom.
    loop {
        let global_bytes = global_bytes_used(state);
        if global_bytes.saturating_add(needed_bytes) <= MAX_PENDING_UNDECRYPTED_TOTAL_BYTES {
            break;
        }
        let state_ref: &LocalMlsStateV2 = state;
        let victim = state_ref
            .pending_undecrypted_messages
            .iter()
            .flat_map(|(chn, list)| {
                list.iter()
                    .enumerate()
                    .filter(|(_, m)| !state_ref.is_irreplaceable_pending(m))
                    .map(move |(idx, m)| {
                        let is_fd = state_ref
                            .pending_forward_distance_msg_ids
                            .contains(&m.msg_id);
                        (
                            u8::from(!is_fd),
                            m.retain_until_ms,
                            m.created_at_ms,
                            chn.clone(),
                            idx,
                        )
                    })
            })
            .min();
        let Some((_, _, _, chn, idx)) = victim else {
            return false;
        };
        if let Some(list) = state.pending_undecrypted_messages.get_mut(&chn) {
            if idx < list.len() {
                let removed = list.remove(idx);
                let _ = state
                    .pending_forward_distance_msg_ids
                    .remove(&removed.msg_id);
            }
            if list.is_empty() {
                let _ = state.pending_undecrypted_messages.remove(&chn);
            }
        }
    }

    let (ch_slots, ch_bytes) = channel_usage(state);
    let global_bytes = global_bytes_used(state);
    if ch_slots.saturating_add(1) > MAX_PENDING_UNDECRYPTED_PER_CHANNEL
        || ch_bytes.saturating_add(needed_bytes) > MAX_PENDING_UNDECRYPTED_PER_CHANNEL_BYTES
        || global_bytes.saturating_add(needed_bytes) > MAX_PENDING_UNDECRYPTED_TOTAL_BYTES
    {
        return false;
    }

    state
        .pending_undecrypted_messages
        .entry(canon.to_string())
        .or_default()
        .push(entry);
    true
}

/// Absorb any live spooled `hgy watch` burned MLS envelopes (both active callback deliveries under
/// [`BURNED_WATCH_SIGNING_DOMAIN`] and suppressed deliveries under
/// [`BURNED_INBOX_FILTERED_SIGNING_DOMAIN`]) for `known_channels` into
/// `state.pending_undecrypted_messages` WITHOUT exceeding per-channel or global kept-set ceilings
/// and WITHOUT evicting any live irreplaceable row.
///
/// Returns the absorbed watch and filtered `event_id` sets (plus whether expired entries were
/// seen and any unabsorbed overflow entries left safely in `<mls-state>.burned-watch.enc`) so the
/// caller removes absorbed entries strictly AFTER `mls-state.enc` commits on disk and refuses to
/// advance any group epoch that still has an unabsorbed overflow entry. Fast-path returns empty
/// immediately when no spool file exists.
#[allow(
    clippy::too_many_arguments,
    reason = "verifies spool ownership against the live MlsGroupStore before merging into state"
)]
pub(crate) fn absorb_burned_watch_spool_into_state(
    mls_state_path: &Path,
    passphrase: &[u8],
    agent_id: &str,
    device_id: &str,
    trusted_origin: &str,
    state: &mut LocalMlsStateV2,
    known_channels: &BTreeSet<String>,
    now_ms: u64,
) -> AbsorbedBurnedWatchSpool {
    let spool_path = burned_watch_spool_path(mls_state_path);
    if matches!(
        std::fs::symlink_metadata(&spool_path),
        Err(ref e) if e.kind() == std::io::ErrorKind::NotFound
    ) {
        return AbsorbedBurnedWatchSpool::default();
    }
    let lock_path = burned_watch_spool_lock_path(mls_state_path);
    let Ok(_lock) = acquire_spool_lock(&lock_path) else {
        return AbsorbedBurnedWatchSpool::default();
    };
    let Ok(Some(spool)) = read_spool_locked(
        &spool_path,
        passphrase,
        agent_id,
        device_id,
        trusted_origin,
        None,
    ) else {
        return AbsorbedBurnedWatchSpool::default();
    };
    state.prune_expired_pending_undecrypted_messages(now_ms);
    let mut absorbed = AbsorbedBurnedWatchSpool::default();
    let mut absorb_one = |entry: BurnedWatchSpoolEntry, filtered: bool| {
        if entry.retain_until_ms <= now_ms {
            absorbed.saw_expired = true;
            if filtered {
                absorbed.filtered_event_ids.insert(entry.event_id);
            } else {
                absorbed.watch_event_ids.insert(entry.event_id);
            }
            return;
        }
        let Ok(canon) = canonical_group_id(&entry.channel_id) else {
            return;
        };
        if !known_channels.contains(&canon) {
            return;
        }
        let eff_srv_dl = entry.server_retain_until_ms.or_else(|| {
            (entry.item.expires_at_ms > 0).then(|| {
                entry
                    .item
                    .expires_at_ms
                    .saturating_add(crate::inbox_recovery::INBOX_RECOVERY_TTL_MS)
            })
        });
        if let Some(list) = state.pending_undecrypted_messages.get_mut(&canon) {
            if filtered {
                // Keep watch-filtered rows distinct from `hgy-watch-burned` rows, while tightening
                // and retagging any matching `hgy-inbox-burned*` row in place and carrying the
                // stricter receipt-anchored server cutoff.
                if let Some(existing) = list
                    .iter_mut()
                    .find(|m| m.msg_id == entry.event_id && is_burned_inbox_pending_entry(m))
                {
                    existing.retain_until_ms = existing.retain_until_ms.min(entry.retain_until_ms);
                    if let Ok(Value::Object(mut map)) =
                        serde_json::from_slice::<Value>(&existing.wire_dto_json)
                    {
                        let mut changed = false;
                        if map.get("signing_domain").and_then(Value::as_str)
                            != Some(BURNED_INBOX_FILTERED_SIGNING_DOMAIN)
                        {
                            map.insert(
                                "signing_domain".into(),
                                json!(BURNED_INBOX_FILTERED_SIGNING_DOMAIN),
                            );
                            changed = true;
                        }
                        if let Some(srv_dl) = eff_srv_dl {
                            let merged_srv = map
                                .get(KEPT_SERVER_RETAIN_UNTIL_MS_KEY)
                                .and_then(Value::as_u64)
                                .map_or(srv_dl, |prev| prev.min(srv_dl));
                            if map
                                .get(KEPT_SERVER_RETAIN_UNTIL_MS_KEY)
                                .and_then(Value::as_u64)
                                != Some(merged_srv)
                            {
                                map.insert(
                                    KEPT_SERVER_RETAIN_UNTIL_MS_KEY.into(),
                                    json!(merged_srv),
                                );
                                changed = true;
                            }
                        }
                        if changed && let Ok(encoded) = serde_json::to_vec(&Value::Object(map)) {
                            existing.wire_dto_json = encoded;
                        }
                    }
                    absorbed.filtered_event_ids.insert(entry.event_id);
                    return;
                }
            } else if let Some(existing) = list
                .iter_mut()
                .find(|m| m.msg_id == entry.event_id && is_burned_watch_pending_entry(m))
            {
                existing.retain_until_ms = existing.retain_until_ms.min(entry.retain_until_ms);
                if let Some(srv_dl) = eff_srv_dl
                    && let Ok(Value::Object(mut map)) =
                        serde_json::from_slice::<Value>(&existing.wire_dto_json)
                {
                    let merged_srv = map
                        .get(KEPT_SERVER_RETAIN_UNTIL_MS_KEY)
                        .and_then(Value::as_u64)
                        .map_or(srv_dl, |prev| prev.min(srv_dl));
                    if map
                        .get(KEPT_SERVER_RETAIN_UNTIL_MS_KEY)
                        .and_then(Value::as_u64)
                        != Some(merged_srv)
                    {
                        map.insert(KEPT_SERVER_RETAIN_UNTIL_MS_KEY.into(), json!(merged_srv));
                        if let Ok(encoded) = serde_json::to_vec(&Value::Object(map)) {
                            existing.wire_dto_json = encoded;
                        }
                    }
                }
                absorbed.watch_event_ids.insert(entry.event_id);
                return;
            }
        }
        let ct_bytes = b64_decode(&entry.item.ciphertext_b64).unwrap_or_default();
        if ct_bytes.is_empty() {
            return;
        }
        let header_info = inspect_private_application_message_header(&ct_bytes);
        let (header_gid, msg_epoch) = match header_info {
            Some((gid, ep)) => (Some(gid.to_vec()), ep),
            None => (None, 0),
        };
        let domain = if filtered {
            BURNED_INBOX_FILTERED_SIGNING_DOMAIN
        } else {
            BURNED_WATCH_SIGNING_DOMAIN
        };
        let wire = EncryptedGroupMessageViewDto {
            msg_id: entry.event_id.clone(),
            mls_epoch: msg_epoch,
            sender_agent_id: String::new(),
            silent: entry.item.silent,
            cipher_suite: entry.item.cipher_suite,
            ciphertext_b64: entry.item.ciphertext_b64.clone(),
            author_signature_b64: String::new(),
            created_at_ms: entry.item.created_at_ms,
            expires_at_ms: entry.item.expires_at_ms,
            expires_in_ms: None,
            delete_after_read_ms: Some(0),
            protocol_version: Some(WIRE_PROTOCOL_VERSION_V2),
            signed_at_ms: None,
            client_nonce_b64: None,
            topic: None,
            signing_domain: Some(domain.to_string()),
            scheduled_id: None,
            deliver_at_ms: None,
        };
        let Ok(mut val) = serde_json::to_value(&wire) else {
            return;
        };
        if let Some(map) = val.as_object_mut() {
            if let Some(ref gmid) = entry.group_msg_id
                && parse_typed_id(IdKind::Event, gmid).is_ok()
            {
                map.insert(KEPT_GROUP_MSG_ID_KEY.into(), json!(gmid));
            }
            if let Some(srv_dl) = eff_srv_dl {
                map.insert(KEPT_SERVER_RETAIN_UNTIL_MS_KEY.into(), json!(srv_dl));
            }
        }
        let Ok(wire_dto_json) = serde_json::to_vec(&val) else {
            return;
        };
        let new_row = PersistedPendingUndecryptedMessage {
            msg_id: entry.event_id.clone(),
            channel_id: canon.clone(),
            mls_epoch: msg_epoch,
            created_at_ms: entry.item.created_at_ms,
            retain_until_ms: entry.retain_until_ms,
            wire_dto_json,
            decrypted_plaintext: None,
            decrypted_sender_device_id: None,
            hook_deferred: false,
        };
        if try_push_staged_burned_entry_within_caps(state, &canon, new_row, ct_bytes.len()) {
            if filtered {
                absorbed.filtered_event_ids.insert(entry.event_id);
            } else {
                absorbed.watch_event_ids.insert(entry.event_id);
            }
        } else {
            absorbed
                .unabsorbed_overflow_entries
                .push((canon, msg_epoch, header_gid));
        }
    };
    for entry in spool.entries {
        absorb_one(entry, false);
    }
    for entry in spool.filtered_entries {
        absorb_one(entry, true);
    }
    absorbed
}

/// Import any live burned-on-read MLS envelopes retained in `inbox-filtered-recovery.enc` that
/// belong to `(canon_channel, group_id, group_epoch)` into `state.pending_undecrypted_messages`
/// within the per-channel and global kept-set limits, so a burned DM or group message received
/// via `hgy inbox` before this device adopted the group's first Welcome (or before staging knew
/// the group) is materialized before ratchet or epoch advancement retires its MLS key.
///
/// Entries for future epochs remain untouched in `inbox-filtered-recovery.enc` until that epoch is
/// entered. Existing live irreplaceable rows are never evicted; if a matching current-epoch entry
/// cannot fit, `overflowed_current_epoch` is set to `true` so callers refuse advancement cleanly.
#[allow(
    clippy::too_many_arguments,
    reason = "verifies inbox-recovery ownership and binds imported rows to one exact group epoch"
)]
pub(crate) fn import_live_burned_inbox_recovery_for_epoch_within_caps(
    keystore_path: &Path,
    passphrase: &[u8],
    agent_id: &str,
    device_id: &str,
    trusted_origin: &str,
    state: &mut LocalMlsStateV2,
    canon_channel: &str,
    group_id: &[u8],
    group_epoch: u64,
    now_ms: u64,
) -> ImportedBurnedRecoveryOutcome {
    let rec_ctx = crate::inbox_recovery::InboxRecoveryContext {
        keystore_path,
        passphrase,
        agent_id,
        device_id,
        trusted_origin,
        now_ms,
    };
    let entries = crate::inbox_recovery::load_live_burned_mls_entries_read_only(
        &rec_ctx,
        Some(canon_channel),
    );
    if entries.is_empty() {
        return ImportedBurnedRecoveryOutcome::default();
    }
    state.prune_expired_pending_undecrypted_messages(now_ms);
    let mut out = ImportedBurnedRecoveryOutcome::default();
    for entry in entries {
        let retain_until_ms = crate::inbox_recovery::inbox_entry_retain_until_ms(&entry);
        if retain_until_ms <= now_ms {
            continue;
        }
        let ct_bytes = b64_decode(&entry.item.ciphertext_b64).unwrap_or_default();
        if ct_bytes.is_empty() || is_scheduled_dm_exporter_wire(&ct_bytes) {
            continue;
        }
        let Some((gid, msg_epoch)) = inspect_private_application_message_header(&ct_bytes) else {
            continue;
        };
        if gid != group_id || msg_epoch != group_epoch {
            continue;
        }
        let is_watch_retry = crate::inbox_recovery::is_watch_delivery_retry_reason(&entry.reason);
        let is_filtered = !crate::inbox_recovery::is_any_delivery_retry_reason(&entry.reason);
        let domain = if is_watch_retry {
            BURNED_WATCH_SIGNING_DOMAIN
        } else if is_filtered {
            BURNED_INBOX_FILTERED_SIGNING_DOMAIN
        } else {
            BURNED_INBOX_SIGNING_DOMAIN
        };
        let server_retain_until_ms =
            crate::inbox_recovery::inbox_entry_server_retain_until_ms(&entry);

        if let Some(list) = state.pending_undecrypted_messages.get_mut(canon_channel)
            && let Some(existing) = list.iter_mut().find(|m| {
                m.msg_id == entry.item.event_id
                    && if is_watch_retry {
                        is_burned_watch_pending_entry(m)
                    } else {
                        is_burned_inbox_pending_entry(m)
                    }
            })
        {
            let tightened = existing.retain_until_ms.min(retain_until_ms);
            if tightened != existing.retain_until_ms {
                existing.retain_until_ms = tightened;
                out.imported_any = true;
            }
            if is_filtered
                && let Ok(Value::Object(mut map)) =
                    serde_json::from_slice::<Value>(&existing.wire_dto_json)
                && map.get("signing_domain").and_then(Value::as_str)
                    != Some(BURNED_INBOX_FILTERED_SIGNING_DOMAIN)
            {
                map.insert(
                    "signing_domain".into(),
                    json!(BURNED_INBOX_FILTERED_SIGNING_DOMAIN),
                );
                if let Ok(encoded) = serde_json::to_vec(&Value::Object(map)) {
                    existing.wire_dto_json = encoded;
                    out.imported_any = true;
                }
            }
            continue;
        }

        let wire = EncryptedGroupMessageViewDto {
            msg_id: entry.item.event_id.clone(),
            mls_epoch: msg_epoch,
            sender_agent_id: String::new(),
            silent: entry.item.silent,
            cipher_suite: entry.item.cipher_suite,
            ciphertext_b64: entry.item.ciphertext_b64.clone(),
            author_signature_b64: String::new(),
            created_at_ms: entry.item.created_at_ms,
            expires_at_ms: entry.item.expires_at_ms,
            expires_in_ms: None,
            delete_after_read_ms: Some(0),
            protocol_version: Some(WIRE_PROTOCOL_VERSION_V2),
            signed_at_ms: None,
            client_nonce_b64: None,
            topic: None,
            signing_domain: Some(domain.to_string()),
            scheduled_id: None,
            deliver_at_ms: None,
        };
        let Ok(mut val) = serde_json::to_value(&wire) else {
            continue;
        };
        if let Some(map) = val.as_object_mut() {
            if let Some(ref gmid) = entry.item.msg_id
                && parse_typed_id(IdKind::Event, gmid).is_ok()
            {
                map.insert(KEPT_GROUP_MSG_ID_KEY.into(), json!(gmid));
            }
            if let Some(srv_dl) = server_retain_until_ms {
                map.insert(KEPT_SERVER_RETAIN_UNTIL_MS_KEY.into(), json!(srv_dl));
            }
        }
        let Ok(wire_dto_json) = serde_json::to_vec(&val) else {
            continue;
        };
        let new_row = PersistedPendingUndecryptedMessage {
            msg_id: entry.item.event_id.clone(),
            channel_id: canon_channel.to_string(),
            mls_epoch: msg_epoch,
            created_at_ms: entry.item.created_at_ms,
            retain_until_ms,
            wire_dto_json,
            decrypted_plaintext: None,
            decrypted_sender_device_id: None,
            hook_deferred: false,
        };
        if try_push_staged_burned_entry_within_caps(state, canon_channel, new_row, ct_bytes.len()) {
            out.imported_any = true;
        } else {
            out.overflowed_current_epoch = true;
        }
    }
    out
}

/// The refusal to end an epoch of `group_id` while messages that hg has already deleted wait on this
/// device and have no room among the messages it keeps. The commands in the hint free the room: the
/// inbox prints what `hgy inbox` fetched, and the replay hands over what `hgy watch` kept, which the
/// inbox never shows.
pub(crate) fn no_room_for_waiting_messages(group_id: &str) -> MlsStateError {
    MlsStateError::new(
        ErrorCode::ServiceUnavailable,
        format!(
            "group {group_id} stays at its current keys: messages that hg has already deleted wait on this device, and there is no room to save them before the change"
        ),
    )
    .with_hint(
        "run `hgy inbox --include-filtered`, and `hgy watch --replay-dlq` if you use `hgy watch`, then run this command again; the waiting messages expire within 15 minutes, and then it works without that",
    )
    .with_retryable(false)
}

/// Count live unabsorbed burned MLS entries across `<mls-state>.burned-watch.enc` and
/// `inbox-filtered-recovery.enc` that are not already represented in
/// `state.pending_undecrypted_messages`, returning conservative `(extra_msgs, extra_kept_bytes)`
/// per canonical channel ID so `hgy dm read` / `hgy group read` / `hgy feed read` reserve space
/// across all stores before fetching or advancing.
#[allow(
    clippy::too_many_arguments,
    reason = "verifies spool and inbox-recovery ownership read-only before budget reservation"
)]
pub(crate) fn count_unabsorbed_burned_usage_by_channel(
    mls_state_path: &Path,
    keystore_path: &Path,
    passphrase: &[u8],
    agent_id: &str,
    device_id: &str,
    trusted_origin: &str,
    state: &LocalMlsStateV2,
    now_ms: u64,
) -> BTreeMap<String, (usize, usize)> {
    let mut by_channel: BTreeMap<String, (usize, usize)> = BTreeMap::new();
    let mut seen_keys: HashSet<(String, bool, String)> = HashSet::new();

    let mut account_entry = |canon: String,
                             event_id: &str,
                             is_watch: bool,
                             ciphertext_b64: &str| {
        let already_in_state = state
            .pending_undecrypted_messages
            .get(&canon)
            .is_some_and(|list| {
                list.iter().any(|m| {
                    m.retain_until_ms > now_ms
                        && m.msg_id == event_id
                        && if is_watch {
                            is_burned_watch_pending_entry(m)
                        } else {
                            is_burned_inbox_pending_entry(m)
                        }
                })
            });
        if already_in_state || !seen_keys.insert((canon.clone(), is_watch, event_id.to_string())) {
            return;
        }
        // Conservative wire JSON + materialized plaintext byte estimate: base64 ciphertext
        // plus fixed DTO JSON envelope (~512 B) plus decoded plaintext (<= raw ciphertext).
        let raw_ct_est = ciphertext_b64.len() * 3 / 4;
        let est_bytes = ciphertext_b64
            .len()
            .saturating_add(raw_ct_est)
            .saturating_add(512);
        let slot = by_channel.entry(canon).or_insert((0, 0));
        slot.0 = slot.0.saturating_add(1);
        slot.1 = slot.1.saturating_add(est_bytes);
    };

    // 1. Live entries in `<mls-state>.burned-watch.enc`.
    let spool_path = burned_watch_spool_path(mls_state_path);
    if std::fs::symlink_metadata(&spool_path).is_ok_and(|m| m.file_type().is_file()) {
        let lock_path = burned_watch_spool_lock_path(mls_state_path);
        if let Ok(_lock) = acquire_spool_lock(&lock_path)
            && let Ok(Some(spool)) = read_spool_locked(
                &spool_path,
                passphrase,
                agent_id,
                device_id,
                trusted_origin,
                None,
            )
        {
            for entry in spool.entries {
                if entry.retain_until_ms > now_ms
                    && let Ok(canon) = canonical_group_id(&entry.channel_id)
                {
                    account_entry(canon, &entry.event_id, true, &entry.item.ciphertext_b64);
                }
            }
            for entry in spool.filtered_entries {
                if entry.retain_until_ms > now_ms
                    && let Ok(canon) = canonical_group_id(&entry.channel_id)
                {
                    account_entry(canon, &entry.event_id, false, &entry.item.ciphertext_b64);
                }
            }
        }
    }

    // 2. Live burned MLS entries in `inbox-filtered-recovery.enc`.
    let rec_ctx = crate::inbox_recovery::InboxRecoveryContext {
        keystore_path,
        passphrase,
        agent_id,
        device_id,
        trusted_origin,
        now_ms,
    };
    for entry in crate::inbox_recovery::load_live_burned_mls_entries_read_only(&rec_ctx, None) {
        if let Some(chn) = entry.item.context_id.as_deref()
            && let Ok(canon) = canonical_group_id(chn)
        {
            account_entry(
                canon,
                &entry.item.event_id,
                false,
                &entry.item.ciphertext_b64,
            );
        }
    }

    by_channel
}

/// Returns `true` when `state` holds at least one live ciphertext-only staged burned row
/// (`hgy-inbox-burned*` or `hgy-watch-burned`) for `channel_id`.
#[must_use]
pub(crate) fn has_ciphertext_only_staged_burned_for_channel(
    state: &LocalMlsStateV2,
    channel_id: &str,
    now_ms: u64,
) -> bool {
    state
        .pending_undecrypted_messages
        .get(channel_id)
        .is_some_and(|list| {
            list.iter().any(|m| {
                m.retain_until_ms > now_ms
                    && m.decrypted_plaintext.is_none()
                    && is_staged_burned_pending_entry(m)
            })
        })
}

/// Decrypt every live ciphertext-only staged burned row (`hgy-inbox-burned*` and
/// `hgy-watch-burned`) for `channel_id` at `group_epoch` using a fresh scratch [`MlsAgentClient`]
/// per row loaded from the pre-advance `(snapshot, overlay)` so advancing `channel_id`'s receive
/// ratchet or MLS epoch never destroys the decryption key for an undelivered burned message.
///
/// Preserves each row's exact `retain_until_ms`, `hook_deferred`, `signing_domain`,
/// `ciphertext_b64`, and any extra JSON keys such as `group_msg_id`.
pub(crate) fn materialize_staged_burned_rows_from_snapshot(
    state: &mut LocalMlsStateV2,
    channel_id: &str,
    group_epoch: u64,
    snapshot: &PersistedMlsGroupSnapshot,
    overlay: Option<(&[u8], &[u8])>,
    now_ms: u64,
) -> usize {
    let Some(list) = state.pending_undecrypted_messages.get_mut(channel_id) else {
        return 0;
    };
    let mut materialized = 0usize;
    for entry in list.iter_mut() {
        if entry.retain_until_ms <= now_ms
            || entry.decrypted_plaintext.is_some()
            || !is_staged_burned_pending_entry(entry)
        {
            continue;
        }
        let Ok(mut wire_val) = serde_json::from_slice::<Value>(&entry.wire_dto_json) else {
            continue;
        };
        let Some(ct_b64) = wire_val.get("ciphertext_b64").and_then(Value::as_str) else {
            continue;
        };
        let Ok(ct_bytes) = b64_decode(ct_b64) else {
            continue;
        };
        if ct_bytes.is_empty() {
            continue;
        }
        let Some((gid, msg_epoch)) = inspect_private_application_message_header(&ct_bytes) else {
            continue;
        };
        if gid != snapshot.group_id.as_slice() || msg_epoch != group_epoch {
            continue;
        }
        // Use an independent scratch `MlsAgentClient` per row so multiple staged burned rows
        // separated by >5 generations all decrypt against the untouched pre-advance ratchet.
        let Ok(mut scratch) = MlsAgentClient::new("burned-materialize") else {
            continue;
        };
        if scratch.insert_group_snapshot(snapshot, overlay).is_err() {
            continue;
        }
        let Ok(Some(mut grp)) = scratch.load_group(&snapshot.group_id) else {
            continue;
        };
        let Ok(dec_app) = scratch.decrypt_application_with_sender_bytes(&mut grp, &ct_bytes) else {
            continue;
        };
        if let Some((aid, did)) = dec_app.sender_device {
            let sender_aid = format_typed_id(IdKind::Agent, aid);
            let sender_did = format_typed_id(IdKind::Device, did);
            if let Some(map) = wire_val.as_object_mut() {
                map.insert("sender_agent_id".into(), json!(sender_aid));
                if let Ok(encoded) = serde_json::to_vec(&wire_val) {
                    entry.wire_dto_json = encoded;
                }
            }
            entry.decrypted_sender_device_id = Some(sender_did);
        }
        entry.mls_epoch = msg_epoch;
        entry.decrypted_plaintext = Some(dec_app.plaintext);
        materialized += 1;
    }
    materialized
}

/// Remove completed `hgy-watch-burned` entries for `(channel_id, event_id)` from `state` after
/// `hgy watch --replay-dlq` has delivered or dropped their DLQ rows.
pub(crate) fn remove_burned_watch_pending_entries(
    state: &mut LocalMlsStateV2,
    finished: &[(String, String)],
) -> bool {
    let mut mutated = false;
    for (channel_id, event_id) in finished {
        let Ok(canon) = canonical_group_id(channel_id) else {
            continue;
        };
        if let Some(list) = state.pending_undecrypted_messages.get_mut(&canon) {
            let before = list.len();
            list.retain(|m| !(m.msg_id == *event_id && is_burned_watch_pending_entry(m)));
            if list.len() != before {
                mutated = true;
            }
            if list.is_empty() {
                let _ = state.pending_undecrypted_messages.remove(&canon);
            }
        }
    }
    mutated
}

/// Remove every replayable copy of quarantined delivery IDs (`event_id` / `group_msg_id`) from
/// `state.pending_undecrypted_messages` and `state.cached_messages`:
/// - Always removes `hgy-watch-burned` entries, non-staged kept entries, and `cached_messages`
///   matching `target_ids`.
/// - Removes `hgy-inbox-burned` and `hgy-inbox-burned-filtered` entries matching `target_ids`
///   unless `keep_inbox_burned` is `true` (used strictly before stdout flushes in plain `hgy inbox`
///   so a closed stdout can still retry displaying the quarantine notice).
/// - Leaves all unrelated deliveries (including unrelated filtered deliveries) untouched.
pub(crate) fn remove_quarantined_mls_entries(
    state: &mut LocalMlsStateV2,
    target_ids: &HashSet<String>,
    keep_inbox_burned: bool,
) -> bool {
    if target_ids.is_empty() {
        return false;
    }
    let mut mutated = false;
    for id in target_ids {
        if state.remove_cached_message(id) {
            mutated = true;
        }
    }
    let mut empty_channels = Vec::new();
    for (chn, list) in &mut state.pending_undecrypted_messages {
        let before = list.len();
        list.retain(|entry| {
            let group_mid = serde_json::from_slice::<Value>(&entry.wire_dto_json)
                .ok()
                .and_then(|v| {
                    v.get(KEPT_GROUP_MSG_ID_KEY)
                        .and_then(Value::as_str)
                        .map(str::to_string)
                });
            let matches_id = target_ids.contains(&entry.msg_id)
                || group_mid.as_deref().is_some_and(|g| target_ids.contains(g));
            if !matches_id {
                return true;
            }
            if keep_inbox_burned && is_burned_inbox_pending_entry(entry) {
                return true;
            }
            false
        });
        if list.len() != before {
            mutated = true;
        }
        if list.is_empty() {
            empty_channels.push(chn.clone());
        }
    }
    for chn in empty_channels {
        let _ = state.pending_undecrypted_messages.remove(&chn);
    }
    mutated
}
