//! Locking, atomic persistence, strict `schema_version = 2` decoding, device-recovery rotation,
//! and owner-verified `--wipe-local` cleanup for `~/.hgy/mls-state.enc`.

use super::group_store::{
    MlsGroupStore, canonical_device_id, groups_root_dir, remove_owned_device_groups_dir,
};
use super::remembered_keys::{RememberedKeysStore, StoredKeys};
use super::types::{
    BUNDLE_UNPACK_IN_PROGRESS_FILENAME, ChannelGroupIndexFileV1, ForeignState,
    LocalFileWipeOutcome, LocalMlsStateV2, MAX_MLS_STATE_FILE_BYTES, MAX_PENDING_REJOIN_CHANNELS,
    MLS_STATE_LOCK_TIMEOUT, MLS_STATE_SCHEMA_VERSION, MlsStateError, MlsStateRotationOutcome,
    NORMAL_MLS_STATE_FILE_BYTES, canonical_channel_cache_id,
};
use crate::cli_app::{GlobalOpts, format_explicit_path_flag, posix_shell_quote_if_needed};
use crate::cmd_doctor::{ResolvedCommandGlobals, SafeCommandGlobalsInput};
use crate::private_file::{rename_into_place, sync_dir, wait_for_lock, wait_for_lock_after_others};
use bba_crypto::{
    EXTERNAL_STORE_KEY_LEN, MlsAgentClient, MlsGroup, PersistedMlsClientSnapshot, RootIdentity,
    SealedKeystore, open_mls_state, random_bytes, seal_mls_state,
};
use bba_proto::{ErrorCode, IdKind, parse_typed_id};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{File, OpenOptions};
use std::io::Read as _;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
use zeroize::Zeroizing;

/// Resolve the default `~/.hgy/mls-state.enc` path using precedence:
/// `--mls-state <path>` > `HGY_MLS_STATE` > sibling `mls-state.enc` beside `keystore_path`.
#[must_use]
pub fn resolve_mls_state_path(explicit: Option<&Path>, keystore_path: &Path) -> PathBuf {
    chosen_state_path(explicit).map_or_else(|| state_path_beside(keystore_path), |(path, _)| path)
}

/// What names a state file other than the one beside the keystore.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum StatePathSetter {
    Flag,
    Variable,
}

impl StatePathSetter {
    const fn name(self) -> &'static str {
        match self {
            Self::Flag => "`--mls-state`",
            Self::Variable => "`HGY_MLS_STATE`",
        }
    }
}

fn chosen_state_path(explicit: Option<&Path>) -> Option<(PathBuf, StatePathSetter)> {
    if let Some(path) = explicit {
        return Some((crate::expand_user_path(path), StatePathSetter::Flag));
    }
    let path = std::env::var_os("HGY_MLS_STATE").filter(|path| {
        !path
            .as_encoded_bytes()
            .iter()
            .all(|b| b.is_ascii_whitespace())
    })?;
    Some((crate::expand_user_path(path), StatePathSetter::Variable))
}

fn state_path_beside(keystore_path: &Path) -> PathBuf {
    let parent = keystore_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    parent.join("mls-state.enc")
}

/// Exclusive advisory OS file lock guarding `.bba-mls-state.lock` across the full
/// read -> OpenMLS -> HTTP commit -> promote -> atomic-write transaction (covering `mls-state.enc`
/// and `<mls-state-filename>.groups/*`).
pub struct MlsStateLock {
    _file: File,
}

/// Runs blocking disk work for an open MLS session while moving `.bba-mls-state.lock` into the
/// `spawn_blocking` worker and restoring it only when the worker completes normally.
///
/// If the awaiting future is cancelled before the worker returns, the worker still owns
/// [`MlsStateLock`] until its disk operation finishes and `*lock_slot` stays `None` so every later
/// call on the session fails closed instead of writing without `.bba-mls-state.lock`. If the
/// worker panics, `spawn_blocking` catches the unwind, releases the OS lock, and leaves
/// `*lock_slot` as `None` so later calls fail closed as well.
pub async fn run_with_mls_lock<P, T, F>(
    lock_slot: &mut Option<MlsStateLock>,
    mut payload: P,
    op_name: &'static str,
    f: F,
) -> Result<(Result<T, crate::CliError>, P), crate::CliError>
where
    P: Send + 'static,
    T: Send + 'static,
    F: FnOnce(&mut P, &MlsStateLock) -> Result<T, crate::CliError> + Send + 'static,
{
    let lock = lock_slot.take().ok_or_else(|| {
        crate::CliError::local(
            ErrorCode::InternalError,
            format!(
                "local MLS session lock is unavailable during {op_name} after an interrupted or failed worker; refusing to write without .bba-mls-state.lock — reopen hgy"
            ),
        )
    })?;
    let (res, returned_payload, returned_lock) =
        crate::blocking_io::run_blocking(op_name, move || {
            let res = f(&mut payload, &lock);
            Ok((res, payload, lock))
        })
        .await?;
    *lock_slot = Some(returned_lock);
    Ok((res, returned_payload))
}

#[cfg(unix)]
pub(crate) fn apply_safe_secret_open_flags(opts: &mut OpenOptions) {
    use std::os::unix::fs::OpenOptionsExt as _;
    opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
}

pub(crate) fn ensure_private_parent_dir(parent: &Path) -> Result<(), MlsStateError> {
    crate::hooks_state::ensure_private_parent_dir_shared(parent, "mls-state")
        .map_err(|e| MlsStateError::new(e.body.code, e.body.message))
}

pub(crate) fn sync_parent_dir(parent: &Path) -> Result<(), MlsStateError> {
    sync_dir(parent).map_err(|e| MlsStateError::new(ErrorCode::InternalError, e.to_string()))
}

/// Path of the durable restore-in-progress journal `<HGY_HOME>/.bba-bundle-unpack.in-progress`
/// sibling to `mls_state_path`.
#[must_use]
pub fn bundle_unpack_journal_path(mls_state_path: &Path) -> PathBuf {
    let parent = mls_state_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    parent.join(BUNDLE_UNPACK_IN_PROGRESS_FILENAME)
}

/// Safe caller global flags paired with whether `--mls-state` was already passed on argv, so
/// local state recovery commands stay bound to the actual keystore and MLS state path in use
/// (including when `HGY_MLS_STATE` selected a non-default state file).
#[derive(Debug, Clone, Default)]
pub(crate) struct StateRecoveryGlobals {
    pub(crate) cmd_globals: ResolvedCommandGlobals,
    pub(crate) explicit_mls_state_flag: bool,
}

impl StateRecoveryGlobals {
    /// Resolve safe caller globals inside a blocking worker from `opts`.
    #[must_use]
    pub(crate) fn resolve_blocking(opts: &GlobalOpts) -> Self {
        Self {
            cmd_globals: SafeCommandGlobalsInput::from_opts(opts).resolve_blocking(),
            explicit_mls_state_flag: opts.mls_state_path.is_some(),
        }
    }

    /// Construct from already-resolved caller globals and whether `--mls-state` was passed on argv.
    #[must_use]
    pub(crate) fn from_resolved(
        cmd_globals: ResolvedCommandGlobals,
        explicit_mls_state_flag: bool,
    ) -> Self {
        Self {
            cmd_globals,
            explicit_mls_state_flag,
        }
    }

    /// When `HGY_MLS_STATE` selected a non-default state path without an explicit `--mls-state`
    /// flag on argv, return `(Some("--mls-state <quoted>"), false)` so pasting the recovery
    /// command in a fresh shell acts on the exact state file in use; return `(None, true)` if the
    /// path cannot be printed safely.
    fn extra_env_mls_state_flag(&self, mls_state_path: &Path) -> (Option<String>, bool) {
        if self.explicit_mls_state_flag {
            return (None, false);
        }
        let Some((env_path, StatePathSetter::Variable)) = chosen_state_path(None) else {
            return (None, false);
        };
        if env_path != mls_state_path {
            return (None, false);
        }
        let default_mls =
            crate::hooks_config::default_bba_state_path_ignoring_hgy_home("mls-state.enc");
        if env_path == default_mls {
            return (None, false);
        }
        match format_explicit_path_flag("--mls-state", mls_state_path) {
            Ok(flag) => (Some(flag), false),
            Err(_) => (None, true),
        }
    }

    /// Format a local same-account recovery command (`hgy [<safe globals>] <tail>`), staying
    /// byte-for-byte bare under default settings.
    #[must_use]
    pub(crate) fn format_cmd(&self, mls_state_path: &Path, tail: &str) -> String {
        let (env_mls_flag, _) = self.extra_env_mls_state_flag(mls_state_path);
        match env_mls_flag {
            Some(flag) => format!("hgy {}{flag} {tail}", self.cmd_globals.prefix()),
            None => self.cmd_globals.format_cmd(tail),
        }
    }

    /// Emit the structured stderr warning if any active path flag had to be omitted.
    pub(crate) fn warn_if_omitted(&self, mls_state_path: &Path) {
        self.cmd_globals.warn_if_omitted();
        let (_, omitted_env_mls) = self.extra_env_mls_state_flag(mls_state_path);
        if omitted_env_mls {
            let message = "explicit --mls-state path was omitted from the suggested command because it is non-UTF-8 or contains control characters";
            let hint = "re-pass the same explicit path flags (or environment variables) when running the follow-up command";
            crate::stderr_out::emit_structured(
                crate::stderr_out::StderrLevel::Warn,
                None,
                message,
                Some(hint),
                &format!("note: {message}; {hint}"),
            );
        }
    }
}

/// Format a local recovery command bound to `recovery_globals` and `mls_state_path`, falling back
/// to bare `hgy <tail>` for library/test callers without CLI global flags.
#[must_use]
pub(crate) fn format_recovery_cmd(
    recovery_globals: Option<&StateRecoveryGlobals>,
    mls_state_path: &Path,
    tail: &str,
) -> String {
    match recovery_globals {
        Some(globals) => globals.format_cmd(mls_state_path, tail),
        None => format!("hgy {tail}"),
    }
}

/// Emit the omission warning once if `recovery_globals` had to omit any path flag.
pub(crate) fn warn_recovery_if_omitted(
    recovery_globals: Option<&StateRecoveryGlobals>,
    mls_state_path: &Path,
) {
    if let Some(globals) = recovery_globals {
        globals.warn_if_omitted(mls_state_path);
    }
}

/// Fail closed with `CONFLICT` (`retryable: false`, hint `bundle_unpack_interrupted`) if a prior
/// `hgy bundle unpack` was interrupted before removing its restore journal.
pub fn check_bundle_unpack_not_in_progress(mls_state_path: &Path) -> Result<(), MlsStateError> {
    check_bundle_unpack_not_in_progress_with_globals(mls_state_path, None)
}

/// [`check_bundle_unpack_not_in_progress`] carrying `recovery_globals` so the printed recovery
/// `bundle unpack --in <path>` command targets the caller's actual local state paths.
pub(crate) fn check_bundle_unpack_not_in_progress_with_globals(
    mls_state_path: &Path,
    recovery_globals: Option<&StateRecoveryGlobals>,
) -> Result<(), MlsStateError> {
    let journal = bundle_unpack_journal_path(mls_state_path);
    match std::fs::symlink_metadata(&journal) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Ok(_) => {
            warn_recovery_if_omitted(recovery_globals, mls_state_path);
            let unpack_cmd = format_recovery_cmd(
                recovery_globals,
                mls_state_path,
                "bundle unpack --in <path>",
            );
            Err(MlsStateError::new(
                ErrorCode::Conflict,
                format!(
                    "previous `hgy bundle unpack` was interrupted ({} is still present); re-run `{unpack_cmd}` cleanly before using MLS state",
                    journal.display()
                ),
            )
            .with_hint("bundle_unpack_interrupted")
            .with_retryable(false))
        }
        Err(e) => Err(MlsStateError::new(
            ErrorCode::InternalError,
            format!("stat bundle unpack journal {}: {e}", journal.display()),
        )),
    }
}

/// Strictly decode a decrypted `mls-state.enc` JSON/Postcard payload for verification inside
/// `hgy bundle unpack` before touching `HGY_HOME`.
pub(crate) fn decode_mls_state_sealed_bytes_for_bundle(
    raw_bytes: &[u8],
    passphrase: &[u8],
    label_path: &Path,
) -> Result<LocalMlsStateV2, MlsStateError> {
    let sealed: SealedKeystore = serde_json::from_slice(raw_bytes).map_err(|e| {
        MlsStateError::new(
            ErrorCode::InvalidInput,
            format!("parse bundled mls-state envelope: {e}"),
        )
        .with_hint("bundle_corrupt")
    })?;
    let plain = Zeroizing::new(open_mls_state(passphrase, &sealed).map_err(|e| {
        MlsStateError::new(
            ErrorCode::InvalidInput,
            format!("decrypt bundled mls-state failed: {e}"),
        )
        .with_hint("bundle_corrupt")
    })?);
    decode_mls_state_plain(label_path, &plain).map_err(|e| {
        MlsStateError::new(ErrorCode::InvalidInput, e.message).with_hint("bundle_corrupt")
    })
}

/// How a session waits for `.bba-mls-state.lock`, at most [`MLS_STATE_LOCK_TIMEOUT`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum LockWait {
    /// A command waits for its turn, at most this long.
    AtMost(Duration),
    /// Work that follows a finished command. Commands that wait for the lock go first.
    AfterOthers,
}

impl From<Option<Duration>> for LockWait {
    fn from(max_wait: Option<Duration>) -> Self {
        Self::AtMost(max_wait.unwrap_or(MLS_STATE_LOCK_TIMEOUT))
    }
}

/// Acquire the exclusive advisory OS lock on sibling `.bba-mls-state.lock`, refusing symlinks,
/// non-regular files, and group/world-accessible modes, with a [`MLS_STATE_LOCK_TIMEOUT`]
/// (20-second) bounded wait.
pub fn acquire_mls_state_lock(mls_state_path: &Path) -> Result<MlsStateLock, MlsStateError> {
    acquire_mls_state_lock_within(mls_state_path, MLS_STATE_LOCK_TIMEOUT)
}

/// Bounded variant of [`acquire_mls_state_lock`], capping `max_wait` at
/// [`MLS_STATE_LOCK_TIMEOUT`].
pub fn acquire_mls_state_lock_within(
    mls_state_path: &Path,
    max_wait: Duration,
) -> Result<MlsStateLock, MlsStateError> {
    acquire_mls_state_lock_as(mls_state_path, LockWait::AtMost(max_wait))
}

/// [`acquire_mls_state_lock`] with the given way to wait.
pub(crate) fn acquire_mls_state_lock_as(
    mls_state_path: &Path,
    how: LockWait,
) -> Result<MlsStateLock, MlsStateError> {
    let parent = mls_state_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    ensure_private_parent_dir(parent)?;
    let lock_path = parent.join(".bba-mls-state.lock");
    match std::fs::symlink_metadata(&lock_path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(MlsStateError::new(
                    ErrorCode::InvalidInput,
                    format!("refusing symlink mls-state lock {}", lock_path.display()),
                ));
            }
            if !meta.file_type().is_file() {
                return Err(MlsStateError::new(
                    ErrorCode::InvalidInput,
                    format!(
                        "mls-state lock {} must be a regular file",
                        lock_path.display()
                    ),
                ));
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => {
            return Err(MlsStateError::new(
                ErrorCode::InternalError,
                format!("stat mls-state lock {}: {e}", lock_path.display()),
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
    let file = opts.open(&lock_path).map_err(|e| {
        MlsStateError::new(
            ErrorCode::InternalError,
            format!("open mls-state lock {}: {e}", lock_path.display()),
        )
    })?;
    let meta = file.metadata().map_err(|e| {
        MlsStateError::new(
            ErrorCode::InternalError,
            format!("fstat mls-state lock {}: {e}", lock_path.display()),
        )
    })?;
    if !meta.file_type().is_file() {
        return Err(MlsStateError::new(
            ErrorCode::InvalidInput,
            format!(
                "mls-state lock {} must be a regular file",
                lock_path.display()
            ),
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = meta.permissions().mode() & 0o777;
        if mode & 0o177 != 0 {
            return Err(MlsStateError::new(
                ErrorCode::InvalidInput,
                format!(
                    "refusing insecure mls-state lock {} (mode {:04o}; expected 0600)",
                    lock_path.display(),
                    mode
                ),
            ));
        }
    }
    let (wait, locked) = match how {
        LockWait::AtMost(max_wait) => {
            let wait = max_wait.min(MLS_STATE_LOCK_TIMEOUT);
            (wait, wait_for_lock(&file, wait))
        }
        LockWait::AfterOthers => (
            MLS_STATE_LOCK_TIMEOUT,
            wait_for_lock_after_others(&file, MLS_STATE_LOCK_TIMEOUT),
        ),
    };
    let locked = locked.map_err(|e| {
        MlsStateError::new(
            ErrorCode::InternalError,
            format!("lock mls-state {}: {e}", lock_path.display()),
        )
    })?;
    if locked {
        return Ok(MlsStateLock { _file: file });
    }
    let msg = if wait == MLS_STATE_LOCK_TIMEOUT {
        format!(
            "timed out after {}s waiting for mls-state lock {}",
            MLS_STATE_LOCK_TIMEOUT.as_secs(),
            lock_path.display()
        )
    } else {
        format!(
            "timed out after {}ms waiting for mls-state lock {}",
            wait.as_millis(),
            lock_path.display()
        )
    };
    Err(MlsStateError::new(ErrorCode::Conflict, msg))
}

fn read_regular_mls_state_bytes(path: &Path) -> Result<Option<Zeroizing<Vec<u8>>>, MlsStateError> {
    let link_meta = match std::fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => {
            return Err(MlsStateError::new(
                ErrorCode::InternalError,
                format!("stat mls-state {}: {e}", path.display()),
            ));
        }
    };
    if link_meta.file_type().is_symlink() {
        return Err(MlsStateError::new(
            ErrorCode::InvalidInput,
            format!("refusing symlink mls-state {}", path.display()),
        ));
    }
    if !link_meta.file_type().is_file() {
        return Err(MlsStateError::new(
            ErrorCode::InvalidInput,
            format!("mls-state {} must be a regular file", path.display()),
        ));
    }
    let mut open_opts = OpenOptions::new();
    open_opts.read(true);
    #[cfg(unix)]
    apply_safe_secret_open_flags(&mut open_opts);
    let file = open_opts.open(path).map_err(|e| {
        MlsStateError::new(
            ErrorCode::InternalError,
            format!("open mls-state {}: {e}", path.display()),
        )
    })?;
    let meta = file.metadata().map_err(|e| {
        MlsStateError::new(
            ErrorCode::InternalError,
            format!("fstat mls-state {}: {e}", path.display()),
        )
    })?;
    if !meta.file_type().is_file() {
        return Err(MlsStateError::new(
            ErrorCode::InvalidInput,
            format!("mls-state {} must be a regular file", path.display()),
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
        if meta.dev() != link_meta.dev() || meta.ino() != link_meta.ino() {
            return Err(MlsStateError::new(
                ErrorCode::InvalidInput,
                format!("mls-state {} changed during open", path.display()),
            ));
        }
        let mode = meta.permissions().mode() & 0o777;
        if mode & 0o177 != 0 {
            return Err(MlsStateError::new(
                ErrorCode::InvalidInput,
                format!(
                    "refusing insecure mls-state {} (mode {:04o}; expected 0600)",
                    path.display(),
                    mode
                ),
            ));
        }
    }
    if meta.len() > MAX_MLS_STATE_FILE_BYTES {
        return Err(MlsStateError::new(
            ErrorCode::PayloadTooLarge,
            format!(
                "mls-state {} exceeds maximum size ({MAX_MLS_STATE_FILE_BYTES} bytes)",
                path.display()
            ),
        ));
    }
    let mut buf = Zeroizing::new(Vec::new());
    file.take(MAX_MLS_STATE_FILE_BYTES + 1)
        .read_to_end(&mut buf)
        .map_err(|e| {
            MlsStateError::new(
                ErrorCode::InternalError,
                format!("read mls-state {}: {e}", path.display()),
            )
        })?;
    if buf.len() as u64 > MAX_MLS_STATE_FILE_BYTES {
        return Err(MlsStateError::new(
            ErrorCode::PayloadTooLarge,
            format!(
                "mls-state {} exceeds maximum size ({MAX_MLS_STATE_FILE_BYTES} bytes)",
                path.display()
            ),
        ));
    }
    Ok(Some(buf))
}

impl LocalMlsStateV2 {
    /// Construct a fresh encrypted MLS state container (`schema_version = 2`) with a fresh random
    /// 32-byte `external_store_key`, bound strictly to `(agent_id, device_id, trusted_origin)` and
    /// initialized from a newly generated device-bound [`MlsAgentClient`].
    pub fn init_fresh(
        agent_id: &str,
        device_id: &str,
        trusted_origin: &str,
        device_signer: &RootIdentity,
    ) -> Result<(Self, MlsAgentClient), MlsStateError> {
        let agent_raw = parse_typed_id(IdKind::Agent, agent_id)
            .map_err(|e| MlsStateError::new(ErrorCode::InvalidIdPrefix, e.to_string()))?;
        let device_raw = parse_typed_id(IdKind::Device, device_id)
            .map_err(|e| MlsStateError::new(ErrorCode::InvalidIdPrefix, e.to_string()))?;
        let external_store_key = random_bytes::<EXTERNAL_STORE_KEY_LEN>()
            .map_err(|e| MlsStateError::new(ErrorCode::InternalError, e.to_string()))?;
        let client = MlsAgentClient::new_bound(agent_raw, device_raw, device_signer)
            .map_err(|e| MlsStateError::new(ErrorCode::InternalError, e.to_string()))?;
        let snap = client
            .export_client_core_snapshot()
            .map_err(|e| MlsStateError::new(ErrorCode::InternalError, e.to_string()))?;
        let state = Self {
            schema_version: MLS_STATE_SCHEMA_VERSION,
            agent_id: agent_id.to_string(),
            device_id: device_id.to_string(),
            trusted_origin: trusted_origin.to_string(),
            generation: 0,
            external_store_key,
            group_index_generation: 0,
            key_packages_uploaded: false,
            sig_keys_bytes: snap.sig_keys_bytes.clone(),
            credential_identity_bytes: snap.credential_identity_bytes.clone(),
            default_storage_entries: snap.default_storage_entries.clone(),
            welcome_receipts: Vec::new(),
            living_doc_snapshots: BTreeMap::new(),
            living_doc_policies: BTreeMap::new(),
            cached_messages: BTreeMap::new(),
            pending_commits: BTreeMap::new(),
            pending_scheduled_dm_requests: BTreeMap::new(),
            topic_receive_snapshots: BTreeMap::new(),
            pending_undecrypted_messages: BTreeMap::new(),
            welcome_transient_failures: BTreeMap::new(),
            cached_device_keys: BTreeMap::new(),
            pending_rejoin_groups: BTreeSet::new(),
            doc_rewrap_settled_epochs: BTreeMap::new(),
            pending_doc_rewrap_keys: BTreeSet::new(),
            unfiltered_read_watermarks: BTreeMap::new(),
            pending_forward_distance_msg_ids: BTreeSet::new(),
            pending_key_packages_upload: None,
            expired_undecrypted_notices: BTreeMap::new(),
            feed_catchup_printed_timer_ids: BTreeMap::new(),
            feed_cache_pins: BTreeMap::new(),
            latest_pins_dirty: false,
            commitment_cache_pins: super::commitment_pins::CommitmentCachePinsState::default(),
        };
        Ok((state, client))
    }

    /// Construct the core [`PersistedMlsClientSnapshot`] (`groups: Vec::new()`) for lazy
    /// reconstruction of [`MlsAgentClient`].
    #[must_use]
    pub fn to_client_core_snapshot(&self) -> PersistedMlsClientSnapshot {
        PersistedMlsClientSnapshot {
            sig_keys_bytes: self.sig_keys_bytes.clone(),
            credential_identity_bytes: self.credential_identity_bytes.clone(),
            default_storage_entries: self.default_storage_entries.clone(),
            groups: Vec::new(),
            welcome_receipts: self.welcome_receipts.clone(),
        }
    }

    /// Reconstruct the live device-bound [`MlsAgentClient`] (with zero group providers loaded yet
    /// — groups are loaded lazily on demand from `<mls-state>.groups/<dev_id>/<grp_id>.enc`),
    /// cryptographically verifying the stored MLS credential binds to `(agent_id, device_id)`
    /// under `device_signer`.
    pub fn build_client(
        &self,
        device_signer: &RootIdentity,
    ) -> Result<MlsAgentClient, MlsStateError> {
        let agent_raw = parse_typed_id(IdKind::Agent, &self.agent_id)
            .map_err(|e| MlsStateError::new(ErrorCode::InvalidIdPrefix, e.to_string()))?;
        let device_raw = parse_typed_id(IdKind::Device, &self.device_id)
            .map_err(|e| MlsStateError::new(ErrorCode::InvalidIdPrefix, e.to_string()))?;
        let snap = self.to_client_core_snapshot();
        MlsAgentClient::from_bound_snapshot(agent_raw, device_raw, device_signer, &snap).map_err(
            |e| {
                MlsStateError::new(
                    ErrorCode::InvalidInput,
                    format!(
                        "CONFLICT: mls-state.enc credential binding verification failed for this device ({e}); never share live MLS state across machines"
                    ),
                )
            },
        )
    }

    /// Capture the core non-group state of `client` (signing identity, unconsumed KeyPackages, and
    /// Welcome receipts) into `self` prior to saving `mls-state.enc`.
    pub fn apply_core_snapshot(&mut self, snap: &PersistedMlsClientSnapshot) {
        self.sig_keys_bytes = snap.sig_keys_bytes.clone();
        self.credential_identity_bytes = snap.credential_identity_bytes.clone();
        self.default_storage_entries = snap.default_storage_entries.clone();
        self.welcome_receipts = snap.welcome_receipts.clone();
    }

    pub fn sync_core_from_client(&mut self, client: &MlsAgentClient) -> Result<(), MlsStateError> {
        let snap = client
            .export_client_core_snapshot()
            .map_err(|e| MlsStateError::new(ErrorCode::InternalError, e.to_string()))?;
        self.apply_core_snapshot(&snap);
        Ok(())
    }
}

/// Strictly decode `LocalMlsStateV2` (`schema_version = 2`) with exact Postcard decoding and zero
/// legacy v1 fallback. Older `schema_version != 2` files fail closed with `ErrorCode::InvalidInput`
/// (CLI exit code `2`) naming the exact local file path to remove.
pub(crate) fn decode_mls_state_plain(
    path: &Path,
    plain: &[u8],
) -> Result<LocalMlsStateV2, MlsStateError> {
    decode_mls_state_plain_with_globals(path, plain, None)
}

fn decode_mls_state_plain_with_globals(
    path: &Path,
    plain: &[u8],
    recovery_globals: Option<&StateRecoveryGlobals>,
) -> Result<LocalMlsStateV2, MlsStateError> {
    if let Ok((found_ver, _)) = postcard::take_from_bytes::<u16>(plain)
        && found_ver != MLS_STATE_SCHEMA_VERSION
    {
        warn_recovery_if_omitted(recovery_globals, path);
        let sync_cmd = format_recovery_cmd(recovery_globals, path, "group sync-mls");
        return Err(MlsStateError::new(
            ErrorCode::InvalidInput,
            format!(
                "unsupported local MLS state schema_version {found_ver} at {} (expected schema_version {MLS_STATE_SCHEMA_VERSION}); remove {} (and any sibling *.groups directory) and run `{sync_cmd}` to initialize fresh local MLS state",
                path.display(),
                path.display(),
            ),
        ));
    }
    let (state, trailing) = postcard::take_from_bytes::<LocalMlsStateV2>(plain).map_err(|err| {
        warn_recovery_if_omitted(recovery_globals, path);
        let sync_cmd = format_recovery_cmd(recovery_globals, path, "group sync-mls");
        MlsStateError::new(
            ErrorCode::InvalidInput,
            format!(
                "corrupt or incompatible local MLS state at {} (expected schema_version {MLS_STATE_SCHEMA_VERSION}): {err}; remove {} (and any sibling *.groups directory) and run `{sync_cmd}` to initialize fresh local MLS state",
                path.display(),
                path.display(),
            ),
        )
    })?;
    if !trailing.is_empty() {
        warn_recovery_if_omitted(recovery_globals, path);
        let sync_cmd = format_recovery_cmd(recovery_globals, path, "group sync-mls");
        return Err(MlsStateError::new(
            ErrorCode::InvalidInput,
            format!(
                "corrupt local MLS state at {} ({} unexpected trailing byte(s)); remove {} (and any sibling *.groups directory) and run `{sync_cmd}` to initialize fresh local MLS state",
                path.display(),
                trailing.len(),
                path.display(),
            ),
        ));
    }
    if state.schema_version != MLS_STATE_SCHEMA_VERSION {
        warn_recovery_if_omitted(recovery_globals, path);
        let sync_cmd = format_recovery_cmd(recovery_globals, path, "group sync-mls");
        return Err(MlsStateError::new(
            ErrorCode::InvalidInput,
            format!(
                "unsupported local MLS state schema_version {} at {} (expected schema_version {MLS_STATE_SCHEMA_VERSION}); remove {} (and any sibling *.groups directory) and run `{sync_cmd}` to initialize fresh local MLS state",
                state.schema_version,
                path.display(),
                path.display(),
            ),
        ));
    }
    Ok(state)
}

/// Loaded single-device local MLS state bundle returned by [`load_or_init_mls_state`].
pub struct LoadedMlsState {
    pub state: LocalMlsStateV2,
    pub group_store: MlsGroupStore,
    pub group_index: ChannelGroupIndexFileV1,
    pub client: MlsAgentClient,
    pub existed: bool,
}

impl LoadedMlsState {
    /// Lazily load one group (`<grp_id>.enc` + optional `.secrets.enc` overlay) into `self.client`.
    pub fn load_channel_group(
        &mut self,
        channel_id: &str,
    ) -> Result<Option<MlsGroup>, MlsStateError> {
        let (grp, _reconciled) = self.group_store.load_group_lazy(
            &mut self.group_index,
            &mut self.client,
            channel_id,
        )?;
        Ok(grp)
    }

    /// Evict a group's in-memory OpenMLS provider when it is already persisted in `group_index`
    /// with the same `group_id` and has no unsaved dirty keys.
    pub fn evict_clean_channel_group(
        &mut self,
        channel_group_ids: &BTreeMap<String, Vec<u8>>,
        channel_id: &str,
    ) -> Result<bool, MlsStateError> {
        MlsGroupStore::evict_clean_group_if_indexed(
            &self.group_index,
            &mut self.client,
            channel_group_ids,
            channel_id,
        )
    }

    /// Persist dirty groups held in an external [`MlsAgentClient`] alongside `index.enc` and
    /// `mls-state.enc` in crash-safe order under `lock`.
    pub fn persist_groups_with_client_locked(
        &mut self,
        client: &MlsAgentClient,
        channel_group_ids: &BTreeMap<String, Vec<u8>>,
        passphrase: &[u8],
        now_ms: u64,
        lock: &MlsStateLock,
    ) -> Result<(), MlsStateError> {
        let mut index_dirty = false;
        self.group_store.persist_dirty_groups_and_state(
            &mut self.state,
            &mut self.group_index,
            &mut index_dirty,
            client,
            channel_group_ids,
            &[],
            passphrase,
            now_ms,
            lock,
        )
    }

    /// Persist dirty groups held in `self.client` alongside `index.enc` and `mls-state.enc` in
    /// crash-safe order under `lock`.
    pub fn persist_self_groups_locked(
        &mut self,
        channel_group_ids: &BTreeMap<String, Vec<u8>>,
        passphrase: &[u8],
        now_ms: u64,
        lock: &MlsStateLock,
    ) -> Result<(), MlsStateError> {
        let mut index_dirty = false;
        self.group_store.persist_dirty_groups_and_state(
            &mut self.state,
            &mut self.group_index,
            &mut index_dirty,
            &self.client,
            channel_group_ids,
            &[],
            passphrase,
            now_ms,
            lock,
        )
    }
}

/// Hint code of the refusal to open an `mls-state.enc` that another device wrote, or that was
/// written for another origin. Code that must tell this case from a broken state file compares
/// the code, never the message.
pub(crate) const MLS_STATE_OTHER_DEVICE_OR_ORIGIN_HINT: &str = "mls_state_other_device_or_origin";

/// Whether `err` is the local refusal to open an MLS state that belongs to another device or
/// origin.
pub(crate) fn is_mls_state_of_other_device_or_origin(err: &crate::CliError) -> bool {
    !err.parsed_from_api_error
        && err.body.hint.as_deref() == Some(MLS_STATE_OTHER_DEVICE_OR_ORIGIN_HINT)
}

/// Load an existing encrypted `mls-state.enc` (`schema_version = 2`) and its sibling
/// `<mls-state>.groups/<dev_id>/index.enc` OR initialize a fresh in-memory state if missing,
/// strictly verifying `(agent_id, device_id, trusted_origin)` AND cryptographic MLS credential
/// binding against `device_signer`. Per-group `<grp_id>.enc` files remain unloaded until requested
/// lazily via `group_store.load_group_lazy`. Caller MUST hold [`MlsStateLock`] across load +
/// mutate + save.
#[allow(
    clippy::too_many_arguments,
    reason = "verifies device identity, origin, passphrase, signer, wall-clock time, and advisory lock on load"
)]
pub fn load_or_init_mls_state(
    path: &Path,
    passphrase: &[u8],
    expected_agent_id: &str,
    expected_device_id: &str,
    expected_origin: &str,
    device_signer: &RootIdentity,
    now_ms: u64,
    lock: &MlsStateLock,
) -> Result<LoadedMlsState, MlsStateError> {
    load_or_init_mls_state_with_globals(
        path,
        passphrase,
        expected_agent_id,
        expected_device_id,
        expected_origin,
        device_signer,
        now_ms,
        lock,
        None,
    )
}

/// [`load_or_init_mls_state`] carrying `recovery_globals` so load, index-reconcile, and save
/// recovery hints stay bound to the caller's actual local state paths.
#[allow(
    clippy::too_many_arguments,
    reason = "verifies device identity, origin, passphrase, signer, wall-clock time, advisory lock, and safe recovery globals on load"
)]
pub(crate) fn load_or_init_mls_state_with_globals(
    path: &Path,
    passphrase: &[u8],
    expected_agent_id: &str,
    expected_device_id: &str,
    expected_origin: &str,
    device_signer: &RootIdentity,
    now_ms: u64,
    lock: &MlsStateLock,
    recovery_globals: Option<&StateRecoveryGlobals>,
) -> Result<LoadedMlsState, MlsStateError> {
    let existing = open_existing_state(
        path,
        passphrase,
        expected_agent_id,
        expected_device_id,
        expected_origin,
        recovery_globals,
    )?;
    let Some(mut state) = existing else {
        let (mut state, client) = LocalMlsStateV2::init_fresh(
            expected_agent_id,
            expected_device_id,
            expected_origin,
            device_signer,
        )?;
        let group_store = MlsGroupStore::from_state(path, &state)?
            .with_recovery_globals(recovery_globals.cloned().map(Arc::new));
        let group_index =
            group_store.load_or_reconcile_index(&mut state, passphrase, now_ms, false, lock)?;
        return Ok(LoadedMlsState {
            state,
            group_store,
            group_index,
            client,
            existed: false,
        });
    };
    let group_store = MlsGroupStore::from_state(path, &state)?
        .with_recovery_globals(recovery_globals.cloned().map(Arc::new));
    // Feed pins and DM commitment pins live beside the state, never in it: load them before any
    // core-transaction recovery, which carries them across the state it restores, so neither its
    // save nor the first prune evicts a pinned row.
    state.feed_cache_pins = group_store.read_feed_pins();
    state.commitment_cache_pins = group_store.read_commitment_pins(now_ms);
    // Finish or roll back any interrupted cross-file core transaction (`core-tx.enc`) BEFORE
    // pruning caches, building `MlsAgentClient`, or reconciling `index.enc` so cached decrypted
    // ordinary messages and `unfiltered_read_watermarks` are never lost when a crash occurred
    // after advancing `.secrets.enc`, `<grp>.enc`, or `index.enc` and before renaming
    // `mls-state.enc`.
    let _ = group_store.recover_pending_core_tx(&mut state, passphrase, device_signer, lock)?;
    state.prune_cached_messages(now_ms);
    state.prune_pending_scheduled_dm_requests(now_ms);
    state.prune_expired_pending_undecrypted_messages(now_ms);
    let client = state.build_client(device_signer)?;
    let group_index =
        group_store.load_or_reconcile_index(&mut state, passphrase, now_ms, true, lock)?;

    // Determine active groups directly from `index.enc` metadata without opening any `<grp>.enc`.
    let active_channels: BTreeSet<String> = group_index
        .groups
        .iter()
        .filter(|(_, entry)| entry.is_active && !entry.forgetting)
        .map(|(chn_id, _)| canonical_channel_cache_id(chn_id))
        .collect();
    let cleared_stale_marks =
        state.clear_pending_doc_rewraps_for_inactive_channels(&active_channels);
    if cleared_stale_marks > 0 {
        crate::cli_eprintln!(
            "hgy doc: cleared {cleared_stale_marks} awaiting-rewrap mark(s) for inactive or removed groups on load"
        );
    }
    let trimmed_unpinned_docs = state.prune_unpinned_doc_cache_to_bounds();
    if trimmed_unpinned_docs > 0 {
        crate::cli_eprintln!(
            "hgy doc: trimmed {trimmed_unpinned_docs} unpinned local doc cache entr(ies) on load to stay within the 12 MiB local doc cache cap (all active awaiting-rewrap docs preserved)"
        );
    }
    Ok(LoadedMlsState {
        state,
        group_store,
        group_index,
        client,
        existed: true,
    })
}

/// The agent whose state a command opens, and what names the file.
pub(crate) struct StateOwner<'a> {
    pub(crate) explicit_path: Option<&'a Path>,
    pub(crate) keystore_path: &'a Path,
    pub(crate) passphrase: &'a [u8],
    pub(crate) agent_id: &'a str,
    pub(crate) device_id: &'a str,
    pub(crate) origin: &'a str,
    pub(crate) recovery_globals: Option<&'a StateRecoveryGlobals>,
}

impl StateOwner<'_> {
    /// When the file wasn't this agent's: say what named it, and how the agent gets to its own.
    ///
    /// In a new file an agent has no groups and remembers nobody. The agent can have a file under any
    /// name, which `hgy` doesn't know. So the way to that one comes first, and a path for a new file is
    /// only for an agent that has none.
    pub(crate) fn explain(&self, mut err: MlsStateError) -> MlsStateError {
        let Some(foreign) = err.foreign.clone() else {
            return err;
        };
        let beside = state_path_beside(self.keystore_path);
        let setter = chosen_state_path(self.explicit_path)
            .filter(|(path, _)| *path != beside)
            .map(|(_, setter)| setter);
        let what = match (setter, foreign) {
            (None, ForeignState::Of(_)) => {
                "Two agents have their keystores in one folder.".to_string()
            }
            (None, ForeignState::Unreadable) => {
                "If the keystore of another agent is in the same folder, this file is that agent's."
                    .to_string()
            }
            (Some(setter), ForeignState::Of(_)) => format!("{} names that file.", setter.name()),
            (Some(setter), ForeignState::Unreadable) => format!(
                "{} names this file, which can be another agent's.",
                setter.name()
            ),
        };
        let way_out = match setter {
            None => Self::own_file_or_new(&self.new_path(&beside)),
            Some(setter) => match self.open(&beside) {
                Ok(None) => Self::own_file_or_new(&beside),
                Err(err) if err.foreign.is_some() => format!(
                    "The state file beside this agent's keystore isn't this agent's either. {}",
                    Self::own_file_or_new(&self.new_path(&beside))
                ),
                // The option also wins over the variable, when both name the other agent's file.
                Ok(Some(_)) | Err(_) => {
                    let then = match setter {
                        StatePathSetter::Flag => "",
                        StatePathSetter::Variable => {
                            " Unset `HGY_MLS_STATE` for the commands after it."
                        }
                    };
                    format!(
                        "This agent's own state file is beside its keystore. Run the same command again with {}.{then}",
                        state_option(&beside)
                    )
                }
            },
        };
        err.message = format!(
            "{}. {what} {way_out} Nothing is lost: this agent's keystore and the other agent's state stay as they are",
            err.message
        );
        err
    }

    fn new_path(&self, beside: &Path) -> PathBuf {
        beside.with_file_name(format!("mls-state-{}.enc", self.agent_id))
    }

    fn own_file_or_new(new: &Path) -> String {
        format!(
            "Each agent needs a state file of its own. If this agent already has one, run the same command again with `--mls-state <path of that file>`. If it has none yet, use {}. Pass the same path in every command of this agent.",
            state_option(new)
        )
    }

    fn open(&self, path: &Path) -> Result<Option<LocalMlsStateV2>, MlsStateError> {
        open_existing_state(
            path,
            self.passphrase,
            self.agent_id,
            self.device_id,
            self.origin,
            self.recovery_globals,
        )
    }
}

/// The option that names this state file, ready to paste into a shell.
fn state_option(path: &Path) -> String {
    format!(
        "`--mls-state {}`",
        posix_shell_quote_if_needed(&path.to_string_lossy())
    )
}

/// The state at `path`, when there is one. It must belong to this device and this server address.
fn open_existing_state(
    path: &Path,
    passphrase: &[u8],
    expected_agent_id: &str,
    expected_device_id: &str,
    expected_origin: &str,
    recovery_globals: Option<&StateRecoveryGlobals>,
) -> Result<Option<LocalMlsStateV2>, MlsStateError> {
    check_bundle_unpack_not_in_progress_with_globals(path, recovery_globals)?;
    let Some(raw_bytes) = read_regular_mls_state_bytes(path)? else {
        return Ok(None);
    };
    let sealed: SealedKeystore = serde_json::from_slice(&raw_bytes).map_err(|e| {
        MlsStateError::new(
            ErrorCode::InvalidInput,
            format!("parse mls-state envelope {}: {e}", path.display()),
        )
    })?;
    let plain = Zeroizing::new(open_mls_state(passphrase, &sealed).map_err(|e| {
        MlsStateError::new(
            ErrorCode::Unauthorized,
            format!(
                "decrypt mls-state {} failed (wrong passphrase, corrupted file, or keystore/mls-state AAD mismatch): {e}",
                path.display()
            ),
        )
        .about(ForeignState::Unreadable)
    })?);
    let state = decode_mls_state_plain_with_globals(path, &plain, recovery_globals)?;
    if state.agent_id != expected_agent_id {
        return Err(MlsStateError::new(
            ErrorCode::InvalidInput,
            format!(
                "CONFLICT: the state file {} belongs to another agent, `{}`",
                path.display(),
                state.agent_id
            ),
        )
        .with_hint(MLS_STATE_OTHER_DEVICE_OR_ORIGIN_HINT)
        .about(ForeignState::Of(state.agent_id.clone())));
    }
    if state.device_id != expected_device_id || state.trusted_origin != expected_origin {
        warn_recovery_if_omitted(recovery_globals, path);
        let sync_group_cmd = format_recovery_cmd(recovery_globals, path, "group sync-mls <grp_id>");
        let sync_cmd = format_recovery_cmd(recovery_globals, path, "group sync-mls");
        return Err(MlsStateError::new(
            ErrorCode::InvalidInput,
            format!(
                "CONFLICT: mls-state.enc belongs to a different device or origin; never share live MLS state across machines (after rotating a device with `hgy device recover`, move or remove the old mls-state.enc — or pass --mls-state <new-path> — then run `{sync_group_cmd}` for each prior group or `{sync_cmd}` to upload KeyPackages and process new Welcomes)"
            ),
        )
        .with_hint(MLS_STATE_OTHER_DEVICE_OR_ORIGIN_HINT));
    }
    Ok(Some(state))
}

/// This device's file of remembered keys, for a command without an MLS session. `None` while there is
/// no state or no such file yet: opening a session makes both.
///
/// The key of the file is in `mls-state.enc`. It is read without the lock of the state, which a
/// long read of a group can hold for minutes: the file is replaced by a rename, and its key never
/// changes.
pub(crate) fn open_remembered_keys(
    owner: &StateOwner<'_>,
) -> Result<Option<RememberedKeysStore>, MlsStateError> {
    let path = resolve_mls_state_path(owner.explicit_path, owner.keystore_path);
    let state = owner.open(&path).map_err(|err| owner.explain(err))?;
    let Some(state) = state else {
        return Ok(None);
    };
    let store = MlsGroupStore::from_state(&path, &state)?.remembered_keys();
    let is_there = matches!(store.read()?, StoredKeys::Ours(_));
    Ok(is_there.then_some(store))
}

/// Read this device's file of remembered keys without taking `.bba-mls-state.lock` and without
/// creating or repairing any file.
///
/// Returns `Ok(None)` only when neither `mls-state.enc` nor `remembered-keys.enc` exists yet.
/// Returns `Err` when an existing `mls-state.enc` or `remembered-keys.enc` cannot be read or is
/// damaged, so callers never mistake an unreadable file for an empty (unconfirmed) memory.
pub(crate) fn read_remembered_keys_readonly(
    owner: &StateOwner<'_>,
) -> Result<Option<super::RememberedKeysFileV1>, MlsStateError> {
    let path = resolve_mls_state_path(owner.explicit_path, owner.keystore_path);
    let state = owner.open(&path).map_err(|err| owner.explain(err))?;
    let Some(state) = state else {
        return Ok(None);
    };
    let store = MlsGroupStore::from_state(&path, &state)?.remembered_keys();
    match store.read()? {
        StoredKeys::Ours(file) => Ok(Some(*file)),
        StoredKeys::Missing => Ok(None),
        StoredKeys::Unusable => Err(MlsStateError::new(
            ErrorCode::InternalError,
            "remembered keys file is unreadable or damaged",
        )),
    }
}

/// Pre-seal disposable cache trimming shared between `core-tx.enc` staging and
/// [`save_mls_state_locked`] so both containers carry identical bounded plaintext payloads.
pub(crate) fn trim_state_for_core_budget(
    state: &mut LocalMlsStateV2,
) -> Result<(u64, Zeroizing<Vec<u8>>), MlsStateError> {
    // Normal saves target 63 MiB, reserving 1 MiB exclusively for emergency commit headers when
    // `pending_commits` is non-empty (up to the 64 MiB hard ceiling).
    let effective_file_limit = if state.pending_commits.is_empty() {
        NORMAL_MLS_STATE_FILE_BYTES
    } else {
        MAX_MLS_STATE_FILE_BYTES
    };
    // Evict disposable caches in size-aware batches (topic receive checkpoints, cached decrypted
    // messages, refetchable priority-0 pending rows, refetchable device keys, and unpinned
    // living-doc caches) BEFORE Argon2id sealing whenever the base64-expanded sealed JSON envelope
    // would risk exceeding the ceiling, and repeat after sealing if exact JSON bytes still exceed
    // it. Awaiting-rewrap docs and irreplaceable disappearing pending rows are never dropped.
    let max_safe_plain_bytes: usize = ((effective_file_limit - 2048) * 3 / 4) as usize;
    let mut plain = Zeroizing::new(postcard::to_allocvec(state).map_err(|e| {
        MlsStateError::new(
            ErrorCode::InternalError,
            format!("serialize mls-state: {e}"),
        )
    })?);
    while plain.len() > max_safe_plain_bytes {
        let excess = plain.len() - max_safe_plain_bytes;
        if state.evict_disposables_for_state_budget(excess) == 0 {
            break;
        }
        plain = Zeroizing::new(postcard::to_allocvec(state).map_err(|e| {
            MlsStateError::new(
                ErrorCode::InternalError,
                format!("serialize mls-state: {e}"),
            )
        })?);
    }
    Ok((effective_file_limit, plain))
}

/// Atomically persist `state` into `path` via a fresh unpredictable sibling temp file
/// (`.bba-mls-state-<16hex>.tmp`, `create_new(true)`, `0o600`, `sync_all`, atomic `rename`,
/// parent dir `fsync`). Caller MUST hold [`MlsStateLock`].
/// Persist `state` (`schema_version = 2`) atomically with `0o600` sibling temp file + `fsync` +
/// rename + parent dir `fsync`, refusing any direct write while an unrecovered `core-tx.enc`
/// exists for this device so a poisoned session or direct caller can never advance `mls-state.enc`
/// out of band across a partial cross-file commit.
pub fn save_mls_state_locked(
    path: &Path,
    passphrase: &[u8],
    state: &mut LocalMlsStateV2,
    lock: &MlsStateLock,
) -> Result<(), MlsStateError> {
    save_mls_state_locked_with_globals(path, passphrase, state, lock, None)
}

/// [`save_mls_state_locked`] carrying `recovery_globals` so 64 MiB ceiling drain hints stay
/// bound to the caller's actual local state paths.
pub(crate) fn save_mls_state_locked_with_globals(
    path: &Path,
    passphrase: &[u8],
    state: &mut LocalMlsStateV2,
    lock: &MlsStateLock,
    recovery_globals: Option<&StateRecoveryGlobals>,
) -> Result<(), MlsStateError> {
    if let Ok(canon_dev) = canonical_device_id(&state.device_id) {
        let core_tx_path = groups_root_dir(path).join(canon_dev).join("core-tx.enc");
        match std::fs::symlink_metadata(&core_tx_path) {
            Ok(_) => {
                return Err(MlsStateError::new(
                    ErrorCode::InternalError,
                    format!(
                        "unrecovered local MLS core transaction {} exists on disk; refusing direct mls-state.enc write — reopen hgy to recover cleanly",
                        core_tx_path.display()
                    ),
                ));
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => {
                return Err(MlsStateError::new(
                    ErrorCode::InternalError,
                    format!("stat {}: {e}", core_tx_path.display()),
                ));
            }
        }
    }
    save_mls_state_core_locked_with_globals(path, passphrase, state, lock, recovery_globals)
}

/// Internal atomic writer for `mls-state.enc`, called by [`save_mls_state_locked`], Phase 5 of
/// `MlsGroupStore::persist_dirty_groups_and_state`, `MlsGroupStore::recover_pending_core_tx`, and
/// replacement-device staging.
pub(crate) fn save_mls_state_core_locked(
    path: &Path,
    passphrase: &[u8],
    state: &mut LocalMlsStateV2,
    lock: &MlsStateLock,
) -> Result<(), MlsStateError> {
    save_mls_state_core_locked_with_globals(path, passphrase, state, lock, None)
}

pub(crate) fn save_mls_state_core_locked_with_globals(
    path: &Path,
    passphrase: &[u8],
    state: &mut LocalMlsStateV2,
    _lock: &MlsStateLock,
    recovery_globals: Option<&StateRecoveryGlobals>,
) -> Result<(), MlsStateError> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    ensure_private_parent_dir(parent)?;

    let prev_generation = state.generation;
    state.generation = prev_generation.saturating_add(1);
    let write_and_rename = (|| -> Result<(), MlsStateError> {
        let encoded = loop {
            let (effective_file_limit, plain) = trim_state_for_core_budget(state)?;
            let sealed = seal_mls_state(passphrase, &plain)
                .map_err(|e| MlsStateError::new(ErrorCode::InternalError, e.to_string()))?;
            let candidate = serde_json::to_vec(&sealed).map_err(|e| {
                MlsStateError::new(
                    ErrorCode::InternalError,
                    format!("serialize sealed mls-state envelope: {e}"),
                )
            })?;
            if candidate.len() as u64 <= effective_file_limit {
                break candidate;
            }
            let excess_plain =
                (((candidate.len() as u64 - effective_file_limit) * 3) / 4 + 4096) as usize;
            if state.evict_disposables_for_state_budget(excess_plain) == 0 {
                let pending_rows: usize = state
                    .pending_undecrypted_messages
                    .values()
                    .map(Vec::len)
                    .sum();
                let pending_docs = state.pending_doc_rewrap_keys.len();
                let mut drain_hints: Vec<String> = Vec::new();
                let hook_deferred_rows: usize = state
                    .pending_undecrypted_messages
                    .values()
                    .flatten()
                    .filter(|m| m.hook_deferred)
                    .count();
                if hook_deferred_rows > 0 || pending_rows > 0 || pending_docs > 0 {
                    warn_recovery_if_omitted(recovery_globals, path);
                }
                if hook_deferred_rows > 0 {
                    let group_read_cmd =
                        format_recovery_cmd(recovery_globals, path, "group read <grp_id>");
                    let dm_read_cmd =
                        format_recovery_cmd(recovery_globals, path, "dm read <dm_id>");
                    let feed_read_cmd =
                        format_recovery_cmd(recovery_globals, path, "feed read <name>");
                    drain_hints.push(format!(
                        "{hook_deferred_rows} message(s) wait for your [post_decrypt] hook: fix the hook, then read their group (`{group_read_cmd}` / `{dm_read_cmd}`) or the feed that holds them (`{feed_read_cmd}`)"
                    ));
                }
                if pending_rows > 0 {
                    let group_read_cmd =
                        format_recovery_cmd(recovery_globals, path, "group read <grp_id>");
                    let dm_read_cmd =
                        format_recovery_cmd(recovery_globals, path, "dm read <dm_id>");
                    let chns: Vec<&str> = state
                        .pending_undecrypted_messages
                        .keys()
                        .take(4)
                        .map(|chn| crate::text_fence::plain_typed_id(IdKind::Channel, chn))
                        .collect();
                    drain_hints.push(format!(
                        "drain {pending_rows} pending undecrypted message(s) via unfiltered `{group_read_cmd}` / `{dm_read_cmd}` (groups: {})",
                        chns.join(", ")
                    ));
                }
                if pending_docs > 0 {
                    let sync_cmd =
                        format_recovery_cmd(recovery_globals, path, "group sync-mls <grp_id>");
                    let chns = state.channels_with_pending_doc_rewraps();
                    let preview: Vec<&str> = chns
                        .iter()
                        .take(4)
                        .map(|chn| crate::text_fence::plain_typed_id(IdKind::Channel, chn))
                        .collect();
                    drain_hints.push(format!(
                        "settle {pending_docs} awaiting-rewrap doc(s) via `{sync_cmd}` (groups: {})",
                        preview.join(", ")
                    ));
                }
                let suffix = if drain_hints.is_empty() {
                    " (mls-state.enc ceiling reached)".to_string()
                } else {
                    format!("; to free space: {}", drain_hints.join("; "))
                };
                return Err(MlsStateError::new(
                    ErrorCode::PayloadTooLarge,
                    format!(
                        "refusing to write mls-state exceeding maximum size ({} > {effective_file_limit} bytes){suffix}",
                        candidate.len()
                    ),
                ));
            }
        };

        rename_into_place(path, ".bba-mls-state-", &encoded).map_err(|e| {
            MlsStateError::new(ErrorCode::InternalError, format!("save mls-state: {e}"))
        })
    })();
    if let Err(err) = write_and_rename {
        state.generation = prev_generation;
        return Err(err);
    }
    sync_parent_dir(parent)?;
    Ok(())
}

/// Under `.bba-mls-state.lock`, verify that `path` belongs strictly to
/// `(expected_old_agent_id, expected_old_device_id, expected_origin)` before moving it aside to
/// a timestamped `.pre-recover-*.bak` backup and writing a fresh `LocalMlsStateV2` bound to the
/// replacement device carrying forward `pending_rejoin_groups` (and cached public device keys).
///
/// The previous device's `<mls-state>.groups/<old_device_id>/` directory stays untouched and
/// paired with the `.pre-recover-*.bak` backup (zero directory rename needed).
///
/// Foreign or un-decryptable files are left completely untouched (`LeftUntouchedForeign`). Lock
/// timeouts, I/O read failures, rename failures, or fresh-state write failures are returned as
/// explicit `Err(MlsStateError)` and never silently swallowed.
#[allow(
    clippy::too_many_arguments,
    reason = "verifies old-device ownership and initializes fresh replacement-device MLS state atomically under lock"
)]
pub fn rotate_mls_state_for_device_recovery(
    path: &Path,
    old_passphrase: &[u8],
    expected_old_agent_id: &str,
    expected_old_device_id: &str,
    expected_origin: &str,
    new_passphrase: &[u8],
    new_agent_id: &str,
    new_device_id: &str,
    new_device_signer: &RootIdentity,
    now_ms: u64,
) -> Result<MlsStateRotationOutcome, MlsStateError> {
    let lock = acquire_mls_state_lock(path)?;
    let Some(raw_bytes) = read_regular_mls_state_bytes(path)? else {
        // Even when `mls-state.enc` was not yet created on the old device, `hgy watch` may have
        // written an owned `<mls-state>.burned-watch.enc` spool beside it; rotate it aside so the
        // replacement device never hits a spool identity mismatch on the same path.
        let suffix = expected_old_device_id.replace(['/', '\\', ':'], "_");
        let rand_tag = random_bytes::<4>()
            .map(|b| format!("{:02x}{:02x}{:02x}{:02x}", b[0], b[1], b[2], b[3]))
            .unwrap_or_else(|_| "00000000".to_string());
        let backup_name = format!(
            "{}.pre-recover-{suffix}-{now_ms}-{rand_tag}.bak",
            path.file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("mls-state.enc"),
        );
        let backup_path = path.with_file_name(backup_name);
        let _ = super::burned_spool::rotate_burned_watch_spool_if_owned(
            path,
            old_passphrase,
            expected_old_agent_id,
            expected_old_device_id,
            expected_origin,
            &backup_path,
        )
        .map_err(|e| MlsStateError::new(ErrorCode::InternalError, e))?;
        return Ok(MlsStateRotationOutcome::NotPresent);
    };
    let sealed: SealedKeystore = match serde_json::from_slice(&raw_bytes) {
        Ok(s) => s,
        Err(_) => {
            return Ok(MlsStateRotationOutcome::LeftUntouchedForeign {
                reason: "file is not a valid sealed mls-state envelope".to_string(),
            });
        }
    };
    let plain = match open_mls_state(old_passphrase, &sealed) {
        Ok(p) => Zeroizing::new(p),
        Err(_) => {
            return Ok(MlsStateRotationOutcome::LeftUntouchedForeign {
                reason: "could not be decrypted with the replaced keystore passphrase (likely belongs to another keystore)".to_string(),
            });
        }
    };
    let old_state = match decode_mls_state_plain(path, &plain) {
        Ok(s) => s,
        Err(e) => {
            return Ok(MlsStateRotationOutcome::LeftUntouchedForeign { reason: e.message });
        }
    };
    if old_state.agent_id != expected_old_agent_id
        || old_state.device_id != expected_old_device_id
        || old_state.trusted_origin != expected_origin
    {
        return Ok(MlsStateRotationOutcome::LeftUntouchedForeign {
            reason: format!(
                "belongs to agent {} device {} on {} (not replaced device {})",
                old_state.agent_id,
                old_state.device_id,
                old_state.trusted_origin,
                expected_old_device_id
            ),
        });
    }

    // Carry forward ONLY groups whose local OpenMLS state is still active (never auto-rejoining
    // inactive/forgetting groups the previous device had been removed from) plus any already-queued
    // `pending_rejoin_groups` from a prior chained rotation. Fail closed if the previous device's
    // group store is corrupt, wrong-key, rolled back, or missing when indexed groups existed; if
    // only `index.enc` is missing, rebuild the active group list read-only from verified
    // `<grp>.enc` files without mutating `<old_device_id>/`.
    let old_store = MlsGroupStore::from_state(path, &old_state)?;
    let mut prior_channels: BTreeSet<String> = BTreeSet::new();
    for chn in old_store.collect_active_groups_for_rotation(&old_state)? {
        if prior_channels.len() >= MAX_PENDING_REJOIN_CHANNELS {
            break;
        }
        prior_channels.insert(canonical_channel_cache_id(&chn));
    }
    for chn in &old_state.pending_rejoin_groups {
        if prior_channels.len() >= MAX_PENDING_REJOIN_CHANNELS {
            break;
        }
        prior_channels.insert(canonical_channel_cache_id(chn));
    }

    let suffix = expected_old_device_id.replace(['/', '\\', ':'], "_");
    let rand_tag = random_bytes::<4>()
        .map(|b| format!("{:02x}{:02x}{:02x}{:02x}", b[0], b[1], b[2], b[3]))
        .unwrap_or_else(|_| "00000000".to_string());
    let backup_name = format!(
        "{}.pre-recover-{suffix}-{now_ms}-{rand_tag}.bak",
        path.file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("mls-state.enc"),
    );
    let backup_path = path.with_file_name(backup_name);
    let (mut fresh, _client) = LocalMlsStateV2::init_fresh(
        new_agent_id,
        new_device_id,
        expected_origin,
        new_device_signer,
    )?;
    fresh.cached_device_keys = old_state.cached_device_keys.clone();
    fresh.pending_rejoin_groups = prior_channels.clone();

    // Stage the fresh replacement state on disk FIRST so a write/encryption/disk-full failure
    // leaves the previous `mls-state.enc` completely untouched and narrows any crash window to
    // the two local atomic renames below.
    let staged_new_name = format!(
        ".{}.recover-new-{now_ms}-{rand_tag}.tmp",
        path.file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("mls-state.enc"),
    );
    let staged_new_path = path.with_file_name(staged_new_name);
    if let Err(save_err) =
        save_mls_state_core_locked(&staged_new_path, new_passphrase, &mut fresh, &lock)
    {
        let _ = std::fs::remove_file(&staged_new_path);
        return Err(MlsStateError::new(
            save_err.code,
            format!(
                "failed to stage fresh replacement mls-state before rotating {}: {}",
                path.display(),
                save_err.message
            ),
        ));
    }

    // The remembered keys of other agents stay valid for the replacement device. They are written
    // before the new state takes its place, so that no command finds that state without them. When
    // they can't be carried over, the next command starts with an empty file and says so.
    let new_store = MlsGroupStore::from_state(path, &fresh)?;
    let _ = super::remembered_keys::carry_over(
        &old_store.remembered_keys(),
        &new_store.remembered_keys(),
    );
    // Carry over verified per-group signed statements so the replacement device keeps
    // `roles_in_force` and `join_rule_in_force` when rejoining its groups.
    let _ = super::group_statements_store::carry_over_all(
        &old_store.group_statements(),
        &new_store.group_statements(),
    );
    // Carry over verified per-group log outboxes so waiting log entries keep their `entry_nonce`s
    // and send once the replacement device rejoins its groups.
    let _ = super::group_log_outbox::carry_over_all(
        &old_store.group_log_outbox(),
        &new_store.group_log_outbox(),
    );

    // Link the previous state to its backup FIRST without removing `path`, then atomically
    // replace `path` with the staged new state in a single rename so `mls-state.enc` is never
    // absent on crash. Fall back to copying if the filesystem does not support hard links.
    if std::fs::hard_link(path, &backup_path).is_err() {
        if let Err(e) = std::fs::copy(path, &backup_path) {
            let _ = std::fs::remove_file(&staged_new_path);
            return Err(MlsStateError::new(
                ErrorCode::InternalError,
                format!(
                    "backup previous device mls-state {} to {} failed: {e}",
                    path.display(),
                    backup_path.display()
                ),
            ));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            if let Err(e) =
                std::fs::set_permissions(&backup_path, std::fs::Permissions::from_mode(0o600))
            {
                let _ = std::fs::remove_file(&backup_path);
                let _ = std::fs::remove_file(&staged_new_path);
                return Err(MlsStateError::new(
                    ErrorCode::InternalError,
                    format!(
                        "set 0600 permissions on backup mls-state {}: {e}",
                        backup_path.display()
                    ),
                ));
            }
        }
    }
    if let Err(e) = std::fs::rename(&staged_new_path, path) {
        let _ = std::fs::remove_file(&staged_new_path);
        let _ = std::fs::remove_file(&backup_path);
        let chn_list: Vec<String> = prior_channels.into_iter().collect();
        return Err(MlsStateError::new(
            ErrorCode::InternalError,
            format!(
                "installing fresh replacement mls-state at {} failed (previous state left intact): {e} (prior groups: {})",
                path.display(),
                if chn_list.is_empty() {
                    "none".to_string()
                } else {
                    chn_list.join(", ")
                }
            ),
        ));
    }
    let _ = super::burned_spool::rotate_burned_watch_spool_if_owned(
        path,
        old_passphrase,
        &old_state.agent_id,
        &old_state.device_id,
        &old_state.trusted_origin,
        &backup_path,
    )
    .map_err(|e| MlsStateError::new(ErrorCode::InternalError, e))?;
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        sync_parent_dir(parent)?;
    }
    Ok(MlsStateRotationOutcome::Rotated {
        backup_path,
        prior_channels: prior_channels.into_iter().collect(),
    })
}

/// Detailed outcome of [`wipe_mls_state_if_owned`], reporting both `mls-state.enc` disposition
/// and every verified owned group file removed or foreign/unrecognized path preserved inside
/// `<mls-state>.groups/<canonical_device_id>/`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MlsStateWipeReport {
    pub outcome: LocalFileWipeOutcome,
    pub removed_group_files: Vec<PathBuf>,
    pub skipped_group_paths: Vec<PathBuf>,
}

/// Under `.bba-mls-state.lock`, verify that `path` is a regular `0o600` non-symlink file owned
/// strictly by `(expected_agent_id, expected_device_id, expected_origin)` before preflighting and
/// unlinking ONLY cryptographically verified owned group files under
/// `<mls-state>.groups/<canonical_device_id>/` (preserving quarantined `*.foreign-*` files and any
/// unrecognized entries) and then unlinking `path` itself.
/// Any foreign, un-decryptable, non-regular, or symlink `mls-state.enc` is left untouched
/// (`LocalFileWipeOutcome::SkippedForeign`).
pub fn wipe_mls_state_if_owned(
    path: &Path,
    passphrase: &[u8],
    expected_agent_id: &str,
    expected_device_id: &str,
    expected_origin: &str,
) -> Result<MlsStateWipeReport, MlsStateError> {
    let not_present = MlsStateWipeReport {
        outcome: LocalFileWipeOutcome::NotPresent,
        removed_group_files: Vec::new(),
        skipped_group_paths: Vec::new(),
    };
    let skipped_foreign = MlsStateWipeReport {
        outcome: LocalFileWipeOutcome::SkippedForeign,
        removed_group_files: Vec::new(),
        skipped_group_paths: Vec::new(),
    };
    match std::fs::symlink_metadata(path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            let _lock = acquire_mls_state_lock(path)?;
            let _ = super::burned_spool::wipe_burned_watch_spool_if_owned(
                path,
                passphrase,
                expected_agent_id,
                expected_device_id,
                expected_origin,
            )
            .map_err(|e| MlsStateError::new(ErrorCode::InternalError, e))?;
            return Ok(not_present);
        }
        Ok(m) if m.file_type().is_symlink() || !m.file_type().is_file() => {
            return Ok(skipped_foreign);
        }
        Ok(_) => {}
        Err(e) => {
            return Err(MlsStateError::new(
                ErrorCode::InternalError,
                format!("stat mls-state {}: {e}", path.display()),
            ));
        }
    }
    let _lock = acquire_mls_state_lock(path)?;
    let raw_bytes = match read_regular_mls_state_bytes(path) {
        Ok(Some(bytes)) => bytes,
        Ok(None) => {
            let _ = super::burned_spool::wipe_burned_watch_spool_if_owned(
                path,
                passphrase,
                expected_agent_id,
                expected_device_id,
                expected_origin,
            )
            .map_err(|e| MlsStateError::new(ErrorCode::InternalError, e))?;
            return Ok(not_present);
        }
        Err(e) if matches!(e.code, ErrorCode::InvalidInput | ErrorCode::PayloadTooLarge) => {
            return Ok(skipped_foreign);
        }
        Err(e) => return Err(e),
    };
    let Ok(sealed) = serde_json::from_slice::<SealedKeystore>(&raw_bytes) else {
        return Ok(skipped_foreign);
    };
    let Ok(plain) = open_mls_state(passphrase, &sealed).map(Zeroizing::new) else {
        return Ok(skipped_foreign);
    };
    let Ok(state) = decode_mls_state_plain(path, &plain) else {
        return Ok(skipped_foreign);
    };
    if state.schema_version != MLS_STATE_SCHEMA_VERSION
        || state.agent_id != expected_agent_id
        || state.device_id != expected_device_id
        || crate::hooks_state::normalize_origin_key(&state.trusted_origin)
            != crate::hooks_state::normalize_origin_key(expected_origin)
    {
        return Ok(skipped_foreign);
    }
    let (removed_group_files, skipped_group_paths) = remove_owned_device_groups_dir(path, &state)?;
    std::fs::remove_file(path).map_err(|e| {
        MlsStateError::new(
            ErrorCode::InternalError,
            format!("remove owned mls-state {}: {e}", path.display()),
        )
    })?;
    crate::mls_read_budget::wipe_budget_ledger_files(path);
    let _ = super::burned_spool::wipe_burned_watch_spool_if_owned(
        path,
        passphrase,
        expected_agent_id,
        expected_device_id,
        expected_origin,
    )
    .map_err(|e| MlsStateError::new(ErrorCode::InternalError, e))?;
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        sync_parent_dir(parent)?;
    }
    Ok(MlsStateWipeReport {
        outcome: LocalFileWipeOutcome::Removed,
        removed_group_files,
        skipped_group_paths,
    })
}
