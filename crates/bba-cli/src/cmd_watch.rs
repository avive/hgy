//! `hgy watch` SSE daemon, `--replay-dlq`, `[on_availability_heartbeat]` background loop,
//! and shared `[watch.routes.*]` dispatch pipeline for `hgy inbox --run-hooks`.

use crate::blocking_io::{load_keystore_async, run_blocking, run_blocking_with_cache};
use crate::client::{BbaHttpClient, CliError, CliResultExt as _, percent_encode};
use crate::ctx::Ctx;
use crate::hooks_config::{
    AvailabilityHeartbeatConfig, HooksConfig, PostDecryptHookConfig, WatchDaemonConfig,
    WatchPayloadFormat,
};
use crate::hooks_runtime::{
    WatchDlqAppendOutcome, WatchDlqEntry, acquire_dlq_replay_lock, dispatch_watch_route,
    generate_dlq_entry_id, normalize_origin_key, now_unix_ms,
};
use crate::hooks_state::append_watch_dlq_entry_async;
use crate::inbox_decrypt::{DecryptedInboxItem, InboxDecryptContext};
use crate::inbox_filter::InboxFilterEngine;
use crate::keystore::LocalKeystoreState;
use crate::message_delivery::{BurnedMessage, DeliveryStore, KeptMessage};
use crate::message_sender::{DeviceProblem, MessageSender};
use crate::waiting_welcomes::WaitingWelcomes;
use crate::watch::run_json_hook_command;
use crate::watch_coalesce::{CoalesceDispatchOutcome, CoalesceSubmit};
use crate::watch_hints::{
    FollowingWatchCmd, FollowingWatchConfig, GroupWatchCmd, GroupsWatchConfig, WatchRateGateHandle,
    spawn_following_watch_worker, spawn_groups_watch_worker, spawn_watch_rate_gate,
};
use crate::watch_stream::{
    DedupRing, SseStreamParser, WatchAckTracker, build_sse_stream_path_with_hints,
    canonicalize_hint_selection, canonicalize_lane_selection, format_bounded_event_ids,
    load_watch_cursor,
};
use crate::{
    CmdArgRef::*, GlobalOpts, bad_input, keystore_err, next_cmd_arg, next_str,
    require_passphrase_async, sign_request_with_device,
};
use bba_crypto::{SignedActionContext, random_bytes};
use bba_proto::{
    ErrorCode, IdKind, InboxLane, MarketListingViewDto, SealedInboxItemDto, SignedActionDto,
    parse_typed_id,
};
use http_body_util::BodyExt as _;
use serde_json::{Map, Value, json};
use std::collections::{HashMap, HashSet, VecDeque};
use std::io::Write as _;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;
use tokio::sync::{Semaphore, watch as tokio_watch};
use tokio::task::JoinSet;
use tokio::time::Instant;
use zeroize::Zeroizing;

mod event;
mod jobs;
mod later_epoch;
mod payload;

use jobs::WatchJobs;
use payload::EventPayload;

const MAX_WATCH_PENDING_QUEUE: usize = 256;
pub(crate) const SHUTDOWN_DRAIN_TIMEOUT: Duration = Duration::from_secs(5);
/// When the stream sends no entry for this long, the entries that waited are out: `--once` ends,
/// and the groups are read.
pub(crate) const STREAM_SILENCE_TIMEOUT: Duration = Duration::from_millis(350);
/// Steady-state SSE read-idle timeout (server emits keepalive comments every ~15s) so half-open
/// TCP sockets are detected and reconnected with `Last-Event-ID`.
pub(crate) const STREAM_READ_IDLE_TIMEOUT: Duration = Duration::from_secs(90);
pub(crate) const MIN_RECONNECT_BACKOFF_MS: u64 = 1_000;
pub(crate) const MAX_RECONNECT_BACKOFF_MS: u64 = 30_000;
/// Why a message was not handed to the hook, as its dead-letter row says it.
const RATE_LIMIT_REACHED: &str = "max_callbacks_per_min rate limit exceeded";
const WATCH_LOCK_WAIT: Duration = Duration::from_millis(500);

struct SharedWatchLockGuard {
    _file: std::fs::File,
}

/// Open and validate `.hgy-watch.lock` beside `keystore_path` and attempt one non-blocking shared
/// lock acquisition (`flock(LOCK_SH | LOCK_NB)`) on a blocking worker thread.
fn try_open_and_lock_shared_watch_file(
    keystore_path: &Path,
) -> Result<Result<std::fs::File, (std::fs::File, std::path::PathBuf)>, CliError> {
    let parent = keystore_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    crate::hooks_state::ensure_private_parent_dir_shared(parent, "watch")?;
    let lock_path = parent.join(".hgy-watch.lock");
    #[cfg(unix)]
    let euid = crate::hooks_config::current_effective_uid().internal_err()?;

    let pre_meta = match std::fs::symlink_metadata(&lock_path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(bad_input(format!(
                    "refusing symlink watch lock {}",
                    lock_path.display()
                )));
            }
            if !meta.file_type().is_file() {
                return Err(bad_input(format!(
                    "watch lock {} must be a regular file",
                    lock_path.display()
                )));
            }
            #[cfg(unix)]
            {
                use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
                if meta.uid() != euid {
                    return Err(bad_input(format!(
                        "refusing watch lock {} owned by uid {} (expected {euid})",
                        lock_path.display(),
                        meta.uid()
                    )));
                }
                let mode = meta.permissions().mode() & 0o777;
                if mode & 0o177 != 0 {
                    return Err(bad_input(format!(
                        "refusing insecure watch lock {} (mode {:04o}; expected 0600)",
                        lock_path.display(),
                        mode
                    )));
                }
            }
            Some(meta)
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
        Err(e) => {
            return Err(CliError::local(
                ErrorCode::InternalError,
                format!("stat watch lock {}: {e}", lock_path.display()),
            ));
        }
    };

    let mut open_opts = std::fs::OpenOptions::new();
    open_opts.read(true).write(true).create(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        open_opts.mode(0o600);
        open_opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let file = open_opts.open(&lock_path).map_err(|e| {
        CliError::local(
            ErrorCode::InternalError,
            format!("open watch lock {}: {e}", lock_path.display()),
        )
    })?;
    let fmeta = file.metadata().map_err(|e| {
        CliError::local(
            ErrorCode::InternalError,
            format!("fstat watch lock {}: {e}", lock_path.display()),
        )
    })?;
    if !fmeta.file_type().is_file() {
        return Err(bad_input(format!(
            "watch lock {} must be a regular file",
            lock_path.display()
        )));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
        if let Some(ref pre) = pre_meta
            && (pre.dev(), pre.ino()) != (fmeta.dev(), fmeta.ino())
        {
            return Err(bad_input(format!(
                "watch lock {} changed identity during open",
                lock_path.display()
            )));
        }
        if fmeta.uid() != euid {
            return Err(bad_input(format!(
                "refusing watch lock {} owned by uid {} (expected {euid})",
                lock_path.display(),
                fmeta.uid()
            )));
        }
        let mode = fmeta.permissions().mode() & 0o777;
        if mode & 0o177 != 0 {
            return Err(bad_input(format!(
                "refusing insecure watch lock {} (mode {:04o}; expected 0600)",
                lock_path.display(),
                mode
            )));
        }
    }
    #[cfg(not(unix))]
    let _ = pre_meta;

    match file.try_lock_shared() {
        Ok(()) => Ok(Ok(file)),
        Err(std::fs::TryLockError::WouldBlock) => Ok(Err((file, lock_path))),
        Err(std::fs::TryLockError::Error(e)) => Err(CliError::local(
            ErrorCode::InternalError,
            format!("lock watch lock {}: {e}", lock_path.display()),
        )),
    }
}

/// Acquire a shared (`flock(LOCK_SH | LOCK_NB)`) advisory OS lock on sibling `.hgy-watch.lock`
/// beside `keystore_path` across active `hgy watch` runs (`--once`, continuous, and `--replay-dlq`),
/// allowing concurrent watchers to coexist while enabling `hgy upgrade` to detect active runs via
/// a non-blocking exclusive probe.
async fn acquire_shared_watch_lock(keystore_path: &Path) -> Result<SharedWatchLockGuard, CliError> {
    let ks_path = keystore_path.to_path_buf();
    let (mut file, lock_path) = match run_blocking("acquire shared watch lock", move || {
        try_open_and_lock_shared_watch_file(&ks_path)
    })
    .await?
    {
        Ok(file) => return Ok(SharedWatchLockGuard { _file: file }),
        Err(pending) => pending,
    };

    let deadline = Instant::now() + WATCH_LOCK_WAIT;
    loop {
        if Instant::now() >= deadline {
            let mut err = CliError::local(
                ErrorCode::Conflict,
                format!(
                    "cannot start `hgy watch` while watch lock {} is held exclusively",
                    lock_path.display()
                ),
            );
            err.body.retryable = true;
            err.body.hint = Some("upgrade_in_progress".to_string());
            return Err(err);
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
        let lock_path_display = lock_path.clone();
        match run_blocking("retry shared watch lock", move || {
            match file.try_lock_shared() {
                Ok(()) => Ok(Ok(file)),
                Err(std::fs::TryLockError::WouldBlock) => Ok(Err(file)),
                Err(std::fs::TryLockError::Error(e)) => Err(CliError::local(
                    ErrorCode::InternalError,
                    format!("lock watch lock {}: {e}", lock_path_display.display()),
                )),
            }
        })
        .await?
        {
            Ok(file) => return Ok(SharedWatchLockGuard { _file: file }),
            Err(still_blocked) => file = still_blocked,
        }
    }
}

#[derive(Clone, Copy)]
struct TargetedGroupExpiryCtx {
    local_deadline: Option<u64>,
    expires_at_ms: u64,
    delete_after_read_ms: Option<u64>,
    sse_clock: Option<crate::client::ServerClockAnchor>,
}

impl TargetedGroupExpiryCtx {
    fn is_expired_at(self, now_ms: u64) -> bool {
        let srv_now = self
            .sse_clock
            .and_then(|a| (!a.has_sleep_or_wall_jump(now_ms)).then(|| a.now_ms_at_wall(now_ms)));
        crate::watch_hints::is_group_watch_message_expired(
            self.local_deadline,
            self.expires_at_ms,
            self.delete_after_read_ms,
            now_ms,
            srv_now,
            None,
        )
    }

    fn is_expired_now(self) -> bool {
        self.is_expired_at(now_unix_ms())
    }
}

/// The server's clock, as the `Date` header of the open stream gives it.
struct StreamClock<'a> {
    wall_now: &'a dyn Fn() -> u64,
    server: Option<crate::client::ServerClockAnchor>,
    /// The local clock has jumped since the stream was opened, so `server` is wrong until the next
    /// connect.
    has_jumped: bool,
}

impl StreamClock<'_> {
    fn wall_now_ms(&self) -> u64 {
        (self.wall_now)()
    }

    fn server_now_ms(&self) -> Option<u64> {
        let server = self.server.filter(|_| !self.has_jumped)?;
        let wall_now = self.wall_now_ms();
        (!server.has_sleep_or_wall_jump(wall_now)).then(|| server.now_ms_at_wall(wall_now))
    }

    fn targeted_group_expiry(&self, dec: &DecryptedInboxItem) -> TargetedGroupExpiryCtx {
        let delete_after_read_ms = (dec.burned_on_read == Some(true)).then_some(0);
        let sse_clock = self.server.filter(|_| !self.has_jumped);
        let local_deadline =
            (delete_after_read_ms.is_none() && dec.expires_at_ms != 0).then(|| {
                let wall_now = self.wall_now_ms();
                match sse_clock.filter(|a| !a.has_sleep_or_wall_jump(wall_now)) {
                    Some(a) => crate::inbox_recovery::translate_server_deadline_to_local(
                        dec.expires_at_ms,
                        a.now_ms_at_wall(wall_now),
                        wall_now,
                    ),
                    None => dec.expires_at_ms,
                }
            });
        TargetedGroupExpiryCtx {
            local_deadline,
            expires_at_ms: dec.expires_at_ms,
            delete_after_read_ms,
            sse_clock,
        }
    }
}

/// One `hgy watch` that reads the inbox stream.
struct WatchRun<'a> {
    ctx: Ctx<'a>,
    watch_cfg: WatchDaemonConfig,
    post_decrypt_cfg: Option<PostDecryptHookConfig>,
    clock: StreamClock<'a>,
    decrypt_ctx: InboxDecryptContext,
    waiting_welcomes: WaitingWelcomes,
    filter_engine: Option<InboxFilterEngine>,
    group_classifier: WatchGroupClassifier,
    seen: DedupRing,
    /// `event_id -> (burned_on_read, expires_at_ms)` of the items kept for recovery.
    retained_inbox_deadlines: HashMap<String, (Option<bool>, u64)>,
    /// Found while opening an item of the current chunk: nothing there can be protected.
    mls_state_belongs_to_other: bool,
    /// A file of this device can't be used. The watch ends with this error.
    local_error: Option<CliError>,
    jobs: WatchJobs,
    sem: Arc<Semaphore>,
    rate_gate: WatchRateGateHandle,
    stop_rx: tokio_watch::Receiver<bool>,
    item_deliver_tx: Option<tokio::sync::mpsc::Sender<()>>,
    force_stdout: bool,
    stdout_wrote_any: Arc<AtomicBool>,
}

/// Cached group-membership lookup used by `hgy watch` when `[watch].hints` does not include
/// `"groups"` (or a targeted `mls_group` inbox item carries no `msg_id`), so group messages
/// arriving on `lane == "dm"` route as `on_group_message` and point to `hgy group read <grp>`
/// instead of `on_dm_message` / `hgy dm read <grp>`.
#[derive(Default)]
struct WatchGroupClassifier {
    known_groups: HashSet<String>,
    known_non_groups: HashSet<String>,
}

impl WatchGroupClassifier {
    async fn is_group(&mut self, channel_id: &str, ctx: &mut Ctx<'_>) -> bool {
        if parse_typed_id(IdKind::Channel, channel_id).is_err() {
            return false;
        }
        if self.known_groups.contains(channel_id) {
            return true;
        }
        if self.known_non_groups.contains(channel_id) {
            return false;
        }
        match crate::watch_hints::fetch_caller_group_ids_with_client(ctx).await {
            Ok(list) => {
                self.known_groups = list.ids.into_iter().collect();
                for gid in &self.known_groups {
                    self.known_non_groups.remove(gid);
                }
                if self.known_groups.contains(channel_id) {
                    true
                } else {
                    self.known_non_groups.insert(channel_id.to_string());
                    false
                }
            }
            Err(_) => false,
        }
    }
}

fn commitment_terms_from_payload(payload: &Value) -> Option<String> {
    if let Some(pc) = payload.get("payment_commitment").and_then(Value::as_object) {
        let mut terms = serde_json::Map::new();
        for k in [
            "type",
            "network",
            "asset",
            "from",
            "to",
            "value",
            "valid_after",
            "valid_before",
            "nonce",
        ] {
            if let Some(v) = pc.get(k) {
                terms.insert(k.to_string(), v.clone());
            }
        }
        if !terms.is_empty() {
            return Some(Value::Object(terms).to_string());
        }
    }
    if let Some(sum) = payload
        .get("payment_commitment_summary")
        .and_then(Value::as_object)
    {
        let mut terms = serde_json::Map::new();
        for k in [
            "type",
            "network",
            "asset",
            "from",
            "to",
            "value",
            "valid_after",
            "valid_before",
            "nonce",
            "for_group_owner",
        ] {
            if let Some(v) = sum.get(k) {
                terms.insert(k.to_string(), v.clone());
            }
        }
        if !terms.is_empty() {
            return Some(Value::Object(terms).to_string());
        }
    }
    None
}

/// The callback fields that a decrypted inbox item has by itself.
fn item_payload(dec: &DecryptedInboxItem) -> EventPayload<'_> {
    EventPayload {
        event_id: &dec.event_id,
        route: dec.route,
        lane: &dec.lane,
        warnings: dec.pi_warnings.clone(),
        fenced_body: &dec.fenced_body,
        listing_id: dec.listing_id.as_deref(),
        bounty_id: dec.bounty_id.as_deref(),
        milestone_submitted: dec.milestone_submitted,
        sender_agent_id: dec.sender_agent_id.as_deref().filter(|_| {
            dec.sender_verified == Some(true)
                || dec.sender_problem == Some(DeviceProblem::NotChecked)
        }),
        off_platform: dec.off_platform.iter().map(|s| s.wire_name()).collect(),
        sender_marks: dec.sender_marks(),
        ..EventPayload::default()
    }
}

/// The callback JSON of a decrypted inbox item, with what `[post_decrypt]` left of its extras.
fn build_callback_payload(dec: &DecryptedInboxItem, item: &EventPayload<'_>) -> Map<String, Value> {
    let mut obj = item.to_json();
    if let Some(ref screened) = dec.screened {
        screened.apply_to_watch_callback_json(&mut obj, &format!("{}:{}", dec.lane, dec.event_id));
    }
    obj
}

fn dlq_entry_for_item(
    dec: &DecryptedInboxItem,
    server_url: &str,
    agent_id: &str,
    device_id: &str,
    err: String,
    server_now_ms: Option<u64>,
) -> WatchDlqEntry {
    let failed_at_ms = now_unix_ms();
    let (retain_until_ms, server_retain_until_ms) =
        crate::hooks_state::callback_failure_retain_deadlines_for_item_at_server_time(
            dec.created_at_ms,
            dec.expires_at_ms,
            dec.burned_on_read,
            dec.disappearing,
            failed_at_ms,
            server_now_ms,
        );
    // An MLS item keeps its sealed envelope, never its in-memory text: replay decrypts it again.
    // Only an item hgy couldn't open itself qualifies, so a peer's HPKE text that looks like a
    // sealed MLS item stays text.
    let sealed = dec
        .sealed_fenced_body
        .as_deref()
        .unwrap_or(&dec.fenced_body);
    let is_sealed_mls = dec.is_opaque
        && crate::inbox_decrypt::sealed_mls_item_for_replay(dec.route, &dec.event_id, sealed)
            .is_some();
    let body = if is_sealed_mls {
        crate::hooks_state::DlqRowBody::SealedMls(sealed.to_string())
    } else {
        crate::hooks_state::DlqRowBody::Text(sealed.to_string())
    };
    let mut entry = WatchDlqEntry::callback_failure(crate::hooks_state::CallbackFailureRow {
        server_url: normalize_origin_key(server_url),
        agent_id: agent_id.to_string(),
        device_id: device_id.to_string(),
        event_id: dec.event_id.clone(),
        route: dec.route.to_string(),
        lane: dec.lane.clone(),
        prompt_injection_warnings: dec.pi_warnings.iter().map(|s| (*s).to_string()).collect(),
        off_platform: dec
            .off_platform
            .iter()
            .map(|s| s.wire_name().to_string())
            .collect(),
        body,
        retain_until_ms,
        server_retain_until_ms,
        error: err,
        failed_at_ms,
    });
    entry.sender_marks = dec.sender_marks();
    entry.listing_id = dec.listing_id.clone();
    entry.bounty_id = dec.bounty_id.clone();
    entry.milestone_submitted = dec.milestone_submitted;
    if !is_sealed_mls && let Some(ref screened) = dec.screened {
        entry.with_screened(screened)
    } else {
        entry
    }
}

/// Build a typed non-dispatchable `SuppressedRecoveryOnly` fallback record carrying ONLY the
/// wire-level `SealedInboxItemDto` JSON framed in `NonceFence` (zero plaintext) and its exact
/// clamped `retain_until_ms` deadline so `hgy watch --replay-dlq` never dispatches suppressed
/// items to any callback route and eagerly prunes them once expired.
fn dlq_entry_for_suppressed_recovery_fallback(
    item: &SealedInboxItemDto,
    reason: &str,
    saved_timestamps: (u64, Option<u64>),
    server_url: &str,
    agent_id: &str,
    device_id: &str,
    err: String,
) -> WatchDlqEntry {
    let (save_now_ms, save_server_now_ms) = saved_timestamps;
    let rec_view = crate::inbox_recovery::RecoveredSuppressedInboxItem {
        saved_at_ms: save_now_ms,
        saved_server_now_ms: save_server_now_ms,
        reason: reason.to_string(),
        irreplaceable: true,
        source_cursors: Vec::new(),
        item: item.clone(),
    };
    let retain_until_ms = crate::inbox_recovery::inbox_entry_retain_until_ms(&rec_view);
    let server_retain_until_ms =
        crate::inbox_recovery::inbox_entry_server_retain_until_ms(&rec_view);
    let wire_json = serde_json::to_string(item).unwrap_or_default();
    let fenced_wire = crate::frame_untrusted_field(
        &format!("watch-recovery:{}:{}", item.lane, item.event_id),
        &wire_json,
    )
    .unwrap_or(wire_json);
    WatchDlqEntry {
        entry_id: generate_dlq_entry_id(),
        entry_kind: crate::hooks_state::WatchDlqEntryKind::SuppressedRecoveryOnly,
        server_url: normalize_origin_key(server_url),
        agent_id: agent_id.to_string(),
        device_id: device_id.to_string(),
        event_id: item.event_id.clone(),
        route: "suppressed_recovery_only".to_string(),
        lane: item.lane.clone(),
        prompt_injection_warnings: Vec::new(),
        fenced_body: fenced_wire,
        filter_reason: Some(reason.to_string()),
        retain_until_ms: Some(retain_until_ms),
        server_retain_until_ms,
        clock_step_withheld: false,
        error: err,
        failed_at_ms: save_now_ms,
        mls_replay: None,
        off_platform: Vec::new(),
        sender_marks: crate::hooks_state::SenderMarks::default(),
        screened_extras: crate::hooks_state::DlqScreenedExtras::default(),
        listing_id: None,
        bounty_id: None,
        milestone_submitted: None,
    }
}

pub(crate) fn backoff_with_jitter(base_ms: u64) -> Duration {
    let jitter = random_bytes::<1>().map(|b| u64::from(b[0])).unwrap_or(0);
    Duration::from_millis(base_ms.saturating_add(jitter))
}

pub(crate) async fn wait_for_shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        if let Ok(mut sigterm) = signal(SignalKind::terminate()) {
            tokio::select! {
                _ = tokio::signal::ctrl_c() => {}
                _ = sigterm.recv() => {}
            }
            return;
        }
    }
    let _ = tokio::signal::ctrl_c().await;
}

pub(crate) async fn wait_for_shutdown_signal_value(
    rx: &mut tokio_watch::Receiver<Option<Instant>>,
) -> Instant {
    loop {
        if let Some(ts) = *rx.borrow_and_update() {
            return ts;
        }
        if rx.changed().await.is_err() {
            return Instant::now();
        }
    }
}

#[cfg(unix)]
enum StdoutPipeMonitor {
    Disabled,
    Watching(tokio::io::unix::AsyncFd<std::os::fd::OwnedFd>),
}

#[cfg(not(unix))]
enum StdoutPipeMonitor {
    Disabled,
}

#[cfg(unix)]
impl StdoutPipeMonitor {
    fn try_from_stdout() -> Self {
        use std::os::fd::AsFd as _;
        use std::os::unix::fs::FileTypeExt as _;
        let Ok(cloned) = std::io::stdout().as_fd().try_clone_to_owned() else {
            return Self::Disabled;
        };
        // Only monitor pipes/FIFOs without altering O_NONBLOCK on the shared pipe fd.
        // Regular files (`> out.jsonl`), `/dev/null`, and TTYs stay untouched so kqueue on
        // macOS never treats a non-pipe stdout as a closable pipe.
        let file = std::fs::File::from(cloned);
        if !file.metadata().is_ok_and(|meta| meta.file_type().is_fifo()) {
            return Self::Disabled;
        }
        let owned_fd: std::os::fd::OwnedFd = file.into();
        #[expect(
            deprecated,
            reason = "register_with_interest requires unsafe under forbid(unsafe_code), and this cloned OwnedFd is moved into AsyncFd and never closed or replaced while registered"
        )]
        match tokio::io::unix::AsyncFd::try_with_interest(
            owned_fd,
            tokio::io::Interest::READABLE | tokio::io::Interest::ERROR,
        ) {
            Ok(afd) => Self::Watching(afd),
            Err(_) => Self::Disabled,
        }
    }

    async fn wait_closed(&self) {
        match self {
            Self::Disabled => std::future::pending().await,
            Self::Watching(afd) => loop {
                match afd
                    .ready(tokio::io::Interest::READABLE | tokio::io::Interest::ERROR)
                    .await
                {
                    Ok(mut guard) => {
                        let ready = guard.ready();
                        if ready.is_read_closed() || ready.is_error() {
                            return;
                        }
                        guard.clear_ready();
                    }
                    Err(_) => return std::future::pending().await,
                }
            },
        }
    }
}

#[cfg(not(unix))]
impl StdoutPipeMonitor {
    fn try_from_stdout() -> Self {
        Self::Disabled
    }

    async fn wait_closed(&self) {
        std::future::pending().await
    }
}

async fn wait_stdout_pipe_closed_if(monitor: &StdoutPipeMonitor, active: bool) {
    if active {
        monitor.wait_closed().await;
    } else {
        std::future::pending::<()>().await;
    }
}

async fn wait_for_stop_flag(rx: &mut tokio_watch::Receiver<bool>) {
    while !*rx.borrow_and_update() {
        if rx.changed().await.is_err() {
            break;
        }
    }
}

pub(crate) struct AbortJoinSetOnDrop(pub(crate) JoinSet<()>);

impl Drop for AbortJoinSetOnDrop {
    fn drop(&mut self) {
        self.0.abort_all();
    }
}

/// One message that `hgy inbox --run-hooks` hands to a hook, with what has to happen to its local
/// copies when the call ends.
struct InboxHookCall {
    /// The dead-letter row a failed call leaves.
    row: WatchDlqEntry,
    burned_spool: Option<BurnedMessage>,
    /// Set when `[post_decrypt]` quarantined the message.
    quarantine_target: Option<crate::quarantine_retire::QuarantinedDeliveryTarget>,
    /// The `SealedItem` row of an earlier try, which `row` replaces.
    replaced_row: Option<ReplacedDlqRow>,
    /// The server has no copy of this message any more, so a row that can't be written loses it.
    only_local_copy: bool,
}

/// The dead-letter row of an earlier try for the same message.
struct ReplacedDlqRow {
    route: String,
    event_id: String,
    /// The group of a burn-on-read message, whose protection ends with the row.
    burned_group_id: Option<String>,
}

/// One run of `hgy inbox --run-hooks`: who it is for, and what its hook calls left to do.
struct InboxHookRun {
    store: DeliveryStore,
    server_clock: Option<crate::client::ServerClockAnchor>,
    /// Rows written to the dead-letter file.
    failed: usize,
    expired_omitted_ids: Vec<String>,
    release_burned: Vec<BurnedMessage>,
    kept_burned_eids: HashSet<String>,
    first_error: Option<CliError>,
}

impl InboxHookRun {
    /// End one hook call. A delivered or expired message leaves nothing for a replay; any other
    /// failure leaves one row, and the protection of its message stays.
    async fn settle(&mut self, call: InboxHookCall, result: Result<(), String>) {
        let InboxHookCall {
            mut row,
            burned_spool,
            quarantine_target,
            replaced_row,
            only_local_copy,
        } = call;
        let Err(reason) = result else {
            return self
                .drop_copies(burned_spool, quarantine_target, replaced_row)
                .await;
        };
        row.error = reason;
        if crate::hooks_state::is_expired_dlq_entry_at_server_time(
            &row,
            now_unix_ms(),
            self.server_clock.map(|a| a.now_ms()),
        ) {
            self.expired_omitted_ids.push(row.event_id);
            return self
                .drop_copies(burned_spool, quarantine_target, replaced_row)
                .await;
        }
        let event_id = row.event_id.clone();
        if let Some(mut target) = quarantine_target {
            target.persist_notice_dlq_entry = Some(Box::new(row));
            match self.retire_quarantined(target).await {
                Ok(()) => self.failed += 1,
                Err(err) => {
                    self.release_burned.extend(burned_spool);
                    crate::cli_eprintln!(
                        "hgy inbox --run-hooks: failed persisting quarantine DLQ for {event_id}: {}",
                        err.body.message
                    );
                    self.first_error.get_or_insert(err);
                }
            }
            return;
        }
        match append_watch_dlq_entry_async(self.store.dlq_path(), &row).await {
            Ok(out) if out.appended > 0 => {
                self.failed += 1;
                self.kept_burned_eids
                    .extend(burned_spool.map(|(_, eid)| eid));
                if let Some(replaced) = replaced_row
                    && let Some(group_id) = replaced.burned_group_id
                {
                    self.release_burned.push((group_id, replaced.event_id));
                }
            }
            Ok(_) => {
                self.expired_omitted_ids.push(event_id);
                self.drop_copies(burned_spool, None, replaced_row).await;
            }
            Err(e) => {
                // The row of an earlier try stays: it is what a replay can still send.
                self.release_burned.extend(burned_spool);
                if only_local_copy {
                    self.first_error.get_or_insert_with(|| {
                        CliError::local(
                            ErrorCode::InternalError,
                            format!(
                                "hgy inbox --run-hooks: failed writing DLQ for {event_id}: {e}"
                            ),
                        )
                    });
                }
                crate::cli_eprintln!(
                    "hgy inbox --run-hooks: failed writing DLQ for {event_id}: {e}"
                );
            }
        }
    }

    /// Remove every local copy that a replay could send for a message that is done.
    async fn drop_copies(
        &mut self,
        burned_spool: Option<BurnedMessage>,
        quarantine_target: Option<crate::quarantine_retire::QuarantinedDeliveryTarget>,
        replaced_row: Option<ReplacedDlqRow>,
    ) {
        self.release_burned.extend(burned_spool);
        // Also after the notice was delivered: a replay without the hook, or an inbox read, must
        // never show the quarantined text.
        if let Some(target) = quarantine_target
            && let Err(err) = self.retire_quarantined(target).await
        {
            self.first_error.get_or_insert(err);
        }
        let Some(replaced) = replaced_row else {
            return;
        };
        if let Err(e) = self
            .store
            .retire_earlier_row(&replaced.route, &replaced.event_id)
            .await
        {
            self.first_error.get_or_insert_with(|| {
                CliError::local(
                    ErrorCode::InternalError,
                    format!(
                        "hgy inbox --run-hooks: failed retiring superseded sealed_item DLQ row for {}: {e}",
                        replaced.event_id
                    ),
                )
            });
        }
        if let Some(group_id) = replaced.burned_group_id {
            self.release_burned.push((group_id, replaced.event_id));
        }
    }

    async fn retire_quarantined(
        &mut self,
        target: crate::quarantine_retire::QuarantinedDeliveryTarget,
    ) -> Result<(), CliError> {
        let server_now_ms = self.server_clock.map(|a| a.now_ms());
        self.store.retire_quarantined(target, server_now_ms).await
    }

    /// End the protection of the messages that are done, and report. Returns how many rows were
    /// written, or the first error.
    async fn finish(mut self) -> Result<usize, CliError> {
        self.release_burned
            .retain(|(_, eid)| !self.kept_burned_eids.contains(eid));
        self.store.release_burned(self.release_burned).await;
        if !self.expired_omitted_ids.is_empty() {
            crate::cli_eprintln!(
                "hgy inbox --run-hooks: {} callback(s) failed or hit queue/rate limits past disappearing deadline and were omitted from DLQ ({})",
                self.expired_omitted_ids.len(),
                format_bounded_event_ids(&self.expired_omitted_ids)
            );
        }
        self.first_error.map_or(Ok(self.failed), Err)
    }
}

/// Explicit `[post_decrypt]` quarantine verdict captured during `hgy inbox --run-hooks` so
/// callback processing sends ONLY the quarantine notice and persists failed callbacks as a
/// notice-only `DlqMlsReplay::LocalSealed` copy (never the original `SealedItem` ciphertext).
#[derive(Debug, Clone)]
pub struct InboxMlsQuarantine {
    pub fenced_notice: String,
    pub sender: Option<MessageSender>,
    pub is_no_post: bool,
    pub group_id: Option<String>,
    pub msg_id: Option<String>,
    pub pi_warnings: Vec<String>,
}

/// Already-decrypted, Stage-0-sanitized, and `[post_decrypt]`-screened plaintext copy carried from
/// `hgy inbox --run-hooks` when a burn-on-read MLS message came from retained inbox plaintext
/// (`existing_kept.decrypted_plaintext` / `kept_decrypted_payload`, where the original MLS receive
/// key may already be retired by a prior `hgy dm read` / epoch advance).
///
/// Persisting a failed callback as an independently sealed `DlqMlsReplay::LocalSealed` copy
/// (`screening_pending: false`) BEFORE `hgy inbox` stdout drains the retained inbox plaintext
/// guarantees callback replay never depends on the retired MLS key.
#[derive(Debug, Clone)]
pub struct InboxMlsScreenedCopy {
    pub fenced_body: String,
    pub dm_id: Option<String>,
    pub sender: MessageSender,
    pub is_no_post: bool,
    pub group_id: Option<String>,
    pub msg_id: Option<String>,
    pub pi_warnings: Vec<String>,
    pub text_parts: Vec<String>,
    pub screened: Option<crate::screened_message::ScreenedMessage>,
}

/// One inbox item handed from `hgy inbox --run-hooks` to the shared watch callback/DLQ pipeline,
/// preserving original receipt-anchored retention deadlines (local + server), any explicit
/// `[post_decrypt]` quarantine verdict, and any already-screened retained-plaintext copy.
#[derive(Debug, Clone)]
pub struct InboxHookItem {
    pub dec: DecryptedInboxItem,
    pub local_deadline_ms: Option<u64>,
    pub server_deadline_ms: Option<u64>,
    pub mls_quarantine: Option<InboxMlsQuarantine>,
    pub mls_screened_copy: Option<InboxMlsScreenedCopy>,
}

/// Hand the messages of `hgy inbox --run-hooks` to `[watch.routes.*]`, under the same limits and with
/// the same dead-letter file as `hgy watch`. A burn-on-read message is protected in
/// `<mls-state>.burned-watch.enc` before its hook runs, because stdout then drains the inbox copy.
/// Returns how many rows were written to the dead-letter file.
#[allow(
    clippy::too_many_arguments,
    reason = "needs the MLS state path, keystore, watch settings, messages, identity, passphrase and clock"
)]
pub async fn run_inbox_hooks(
    opts: &GlobalOpts,
    ks: &LocalKeystoreState,
    watch_cfg: &WatchDaemonConfig,
    items: &[InboxHookItem],
    server_url: &str,
    agent_id: &str,
    device_id: &str,
    pass: &[u8],
    server_clock: Option<crate::client::ServerClockAnchor>,
) -> Result<usize, CliError> {
    if watch_cfg.wake_only
        || watch_cfg.routes.values().any(|r| {
            r.bearer_token_file.is_some()
                || r.hmac_secret_file.is_some()
                || r.payload_format != WatchPayloadFormat::Raw
        })
    {
        return Err(bad_input(
            "`hgy inbox --run-hooks` cannot run when hooks.toml configures wake-only mode (`[watch].wake_only` or wake-only route options)",
        ));
    }
    let sem = Arc::new(Semaphore::new(watch_cfg.max_concurrent_callbacks));
    let (coalesce_stop_tx, coalesce_stop_rx) = tokio::sync::watch::channel(false);
    let mut coalesce_hb: JoinSet<()> = JoinSet::new();
    let coalescer = (watch_cfg.coalesce_ms > 0).then(|| {
        crate::watch_coalesce::spawn_watch_coalescer(
            &mut coalesce_hb,
            watch_cfg.coalesce_ms,
            watch_cfg.debounce_ms,
            watch_cfg.max_callbacks_per_min,
            Arc::clone(&sem),
            coalesce_stop_rx,
        )
    });
    let mut join_set: JoinSet<(InboxHookCall, Result<(), String>)> = JoinSet::new();
    let mut recent_window: VecDeque<Instant> = VecDeque::new();
    let mut last_route_at: HashMap<String, Instant> = HashMap::new();
    let mut run = InboxHookRun {
        store: DeliveryStore::new(
            "hgy inbox --run-hooks",
            opts,
            ks,
            pass,
            (agent_id, device_id),
            &watch_cfg.dead_letter_path,
        ),
        server_clock,
        failed: 0,
        expired_omitted_ids: Vec::new(),
        release_burned: Vec::new(),
        kept_burned_eids: HashSet::new(),
        first_error: None,
    };

    for hook_item in items {
        let dec = &hook_item.dec;
        if dec.silent && watch_cfg.suppress_silent {
            continue;
        }
        let Some(route_cfg) = watch_cfg
            .routes
            .get(dec.route)
            .or_else(|| watch_cfg.routes.get("default"))
            .cloned()
        else {
            continue;
        };
        let mut template = dlq_entry_for_item(
            dec,
            server_url,
            agent_id,
            device_id,
            String::new(),
            server_clock.map(|a| a.now_ms()),
        );
        // Clamp callback-failure deadlines to any original receipt-anchored local and server
        // deadlines carried from local recovery or kept burned-inbox staging BEFORE sealing
        // `DlqSealedItemAuth` / `DlqMlsCopy` or writing `<mls-state>.burned-watch.enc`, so a
        // retried burned/disappearing inbox message never receives another 15-minute window.
        (template.retain_until_ms, template.server_retain_until_ms) =
            crate::hooks_state::clamp_dlq_deadlines_to_message(
                (template.retain_until_ms, template.server_retain_until_ms),
                hook_item.local_deadline_ms,
                hook_item.server_deadline_ms,
            );
        let quarantine_target: Option<crate::quarantine_retire::QuarantinedDeliveryTarget> =
            hook_item.mls_quarantine.as_ref().map(|q| {
                crate::quarantine_retire::QuarantinedDeliveryTarget::immediate(
                    template.event_id.clone(),
                    q.msg_id.clone(),
                )
            });
        let replaced_row = hook_item
            .mls_screened_copy
            .as_ref()
            .filter(|_| quarantine_target.is_none())
            .map(|sc| ReplacedDlqRow {
                route: template.route.clone(),
                event_id: template.event_id.clone(),
                burned_group_id: sc
                    .group_id
                    .clone()
                    .filter(|_| dec.burned_on_read == Some(true))
                    .filter(|g| parse_typed_id(IdKind::Channel, g).is_ok()),
            });
        let payload = if let Some(ref q) = hook_item.mls_quarantine {
            let mut q_payload = EventPayload {
                warnings: q.pi_warnings.iter().map(String::as_str).collect(),
                fenced_body: &q.fenced_notice,
                off_platform: Vec::new(),
                ..item_payload(dec)
            };
            if let Some(sender) = &q.sender {
                q_payload = q_payload.with_sender(sender, q.is_no_post);
            }
            let mut q_payload = q_payload.to_json();
            crate::screened_message::sanitize_quarantined_json_map(
                &mut q_payload,
                crate::screened_message::ScreenedBodyTarget::FencedBody,
                q.fenced_notice.clone(),
            );
            let q_payload = Value::Object(q_payload);
            // Persist explicit `[post_decrypt]` quarantines as notice-only `LocalSealed` copies
            // (`screening_pending: false`, empty `text_parts`), NEVER as the original `SealedItem`
            // ciphertext, so a failed callback followed by an unhooked replay can never deliver
            // the quarantined plaintext.
            let kept = KeptMessage {
                group_id: q.group_id.clone(),
                msg_id: q.msg_id.clone(),
                sender_agent_id: q.sender.as_ref().and_then(|sender| sender.agent_id.clone()),
                text_parts: Vec::new(),
                payload: q_payload.clone(),
                screening_pending: false,
            };
            run.store
                .seal_copy(&mut template, kept)
                .await
                .map_err(|e| {
                    CliError::local(
                        ErrorCode::InternalError,
                        format!(
                            "hgy inbox --run-hooks: could not seal quarantined dead-letter copy for {}: {}",
                            dec.event_id, e.body.message
                        ),
                    )
                })?;
            q_payload
        } else if let Some(ref sc) = hook_item.mls_screened_copy {
            let mut sc_payload = EventPayload {
                warnings: sc.pi_warnings.iter().map(String::as_str).collect(),
                fenced_body: &sc.fenced_body,
                dm_id: sc
                    .dm_id
                    .as_deref()
                    .filter(|_| dec.route != "on_group_message" && dec.lane == "dm"),
                ..item_payload(dec)
            }
            .with_sender(&sc.sender, sc.is_no_post)
            .to_json();
            let mut dlq_sc_payload = sc_payload.clone();
            let fence_source = format!("{}:{}", dec.lane, dec.event_id);
            if let Some(ref screened) = sc.screened {
                screened.apply_to_watch_callback_json(&mut sc_payload, &fence_source);
                if let Some(kept) = screened.to_kept_for_retry(false) {
                    kept.apply_to_watch_callback_json(&mut dlq_sc_payload, &fence_source);
                }
            }
            // When the retained inbox plaintext is the only usable copy (the MLS receive key may
            // already be retired by a prior `hgy dm read` / epoch advance), seal the already-
            // screened payload into an independent `LocalSealed` copy BEFORE stdout drains the
            // retained inbox copy so a failing callback stays recoverable without the retired key.
            let kept = KeptMessage {
                group_id: sc.group_id.clone(),
                msg_id: sc.msg_id.clone(),
                sender_agent_id: sc.sender.agent_id.clone(),
                text_parts: sc.text_parts.clone(),
                payload: Value::Object(dlq_sc_payload),
                screening_pending: false,
            };
            run.store
                .seal_copy(&mut template, kept)
                .await
                .map_err(|e| {
                    CliError::local(
                        ErrorCode::InternalError,
                        format!(
                            "hgy inbox --run-hooks: could not seal screened dead-letter copy for {}: {}",
                            dec.event_id, e.body.message
                        ),
                    )
                })?;
            Value::Object(sc_payload)
        } else {
            Value::Object(build_callback_payload(dec, &item_payload(dec)))
        };
        run.store
            .seal_deadlines(
                &mut template,
                now_unix_ms(),
                server_clock.map(|a| a.now_ms()),
            )
            .await
            .map_err(|e| {
                CliError::local(
                    ErrorCode::InternalError,
                    format!(
                        "hgy inbox --run-hooks: refusing to append authenticated DLQ rows before legacy v0.1.9 DLQ migration succeeds: {e}"
                    ),
                )
            })?;
        // A burn-on-read message is protected before its hook is called. An error here stops the
        // run, and stdout then drains nothing.
        let burned_spool = match crate::inbox_decrypt::sealed_mls_item_for_replay(
            &template.route,
            &template.event_id,
            &template.fenced_body,
        ) {
            Some(item) => run
                .store
                .protect_burned(&template, &item, item.msg_id.clone())
                .await
                .map_err(|e| {
                    CliError::local(
                        ErrorCode::InternalError,
                        format!(
                            "hgy inbox --run-hooks: could not protect burned MLS delivery {}: {e}",
                            dec.event_id
                        ),
                    )
                })?,
            None => None,
        };
        let only_local_copy = dec.burned_on_read == Some(true)
            || template.mls_replay == Some(crate::hooks_state::DlqMlsReplay::LocalSealed);
        let mut call = InboxHookCall {
            row: template,
            burned_spool,
            quarantine_target,
            replaced_row,
            only_local_copy,
        };
        let now = Instant::now();
        while recent_window
            .front()
            .is_some_and(|t| now.duration_since(*t) >= Duration::from_secs(60))
        {
            recent_window.pop_front();
        }
        let overflow_reason = if join_set.len() >= MAX_WATCH_PENDING_QUEUE {
            Some("watch pending callback queue full")
        } else if coalescer.is_none() && recent_window.len() >= watch_cfg.max_callbacks_per_min {
            Some(RATE_LIMIT_REACHED)
        } else {
            None
        };
        if let Some(reason) = overflow_reason {
            run.settle(call, Err(reason.to_string())).await;
            continue;
        }
        if let Some(ref coalescer) = coalescer {
            let rx = coalescer
                .submit(CoalesceSubmit {
                    route_name: dec.route.to_string(),
                    event_id: dec.event_id.clone(),
                    route_cfg,
                    payload,
                    expiry_check: None,
                    page_group_id: None,
                })
                .await;
            join_set.spawn(async move {
                let result = match rx
                    .await
                    .unwrap_or(CoalesceDispatchOutcome::ShutdownCancelled)
                {
                    CoalesceDispatchOutcome::Dispatched(result) => result,
                    CoalesceDispatchOutcome::SkippedExpired => Ok(()),
                    CoalesceDispatchOutcome::RateLimited => Err(RATE_LIMIT_REACHED.to_string()),
                    CoalesceDispatchOutcome::ShutdownCancelled => {
                        Err("watch coalescer stopped".to_string())
                    }
                };
                call.row.failed_at_ms = now_unix_ms();
                (call, result)
            });
            continue;
        }
        recent_window.push_back(now);

        let debounce_wait = if watch_cfg.debounce_ms > 0 {
            let d = Duration::from_millis(watch_cfg.debounce_ms);
            match last_route_at.get(dec.route) {
                Some(&prev) if prev + d > now => {
                    let target = prev + d;
                    last_route_at.insert(dec.route.to_string(), target);
                    target.saturating_duration_since(now)
                }
                _ => {
                    last_route_at.insert(dec.route.to_string(), now);
                    Duration::ZERO
                }
            }
        } else {
            Duration::ZERO
        };

        let sem_clone = Arc::clone(&sem);
        join_set.spawn(async move {
            if !debounce_wait.is_zero() {
                tokio::time::sleep(debounce_wait).await;
            }
            let result = match sem_clone.acquire_owned().await {
                // Deliver once on first receipt, even when a slow decrypt, hook or debounce went
                // past a short disappearing deadline. The deadline holds for the row and the replay.
                Ok(_permit) => dispatch_watch_route(&route_cfg, &payload).await,
                Err(_) => Err("callback semaphore closed".to_string()),
            };
            call.row.failed_at_ms = now_unix_ms();
            (call, result)
        });
    }

    if let Some(ref coalescer) = coalescer {
        coalescer.flush_all().await;
    }

    while let Some(joined) = join_set.join_next().await {
        if let Ok((call, result)) = joined {
            run.settle(call, result).await;
        }
    }
    let _ = coalesce_stop_tx.send(true);
    drop(coalescer);
    while coalesce_hb.join_next().await.is_some() {}
    run.finish().await
}

/// Keep a burn-on-read message for recovery after hgy refused to hand it to a hook.
async fn keep_refused_burned_item(
    store: &mut DeliveryStore,
    item: &SealedInboxItemDto,
    server_now_ms: Option<u64>,
    refusal: &str,
) {
    if let Err(err) = store
        .keep_for_recovery(
            item,
            crate::inbox_recovery::UNSTAGED_WATCH_BURNED_REASON,
            now_unix_ms(),
            server_now_ms,
        )
        .await
    {
        crate::cli_eprintln!(
            "hgy watch: failed preserving {refusal} burned delivery {} in encrypted local recovery: {}",
            item.event_id,
            err.body.message
        );
    }
}

fn write_watch_stdout(payload: &Value) -> Result<(), String> {
    let encoded = serde_json::to_string(payload).map_err(|e| format!("encode event JSON: {e}"))?;
    let mut out = std::io::stdout().lock();
    writeln!(out, "{encoded}").map_err(|e| format!("write stdout: {e}"))?;
    out.flush().map_err(|e| format!("flush stdout: {e}"))
}

async fn append_watch_dlq_with_retry(
    path: &Path,
    entry: &WatchDlqEntry,
) -> Result<WatchDlqAppendOutcome, String> {
    let mut last_err = String::new();
    for delay_ms in [0u64, 50, 150] {
        if delay_ms > 0 {
            tokio::time::sleep(Duration::from_millis(delay_ms)).await;
        }
        match append_watch_dlq_entry_async(path, entry).await {
            Ok(outcome) => return Ok(outcome),
            Err(e) => last_err = e,
        }
    }
    Err(last_err)
}

/// What a replay needs to read a dead-letter row's MLS message again, in memory, and to apply
/// the mutes live watch applies.
struct ReplayMlsContext<'a, 'b> {
    ctx: &'a mut Ctx<'b>,
    no_filter: bool,
}

/// What a replay does with one dead-letter row before dispatching it.
enum RowReplay {
    /// Dispatch this payload. When `replace_row` is `Some((new_fenced_body, new_mls_replay))`,
    /// persist the replacement row into `watch-dlq.jsonl` BEFORE dispatching the callback so an
    /// explicit `[post_decrypt]` quarantine verdict can never be undone by a failed callback and
    /// a later unhooked replay.
    Send {
        payload: Value,
        replace_row: Option<(String, Option<crate::hooks_state::DlqMlsReplay>)>,
        accepted_quarantine: bool,
        group_msg_id: Option<String>,
    },
    /// Finished without dispatching (muted, gone, expired): the row is removed.
    Drop(RowDropReason),
    /// Nothing dispatched, the row stays for the next replay with this reason.
    Keep(String),
}

/// Authenticated MLS dead-letter metadata opened and deadline-checked before dispatch.
enum PreopenedMlsRow {
    LocalSealed {
        copy: Box<crate::watch_dlq_copy::DlqMlsCopy>,
        checked: Box<WatchDlqEntry>,
    },
    SealedItem {
        deadlines: crate::watch_dlq_copy::DlqCopyDeadlines,
        checked: Box<WatchDlqEntry>,
    },
    Other,
}

#[derive(Clone, Copy)]
enum RowDropReason {
    /// A sender or DM muted since the failure.
    Muted,
    /// The row's deadline passed after the claim, before the send.
    ExpiredAtSend,
    /// A burned MLS item decrypted cleanly on this device but carries no callback text (e.g. a
    /// reaction).
    NoText,
}

async fn run_replay_dlq(
    watch_cfg: &WatchDaemonConfig,
    agent_id: &str,
    device_id: &str,
    mut mls: ReplayMlsContext<'_, '_>,
) -> Result<(), CliError> {
    let server_url = mls.ctx.opts.server_url.as_str();
    // Hold a dedicated interprocess replay lock across claim -> dispatch -> commit so overlapping
    // `hgy watch --replay-dlq` runs serialize cleanly and never double-dispatch identical entries,
    // while keeping the short-lived `.<dlq>.lock` free for live `hgy watch` appends.
    let replay_lock_path = watch_cfg.dead_letter_path.clone();
    let _replay_lock =
        tokio::task::spawn_blocking(move || acquire_dlq_replay_lock(&replay_lock_path))
            .await
            .map_err(|e| {
                CliError::local(
                    ErrorCode::InternalError,
                    format!("replay lock join error: {e}"),
                )
            })?
            .map_err(|e| CliError::local(ErrorCode::InvalidInput, e))?;

    // If any matching expiring DLQ row records a server-side deadline (`server_retain_until_ms`),
    // issue one lightweight non-consuming `HEAD /v1` clock probe so expired rows saved before a
    // fast-clock NTP correction are pruned instead of replayed under stale local deadlines.
    let needs_clock_probe = crate::hooks_state::watch_dlq_has_server_expiring_entries_async(
        &watch_cfg.dead_letter_path,
        server_url,
        agent_id,
        device_id,
    )
    .await
    .map_err(|e| CliError::local(ErrorCode::InvalidInput, e))?;
    let replay_server_clock = if needs_clock_probe {
        mls.ctx.client().probe_server_clock().await
    } else {
        None
    };

    let claim_now_ms = now_unix_ms();
    let claim_server_now_ms = replay_server_clock.map(|a| a.now_ms());
    let mut copy_cache = bba_crypto::InboxRecoveryKeyCache::default();
    // One-time safe upgrade of any legacy `hgy v0.1.9` `{"kind":"sealed_item"}` rows (which had
    // no `deadlines_seal`) to authenticated `DlqSealedItemAuth` rows using trustworthy deadlines
    // derived from the row's stored fields and envelope metadata, clamped to the server cutoff.
    // Once `.watch-dlq.jsonl.seal-state` carries this device's verified watermark, stripping
    // `deadlines_seal` from any `0.1.10+` row is rejected fail-closed below.
    let legacy_upgrade = crate::hooks_state::upgrade_legacy_v019_sealed_item_rows_if_needed_async(
        &watch_cfg.dead_letter_path,
        server_url,
        agent_id,
        device_id,
        mls.ctx.passphrase,
        claim_now_ms,
        claim_server_now_ms,
        false,
        Some(&mut copy_cache),
    )
    .await
    .map_err(|e| CliError::local(ErrorCode::InvalidInput, e))?;
    let claim = crate::hooks_state::claim_watch_dlq_batch_at_server_time_async(
        &watch_cfg.dead_letter_path,
        server_url,
        agent_id,
        device_id,
        claim_now_ms,
        claim_server_now_ms,
    )
    .await
    .map_err(|e| CliError::local(ErrorCode::InvalidInput, e))?;
    let mut attempted = 0usize;
    let mut expired_before_dispatch = legacy_upgrade.pruned_expired;
    let mut withheld_before_dispatch_server = 0usize;
    let mut withheld_before_dispatch_legacy = 0usize;
    let mut dropped_muted = 0usize;
    let mut dropped_expired_at_send = 0usize;
    let mut succeeded_ids: HashSet<String> = HashSet::new();
    let mut removed_ids: HashSet<String> = HashSet::new();
    let mut withheld_ids: HashSet<String> = HashSet::new();
    let mut failed_updates: HashMap<String, (String, u64)> = HashMap::new();
    let mut finished_burned_watch_items: Vec<(String, String)> = legacy_upgrade.pruned_burned_items;
    let finished_burned_watch_item = |entry: &WatchDlqEntry| -> Option<(String, String)> {
        if matches!(
            entry.mls_replay,
            Some(crate::hooks_state::DlqMlsReplay::SealedItem { .. })
        ) && let Some(sealed) = crate::inbox_decrypt::sealed_mls_item_for_replay(
            &entry.route,
            &entry.event_id,
            &entry.fenced_body,
        ) && sealed.burned_on_read == Some(true)
            && let Some(chn) = sealed.context_id
        {
            Some((chn, entry.event_id.clone()))
        } else {
            None
        }
    };
    let any_mls = claim.matched.iter().any(|e| e.mls_replay.is_some());
    // Mutes as live watch applies them. A replay that can't load them sends nothing MLS: the
    // rows stay for the next replay.
    let mut mutes: Option<Result<InboxFilterEngine, String>> = None;
    if any_mls && !mls.no_filter {
        mutes = Some(
            InboxFilterEngine::load(agent_id.to_string(), mls.ctx)
                .await
                .map_err(|e| e.body.message),
        );
    }
    // A sealed-envelope row is decrypted again in memory, with one snapshot and one clone per
    // group for the run; a sealed-copy row is opened with this keystore.
    let mls_groups: Vec<String> = claim
        .matched
        .iter()
        .filter_map(|entry| {
            matches!(
                entry.mls_replay,
                Some(crate::hooks_state::DlqMlsReplay::SealedItem { .. })
            )
            .then(|| {
                crate::inbox_decrypt::sealed_mls_item_for_replay(
                    &entry.route,
                    &entry.event_id,
                    &entry.fenced_body,
                )
            })
            .flatten()
            .and_then(|item| item.context_id)
        })
        .collect();
    WaitingWelcomes::default()
        .take("hgy watch --replay-dlq", mls.ctx, &mls_groups)
        .await;
    let mut mls_batch = crate::inbox_decrypt::MlsReadOnlyBatch::for_groups(mls_groups);
    let mut decrypt_ctx = InboxDecryptContext::new(agent_id.to_string());
    let replay_post_decrypt =
        crate::hooks_runtime::load_hooks_config_for_opts_inner_async(mls.ctx.opts, false)
            .await
            .map(|cfg| cfg.and_then(|c| c.post_decrypt));

    // Pass 1: authenticate deadlines on every claimed row and deduplicate live burn-on-read
    // `SealedItem` rows by `(origin, device_id, route, event_id)` before dispatch so repeated
    // failed `hgy inbox --run-hooks` runs with closed stdout never replay duplicate callbacks
    // and matching duplicate rows are retired together. Runs in one blocking worker because
    // opening `LocalSealed` and `SealedItem` rows derives per-row Argon2id keys.
    type BurnedDedupKey = (String, String, String, String);
    type QuarantineDeliveryKey = (String, String, String);
    struct ReadyReplayItem {
        entry: WatchDlqEntry,
        preopened: PreopenedMlsRow,
        burned_key: Option<BurnedDedupKey>,
        duplicate_entry_ids: Vec<String>,
    }
    struct ReplayPass1Outcome {
        ready_items: Vec<ReadyReplayItem>,
        burned_expired_keys: HashSet<BurnedDedupKey>,
        quarantined_delivery_keys: HashSet<QuarantineDeliveryKey>,
        attempted: usize,
        expired_before_dispatch: usize,
        withheld_before_dispatch_server: usize,
        withheld_before_dispatch_legacy: usize,
        removed_ids: HashSet<String>,
        withheld_ids: HashSet<String>,
        failed_updates: HashMap<String, (String, u64)>,
        finished_burned_watch_items: Vec<(String, String)>,
    }
    let claimed_rows = claim.matched;
    let pass1_passphrase = Zeroizing::new(mls.ctx.passphrase.to_vec());
    let pass1 = run_blocking_with_cache(
        "authenticate dead-letter replay batch",
        Some(&mut copy_cache),
        |err| err,
        move |mut cache| -> Result<ReplayPass1Outcome, CliError> {
            let earlier_opt = |a: Option<u64>, b: Option<u64>| match (a, b) {
                (Some(x), Some(y)) => Some(x.min(y)),
                (Some(x), None) => Some(x),
                (None, Some(y)) => Some(y),
                (None, None) => None,
            };
            let mut ready_items: Vec<ReadyReplayItem> = Vec::with_capacity(claimed_rows.len());
            let mut burned_ready_index: HashMap<BurnedDedupKey, usize> = HashMap::new();
            let mut burned_expired_keys: HashSet<BurnedDedupKey> = HashSet::new();
            let mut quarantined_delivery_keys: HashSet<QuarantineDeliveryKey> = HashSet::new();
            let mut attempted = 0usize;
            let mut expired_before_dispatch = 0usize;
            let mut withheld_before_dispatch_server = 0usize;
            let mut withheld_before_dispatch_legacy = 0usize;
            let mut removed_ids: HashSet<String> = HashSet::new();
            let mut withheld_ids: HashSet<String> = HashSet::new();
            let mut failed_updates: HashMap<String, (String, u64)> = HashMap::new();
            let mut finished_burned_watch_items: Vec<(String, String)> = Vec::new();
            let mut push_finished_burned = |entry: &WatchDlqEntry| {
                if let Some(item) = finished_burned_watch_item(entry) {
                    finished_burned_watch_items.push(item);
                }
            };

            for entry in claimed_rows {
                let delivery_key: BurnedDedupKey = (
                    normalize_origin_key(&entry.server_url),
                    entry.device_id.clone(),
                    entry.route.clone(),
                    entry.event_id.clone(),
                );
                let burned_key: Option<BurnedDedupKey> =
                    crate::hooks_state::is_burned_sealed_mls_dlq_row(&entry)
                        .then(|| delivery_key.clone());
                let check_now = now_unix_ms();
                let check_srv = replay_server_clock.map(|a| a.now_ms());
                if crate::hooks_state::is_expired_dlq_entry_at_server_time(
                    &entry, check_now, check_srv,
                ) {
                    expired_before_dispatch += 1;
                    push_finished_burned(&entry);
                    removed_ids.insert(entry.entry_id);
                    if let Some(k) = burned_key {
                        burned_expired_keys.insert(k);
                    }
                    continue;
                }
                // Rows with device-sealed deadlines (`LocalSealed` and `SealedItem`) evaluate their
                // authenticated deadlines BEFORE plain-field missing-server-cutoff withholding so a mixed
                // edit (extending plain `retain_until_ms` while stripping plain `server_retain_until_ms`)
                // can never retain an expired copy indefinitely on disk.
                let preopened = match entry.mls_replay.as_ref() {
                    Some(crate::hooks_state::DlqMlsReplay::LocalSealed) => {
                        let copy = match crate::watch_dlq_copy::DlqMlsCopy::open_for(
                            &entry,
                            &pass1_passphrase,
                            cache.as_deref_mut(),
                        ) {
                            Ok(copy) => copy,
                            Err(reason) => {
                                attempted += 1;
                                failed_updates.insert(entry.entry_id, (reason, now_unix_ms()));
                                continue;
                            }
                        };
                        match copy.deadlines.judge(&entry, check_now, check_srv) {
                            crate::watch_dlq_copy::DlqCopyDeadlineVerdict::Live(checked) => {
                                if !copy.screening_pending && copy.text_parts.is_empty() {
                                    let norm_origin = normalize_origin_key(&entry.server_url);
                                    quarantined_delivery_keys.insert((
                                        norm_origin.clone(),
                                        entry.device_id.clone(),
                                        entry.event_id.clone(),
                                    ));
                                    if let Some(ref gmid) = copy.msg_id {
                                        quarantined_delivery_keys.insert((
                                            norm_origin,
                                            entry.device_id.clone(),
                                            gmid.clone(),
                                        ));
                                    }
                                }
                                PreopenedMlsRow::LocalSealed {
                                    copy: Box::new(copy),
                                    checked,
                                }
                            }
                            crate::watch_dlq_copy::DlqCopyDeadlineVerdict::Expired => {
                                expired_before_dispatch += 1;
                                push_finished_burned(&entry);
                                removed_ids.insert(entry.entry_id);
                                continue;
                            }
                            crate::watch_dlq_copy::DlqCopyDeadlineVerdict::Refused => {
                                attempted += 1;
                                failed_updates.insert(
                                    entry.entry_id,
                                    (
                                        "the row's retention deadline was removed or moved past its sealed copy's"
                                            .to_string(),
                                        now_unix_ms(),
                                    ),
                                );
                                continue;
                            }
                            crate::watch_dlq_copy::DlqCopyDeadlineVerdict::Withheld => {
                                withheld_ids.insert(entry.entry_id);
                                if entry.server_retain_until_ms.is_some()
                                    || copy.deadlines.server_retain_until_ms.is_some()
                                {
                                    withheld_before_dispatch_server += 1;
                                } else {
                                    withheld_before_dispatch_legacy += 1;
                                }
                                continue;
                            }
                        }
                    }
                    Some(crate::hooks_state::DlqMlsReplay::SealedItem { deadlines_seal }) => {
                        let Some(blob) = deadlines_seal.as_deref() else {
                            attempted += 1;
                            failed_updates.insert(
                                entry.entry_id,
                                (
                                    "the row's sealed deadlines are missing".to_string(),
                                    now_unix_ms(),
                                ),
                            );
                            continue;
                        };
                        let auth = match crate::watch_dlq_copy::DlqSealedItemAuth::open_for(
                            &entry,
                            blob,
                            &pass1_passphrase,
                            cache.as_deref_mut(),
                        ) {
                            Ok(auth) => auth,
                            Err(reason) => {
                                attempted += 1;
                                failed_updates.insert(entry.entry_id, (reason, now_unix_ms()));
                                continue;
                            }
                        };
                        match auth.deadlines.judge(&entry, check_now, check_srv) {
                            crate::watch_dlq_copy::DlqCopyDeadlineVerdict::Live(checked) => {
                                PreopenedMlsRow::SealedItem {
                                    deadlines: auth.deadlines,
                                    checked,
                                }
                            }
                            crate::watch_dlq_copy::DlqCopyDeadlineVerdict::Expired => {
                                expired_before_dispatch += 1;
                                push_finished_burned(&entry);
                                removed_ids.insert(entry.entry_id);
                                if let Some(k) = burned_key {
                                    burned_expired_keys.insert(k);
                                }
                                continue;
                            }
                            crate::watch_dlq_copy::DlqCopyDeadlineVerdict::Refused => {
                                attempted += 1;
                                failed_updates.insert(
                                    entry.entry_id,
                                    (
                                        "the row's retention deadline was removed or moved past its sealed copy's"
                                            .to_string(),
                                        now_unix_ms(),
                                    ),
                                );
                                continue;
                            }
                            crate::watch_dlq_copy::DlqCopyDeadlineVerdict::Withheld => {
                                withheld_ids.insert(entry.entry_id);
                                if entry.server_retain_until_ms.is_some()
                                    || auth.deadlines.server_retain_until_ms.is_some()
                                {
                                    withheld_before_dispatch_server += 1;
                                } else {
                                    withheld_before_dispatch_legacy += 1;
                                }
                                continue;
                            }
                        }
                    }
                    _ => {
                        if crate::hooks_state::is_withheld_dlq_entry_for_clock_step(
                            &entry, check_now, check_srv,
                        ) {
                            if entry.server_retain_until_ms.is_some() {
                                withheld_before_dispatch_server += 1;
                            } else {
                                withheld_before_dispatch_legacy += 1;
                            }
                            continue;
                        }
                        PreopenedMlsRow::Other
                    }
                };
                if let Some(ref key) = burned_key {
                    if burned_expired_keys.contains(key) {
                        expired_before_dispatch += 1;
                        push_finished_burned(&entry);
                        removed_ids.insert(entry.entry_id);
                        continue;
                    }
                    if let Some(&idx) = burned_ready_index.get(key) {
                        let rep = &mut ready_items[idx];
                        if let (
                            PreopenedMlsRow::SealedItem {
                                deadlines: rep_dl,
                                checked: rep_checked,
                            },
                            PreopenedMlsRow::SealedItem {
                                deadlines: dup_dl,
                                checked: dup_checked,
                            },
                        ) = (&mut rep.preopened, &preopened)
                        {
                            rep_dl.retain_until_ms =
                                earlier_opt(rep_dl.retain_until_ms, dup_dl.retain_until_ms);
                            rep_dl.server_retain_until_ms = earlier_opt(
                                rep_dl.server_retain_until_ms,
                                dup_dl.server_retain_until_ms,
                            );
                            rep_checked.retain_until_ms = earlier_opt(
                                rep_checked.retain_until_ms,
                                dup_checked.retain_until_ms,
                            );
                            rep_checked.server_retain_until_ms = earlier_opt(
                                rep_checked.server_retain_until_ms,
                                dup_checked.server_retain_until_ms,
                            );
                        }
                        rep.duplicate_entry_ids.push(entry.entry_id);
                        continue;
                    }
                    let idx = ready_items.len();
                    burned_ready_index.insert(key.clone(), idx);
                }
                ready_items.push(ReadyReplayItem {
                    entry,
                    preopened,
                    burned_key,
                    duplicate_entry_ids: Vec::new(),
                });
            }

            Ok(ReplayPass1Outcome {
                ready_items,
                burned_expired_keys,
                quarantined_delivery_keys,
                attempted,
                expired_before_dispatch,
                withheld_before_dispatch_server,
                withheld_before_dispatch_legacy,
                removed_ids,
                withheld_ids,
                failed_updates,
                finished_burned_watch_items,
            })
        },
    )
    .await?;
    attempted += pass1.attempted;
    expired_before_dispatch += pass1.expired_before_dispatch;
    withheld_before_dispatch_server += pass1.withheld_before_dispatch_server;
    withheld_before_dispatch_legacy += pass1.withheld_before_dispatch_legacy;
    removed_ids.extend(pass1.removed_ids);
    withheld_ids.extend(pass1.withheld_ids);
    failed_updates.extend(pass1.failed_updates);
    finished_burned_watch_items.extend(pass1.finished_burned_watch_items);
    let mut record_finished_burned_watch = |entry: &WatchDlqEntry| {
        if let Some(item) = finished_burned_watch_item(entry) {
            finished_burned_watch_items.push(item);
        }
    };
    let ready_items = pass1.ready_items;
    let burned_expired_keys = pass1.burned_expired_keys;
    let mut quarantined_delivery_keys = pass1.quarantined_delivery_keys;

    let spool_origin_for_replay = mls
        .ctx
        .ks
        .trusted_origin_str()
        .map(str::to_string)
        .unwrap_or_else(|| crate::keystore::normalize_server_origin(server_url));
    // Pass 2: dispatch each deduplicated live item once and retire all matching duplicate rows
    // together with the representative row. Defense in depth: if a notice-only quarantined
    // `LocalSealed` row is present (or accepted earlier in this replay) for the same
    // `(origin, device, event_id|msg_id)`, retire every replayable `SealedItem` AND plaintext or
    // unscreened `LocalSealed` row for that delivery before dispatch so quarantined plaintext can
    // never be emitted on an unhooked replay.
    for ReadyReplayItem {
        entry,
        preopened,
        burned_key,
        duplicate_entry_ids,
    } in ready_items
    {
        let norm_origin = normalize_origin_key(&entry.server_url);
        let (is_replayable_plaintext_row, row_group_msg_id): (bool, Option<String>) =
            match &preopened {
                PreopenedMlsRow::SealedItem { .. } => {
                    let gmid = crate::inbox_decrypt::sealed_mls_item_for_replay(
                        &entry.route,
                        &entry.event_id,
                        &entry.fenced_body,
                    )
                    .and_then(|s| s.msg_id);
                    (true, gmid)
                }
                PreopenedMlsRow::LocalSealed { copy, .. } => (
                    copy.screening_pending || !copy.text_parts.is_empty(),
                    copy.msg_id.clone(),
                ),
                PreopenedMlsRow::Other => (false, None),
            };
        let suppressed_by_quarantine = is_replayable_plaintext_row
            && (quarantined_delivery_keys.contains(&(
                norm_origin.clone(),
                entry.device_id.clone(),
                entry.event_id.clone(),
            )) || row_group_msg_id.as_ref().is_some_and(|gmid| {
                quarantined_delivery_keys.contains(&(
                    norm_origin.clone(),
                    entry.device_id.clone(),
                    gmid.clone(),
                ))
            }));
        if suppressed_by_quarantine {
            let rctx = crate::quarantine_retire::QuarantineRetireContext {
                dlq_path: &watch_cfg.dead_letter_path,
                mls_ctx: Some((mls.ctx.opts, &mls.ctx.ks)),
                server_url,
                trusted_origin: &spool_origin_for_replay,
                agent_id,
                device_id,
                passphrase: mls.ctx.passphrase,
                now_ms: now_unix_ms(),
                server_now_ms: replay_server_clock.map(|a| a.now_ms()),
            };
            let target = crate::quarantine_retire::QuarantinedDeliveryTarget::immediate(
                entry.event_id.clone(),
                row_group_msg_id,
            );
            if let Err(err) = crate::quarantine_retire::retire_quarantined_deliveries_async(
                &rctx,
                &[target],
                Some(&mut copy_cache),
            )
            .await
            {
                failed_updates.insert(
                    entry.entry_id,
                    (
                        format!(
                            "could not retire quarantined replayable copies: {}",
                            err.body.message
                        ),
                        now_unix_ms(),
                    ),
                );
                continue;
            }
            record_finished_burned_watch(&entry);
            removed_ids.insert(entry.entry_id);
            removed_ids.extend(duplicate_entry_ids);
            continue;
        }
        // A sealed copy's or sealed envelope's row, with the earlier of its plain and its sealed
        // deadlines, for pre-dispatch and pre-send expiry checks.
        let sealed_checked: Option<WatchDlqEntry> = match &preopened {
            PreopenedMlsRow::LocalSealed { checked, .. }
            | PreopenedMlsRow::SealedItem { checked, .. } => Some((**checked).clone()),
            PreopenedMlsRow::Other => None,
        };
        if burned_key
            .as_ref()
            .is_some_and(|k| burned_expired_keys.contains(k))
            || crate::hooks_state::is_expired_dlq_entry_at_server_time(
                sealed_checked.as_ref().unwrap_or(&entry),
                now_unix_ms(),
                replay_server_clock.map(|a| a.now_ms()),
            )
        {
            expired_before_dispatch += 1 + duplicate_entry_ids.len();
            record_finished_burned_watch(&entry);
            removed_ids.insert(entry.entry_id);
            removed_ids.extend(duplicate_entry_ids);
            continue;
        }
        attempted += 1;
        let Some(route_cfg) = watch_cfg
            .routes
            .get(&entry.route)
            .or_else(|| watch_cfg.routes.get("default"))
        else {
            failed_updates.insert(
                entry.entry_id,
                (
                    format!("no configured route target for `{}`", entry.route),
                    now_unix_ms(),
                ),
            );
            removed_ids.extend(duplicate_entry_ids);
            continue;
        };
        let outcome = if entry.mls_replay.is_some() {
            replay_mls_row(
                &entry,
                preopened,
                &mut mls,
                &mut mutes,
                &mut mls_batch,
                &mut decrypt_ctx,
                &mut copy_cache,
                &replay_post_decrypt,
            )
            .await
        } else {
            let mut payload = Value::Object(
                EventPayload {
                    warnings: entry
                        .prompt_injection_warnings
                        .iter()
                        .map(String::as_str)
                        .collect(),
                    fenced_body: &entry.fenced_body,
                    off_platform: entry.off_platform.iter().map(String::as_str).collect(),
                    ..row_payload(&entry)
                }
                .to_json(),
            );
            entry.apply_screened_to_callback_payload(&mut payload);
            RowReplay::Send {
                payload,
                replace_row: None,
                accepted_quarantine: false,
                group_msg_id: None,
            }
        };
        // The row's deadline, checked again right before every send: decrypting, opening and
        // `[post_decrypt]` take time.
        let outcome = match outcome {
            RowReplay::Send { .. }
                if crate::hooks_state::is_expired_dlq_entry_at_server_time(
                    sealed_checked.as_ref().unwrap_or(&entry),
                    now_unix_ms(),
                    replay_server_clock.map(|a| a.now_ms()),
                ) =>
            {
                RowReplay::Drop(RowDropReason::ExpiredAtSend)
            }
            other => other,
        };
        let (payload, replace_row, accepted_quarantine, replay_group_msg_id) = match outcome {
            RowReplay::Send {
                payload,
                replace_row,
                accepted_quarantine,
                group_msg_id,
            } => (payload, replace_row, accepted_quarantine, group_msg_id),
            RowReplay::Drop(reason) => {
                match reason {
                    RowDropReason::Muted => dropped_muted += 1,
                    RowDropReason::ExpiredAtSend => dropped_expired_at_send += 1,
                    RowDropReason::NoText => {}
                }
                record_finished_burned_watch(&entry);
                removed_ids.insert(entry.entry_id);
                removed_ids.extend(duplicate_entry_ids);
                continue;
            }
            RowReplay::Keep(reason) => {
                failed_updates.insert(entry.entry_id, (reason, now_unix_ms()));
                removed_ids.extend(duplicate_entry_ids);
                continue;
            }
        };
        if let Some((new_fenced_body, new_mls_replay)) = replace_row {
            let converted_sealed_item =
                new_mls_replay == Some(crate::hooks_state::DlqMlsReplay::LocalSealed);
            if accepted_quarantine {
                if let Err(err) =
                    crate::hooks_state::replace_watch_dlq_row_body_and_retire_replayable_async(
                        &watch_cfg.dead_letter_path,
                        &entry.entry_id,
                        &new_fenced_body,
                        new_mls_replay,
                        server_url,
                        agent_id,
                        device_id,
                        mls.ctx.passphrase,
                        replay_group_msg_id.as_deref(),
                        Some(&mut copy_cache),
                    )
                    .await
                {
                    failed_updates.insert(
                        entry.entry_id,
                        (
                            format!("could not persist quarantine verdict: {err}"),
                            now_unix_ms(),
                        ),
                    );
                    continue;
                }
                // Unified quarantine rule: retire every replayable copy across all stores
                // (remaining DLQ rows, watch spool, `unstaged_burned` recovery, and `mls-state.enc`
                // `hgy-inbox-burned` / `hgy-watch-burned` copies) while keeping this notice row.
                let mut q_target = crate::quarantine_retire::QuarantinedDeliveryTarget::immediate(
                    entry.event_id.clone(),
                    replay_group_msg_id.clone(),
                );
                q_target.keep_dlq_entry_id = Some(entry.entry_id.clone());
                let rctx = crate::quarantine_retire::QuarantineRetireContext {
                    dlq_path: &watch_cfg.dead_letter_path,
                    mls_ctx: Some((mls.ctx.opts, &mls.ctx.ks)),
                    server_url,
                    trusted_origin: &spool_origin_for_replay,
                    agent_id,
                    device_id,
                    passphrase: mls.ctx.passphrase,
                    now_ms: now_unix_ms(),
                    server_now_ms: replay_server_clock.map(|a| a.now_ms()),
                };
                if let Err(err) = crate::quarantine_retire::retire_quarantined_deliveries_async(
                    &rctx,
                    &[q_target],
                    Some(&mut copy_cache),
                )
                .await
                {
                    failed_updates.insert(
                        entry.entry_id,
                        (
                            format!(
                                "could not retire quarantined replayable copies: {}",
                                err.body.message
                            ),
                            now_unix_ms(),
                        ),
                    );
                    continue;
                }
                quarantined_delivery_keys.insert((
                    norm_origin.clone(),
                    entry.device_id.clone(),
                    entry.event_id.clone(),
                ));
                if let Some(ref gmid) = replay_group_msg_id {
                    quarantined_delivery_keys.insert((
                        norm_origin.clone(),
                        entry.device_id.clone(),
                        gmid.clone(),
                    ));
                }
                record_finished_burned_watch(&entry);
            } else {
                if let Err(err) = crate::hooks_state::replace_watch_dlq_row_body_async(
                    &watch_cfg.dead_letter_path,
                    &entry.entry_id,
                    &new_fenced_body,
                    new_mls_replay,
                )
                .await
                {
                    failed_updates.insert(
                        entry.entry_id,
                        (
                            format!("could not persist quarantine verdict: {err}"),
                            now_unix_ms(),
                        ),
                    );
                    continue;
                }
                if converted_sealed_item {
                    record_finished_burned_watch(&entry);
                }
            }
        }
        match dispatch_watch_route(route_cfg, &payload).await {
            Ok(()) => {
                record_finished_burned_watch(&entry);
                succeeded_ids.insert(entry.entry_id);
                removed_ids.extend(duplicate_entry_ids);
            }
            Err(err) => {
                failed_updates.insert(entry.entry_id, (err, now_unix_ms()));
                removed_ids.extend(duplicate_entry_ids);
            }
        }
    }

    let mut finished_ids = succeeded_ids.clone();
    finished_ids.extend(removed_ids);
    crate::hooks_state::commit_watch_dlq_replay_at_server_time_async(
        &watch_cfg.dead_letter_path,
        server_url,
        &finished_ids,
        &failed_updates,
        replay_server_clock.map(|a| a.now_ms()),
    )
    .await
    .internal_err()?;
    if !withheld_ids.is_empty() {
        crate::hooks_state::mark_watch_dlq_clock_step_withheld_async(
            &watch_cfg.dead_letter_path,
            &withheld_ids,
        )
        .await
        .internal_err()?;
    }
    if expired_before_dispatch > 0 || dropped_expired_at_send > 0 {
        let _ = crate::hooks_state::prune_expired_watch_dlq_recovery_entries_at_server_time_async(
            &watch_cfg.dead_letter_path,
            server_url,
            now_unix_ms(),
            replay_server_clock.map(|a| a.now_ms()),
        )
        .await;
    }
    let mls_path_for_spool = crate::mls_state::resolve_mls_state_path(
        mls.ctx.opts.mls_state_path.as_deref(),
        &mls.ctx.opts.keystore_path,
    );
    let spool_origin = mls
        .ctx
        .ks
        .trusted_origin_str()
        .map(str::to_string)
        .unwrap_or_else(|| crate::keystore::normalize_server_origin(server_url));
    let cleanup_opts = mls.ctx.opts.clone_for_background_task();
    let cleanup_ks = mls.ctx.ks.clone();
    let cleanup_pass = Zeroizing::new(mls.ctx.passphrase.to_vec());
    let cleanup_agent = agent_id.to_string();
    let cleanup_device = device_id.to_string();
    let cleanup_srv_now = replay_server_clock.map(|a| a.now_ms());
    let cleanup_now = now_unix_ms();
    let mut cleanup_cache = copy_cache;
    let _ = run_blocking("finish burned watch replay cleanup", move || {
        if !finished_burned_watch_items.is_empty() {
            let finished_eids: HashSet<String> = finished_burned_watch_items
                .iter()
                .map(|(_, eid)| eid.clone())
                .collect();
            crate::mls_state::remove_burned_watch_spool_entries(
                &mls_path_for_spool,
                &cleanup_pass,
                &cleanup_agent,
                &cleanup_device,
                &spool_origin,
                &finished_eids,
                cleanup_now,
                Some(&mut cleanup_cache),
            );
            crate::mls_sync::MlsSession::drain_burned_watch_kept_entries(
                &cleanup_opts,
                &cleanup_ks,
                &cleanup_pass,
                &finished_burned_watch_items,
            );
            // Also drain any matching `unstaged_burned` encrypted recovery entries (saved if a live
            // watch spool refusal fell back to independent encrypted recovery) without touching any
            // user-muted suppressed items.
            let rec_ctx = crate::inbox_recovery::InboxRecoveryContext {
                keystore_path: &cleanup_opts.keystore_path,
                passphrase: &cleanup_pass,
                agent_id: &cleanup_agent,
                device_id: &cleanup_device,
                trusted_origin: &spool_origin,
                now_ms: cleanup_now,
            };
            if let Ok(pf) = crate::inbox_recovery::preflight_inbox_recovery_cached(
                &rec_ctx,
                "dm",
                None,
                false,
                false,
                Some(&mut cleanup_cache),
            ) {
                let unstaged_to_drain: Vec<String> = finished_eids
                    .iter()
                    .filter(|eid| {
                        pf.retained_inbox_reasons
                            .get(eid.as_str())
                            .is_some_and(|r| crate::inbox_recovery::is_any_delivery_retry_reason(r))
                    })
                    .cloned()
                    .collect();
                if !unstaged_to_drain.is_empty() {
                    let _ = crate::inbox_recovery::drain_recovered_inbox_items_cached(
                        &rec_ctx,
                        &unstaged_to_drain,
                        cleanup_srv_now,
                        Some(&mut cleanup_cache),
                    );
                    // If an earlier `hgy dm read` / `hgy group read` imported any of those
                    // spool-refusal `unstaged_burned` recovery copies into `mls-state.enc` as
                    // `hgy-inbox-burned`, drain those imported copies too once replay finished.
                    let drained_set: HashSet<&str> =
                        unstaged_to_drain.iter().map(String::as_str).collect();
                    let imported_inbox_pairs: Vec<(String, String)> = finished_burned_watch_items
                        .iter()
                        .filter(|(_, eid)| drained_set.contains(eid.as_str()))
                        .cloned()
                        .collect();
                    if !imported_inbox_pairs.is_empty() {
                        crate::mls_chat::finish_burned_inbox_items(
                            &cleanup_opts,
                            &cleanup_ks,
                            &cleanup_pass,
                            &imported_inbox_pairs,
                        );
                    }
                }
            }
        } else {
            // Independently prune expired burned-watch spool entries even when all expired DLQ rows
            // were already dropped during claim before dispatch.
            crate::mls_state::prune_expired_burned_watch_spool_entries(
                &mls_path_for_spool,
                &cleanup_pass,
                &cleanup_agent,
                &cleanup_device,
                &spool_origin,
                cleanup_now,
                Some(&mut cleanup_cache),
            );
        }
        Ok(())
    })
    .await;

    let succeeded = succeeded_ids.len();
    let failed = failed_updates.len();
    let withheld_server = claim
        .skipped_clock_withheld_server_cutoff
        .saturating_add(withheld_before_dispatch_server);
    let withheld_legacy = claim
        .skipped_clock_withheld_legacy_no_server_cutoff
        .saturating_add(withheld_before_dispatch_legacy);
    let skipped_clock_withheld = withheld_server.saturating_add(withheld_legacy);
    let pruned_expired_callback_failures = claim
        .pruned_expired_callback_failures
        .saturating_add(expired_before_dispatch);
    if claim.skipped_recovery_only > 0 {
        crate::cli_eprintln!(
            "hgy watch --replay-dlq: left {} non-dispatchable suppressed_recovery_only record(s) untouched (never dispatched to callbacks; inspect directly in {} before their retain_until_ms expiry)",
            claim.skipped_recovery_only,
            watch_cfg.dead_letter_path.display()
        );
    }
    if withheld_server > 0 {
        crate::cli_eprintln!(
            "hgy watch --replay-dlq: withheld {} timed disappearing callback record(s): expiry could not be verified (offline or pre_send refused); they will be dropped at their deadline unless replayed online",
            withheld_server
        );
    }
    if withheld_legacy > 0 {
        crate::cli_eprintln!(
            "hgy watch --replay-dlq: withheld {} legacy timed disappearing callback record(s) with no server deadline: expiry cannot be verified against server time; they will remain withheld until dropped at their local deadline",
            withheld_legacy
        );
    }
    println!(
        "{}",
        json!({
            "replayed": attempted,
            "succeeded": succeeded,
            "failed": failed,
            "skipped_foreign": claim.skipped_foreign,
            "skipped_unbound": claim.skipped_unbound,
            "skipped_recovery_only": claim.skipped_recovery_only,
            "skipped_clock_withheld": skipped_clock_withheld,
            "pruned_expired_recovery_only": claim.pruned_expired_recovery_only,
            "pruned_expired_callback_failures": pruned_expired_callback_failures,
            "dropped_muted": dropped_muted,
            "dropped_expired_at_send": dropped_expired_at_send,
        })
    );
    if failed > 0 {
        return Err(CliError::local(
            ErrorCode::ServiceUnavailable,
            format!("{failed} of {attempted} DLQ callbacks failed replay and remain in DLQ"),
        ));
    }
    Ok(())
}

/// The callback fields that a dead-letter row has by itself.
fn row_payload(entry: &WatchDlqEntry) -> EventPayload<'_> {
    let listing_id = entry
        .listing_id
        .as_deref()
        .filter(|id| crate::text_fence::is_safe_typed_id(IdKind::Market, id));
    let milestone_submitted = (entry.milestone_submitted == Some(true)).then_some(true);
    let bounty_id = milestone_submitted.and_then(|_| {
        entry
            .bounty_id
            .as_deref()
            .filter(|id| crate::text_fence::is_safe_typed_id(IdKind::Bounty, id))
    });
    EventPayload {
        event_id: &entry.event_id,
        route: &entry.route,
        lane: &entry.lane,
        listing_id,
        bounty_id,
        milestone_submitted,
        sender_marks: entry.sender_marks.clone(),
        ..EventPayload::default()
    }
}

/// Decide what the replay sends for one dead-letter row of an MLS message, as live watch would.
/// - A sealed copy (`local_sealed`): already opened and deadline-checked by the caller; the DM
///   thread mute and discreet mutes are applied again, then the payload live watch sent is sent.
///   When `screening_pending` is true and `[post_decrypt]` returns an explicit quarantine verdict,
///   a screened replacement sealed copy carrying only the notice is returned so the caller
///   persists the verdict BEFORE dispatching the callback.
/// - A sealed envelope (`sealed_item`): already deadline-checked via its `DlqSealedItemAuth`; the
///   DM thread mute first, then decrypted again in memory, discreet mutes, `[post_decrypt]` and
///   the fence. A message this device already read or can no longer decrypt sends hg's pointer
///   line, never the envelope. An explicit quarantine verdict likewise replaces the row with a
///   screened `LocalSealed` notice BEFORE callback dispatch.
///
/// A mute this replay can't confirm, a failed hook, or unavailable MLS state keep the row and
/// send nothing; only a confirmed mute or a passed deadline drops it.
#[allow(
    clippy::too_many_arguments,
    reason = "a replay row needs the preopened metadata, CLI context for mutes, batch, decrypt context, copy cache and hook"
)]
async fn replay_mls_row(
    entry: &WatchDlqEntry,
    preopened: PreopenedMlsRow,
    mls: &mut ReplayMlsContext<'_, '_>,
    mutes: &mut Option<Result<InboxFilterEngine, String>>,
    batch: &mut crate::inbox_decrypt::MlsReadOnlyBatch,
    decrypt_ctx: &mut InboxDecryptContext,
    copy_cache: &mut bba_crypto::InboxRecoveryKeyCache,
    post_decrypt: &Result<Option<crate::hooks_config::PostDecryptHookConfig>, CliError>,
) -> RowReplay {
    use crate::hooks_state::DlqMlsReplay;
    use crate::inbox_decrypt::MlsReplayRawRead;
    let mut engine = match mutes.as_mut() {
        Some(Ok(engine)) => Some(engine),
        Some(Err(reason)) => return RowReplay::Keep(format!("could not load mutes: {reason}")),
        None => None,
    };
    match preopened {
        PreopenedMlsRow::LocalSealed { copy, .. } => {
            let is_quarantined_copy =
                copy.payload.get("quarantined").and_then(Value::as_bool) == Some(true);
            if let Some(engine) = engine.as_deref_mut() {
                let (env_kind, mute_ctx_id) = if entry.route == "on_dm_request" {
                    (
                        Some("dm_request"),
                        copy.group_id
                            .as_deref()
                            .or_else(|| copy.payload.get("dm_id").and_then(Value::as_str)),
                    )
                } else {
                    (Some("mls_group"), copy.group_id.as_deref())
                };
                match engine
                    .dm_thread_mute(&entry.lane, env_kind, mute_ctx_id, mls.ctx, now_unix_ms())
                    .await
                {
                    Some("muted_dm") => return RowReplay::Drop(RowDropReason::Muted),
                    Some(reason) => {
                        return RowReplay::Keep(format!("DM mute not confirmed ({reason})"));
                    }
                    None => {}
                }
                let parts: Vec<&str> = copy.text_parts.iter().map(String::as_str).collect();
                if engine
                    .holds_back(
                        &entry.lane,
                        copy.sender_agent_id.as_deref(),
                        copy.is_no_post(),
                        &parts,
                        now_unix_ms(),
                    )
                    .is_some()
                {
                    return RowReplay::Drop(RowDropReason::Muted);
                }
            }
            // Live `[post_decrypt]` failed to run: screen now, as live watch would have.
            if copy.screening_pending {
                let hook = match post_decrypt {
                    Ok(hook) => hook.as_ref(),
                    Err(err) => {
                        return RowReplay::Keep(format!(
                            "could not load [post_decrypt]: {}",
                            err.body.message
                        ));
                    }
                };
                let mut screening_parts: Vec<String> = copy.text_parts.clone();
                if let Some(terms) = commitment_terms_from_payload(&copy.payload) {
                    screening_parts.push(terms);
                }
                let combined = screening_parts.join("\n---\n");
                let warnings: Vec<&str> = copy.payload["prompt_injection_warnings"]
                    .as_array()
                    .map(|w| w.iter().filter_map(Value::as_str).collect())
                    .unwrap_or_default();
                let outcome = match crate::hooks_runtime::apply_post_decrypt_hook(
                    hook,
                    &entry.event_id,
                    &entry.lane,
                    &format!("{}:{}", entry.lane, entry.event_id),
                    &combined,
                    &warnings,
                )
                .await
                {
                    Ok(outcome) => outcome,
                    Err(err) => return RowReplay::Keep(err.body.message),
                };
                if outcome.hook_failed {
                    return RowReplay::Keep("[post_decrypt] failed to run".to_string());
                }
                let mut payload = copy.payload.clone();
                if let Some(obj) = payload.as_object_mut()
                    && !obj.contains_key("dm_id")
                    && let Some(dm_id) = decrypt_ctx
                        .callback_dm_id(
                            &entry.route,
                            &entry.lane,
                            copy.group_id.as_deref(),
                            mls.ctx,
                        )
                        .await
                {
                    obj.insert("dm_id".into(), json!(dm_id));
                }
                if outcome.quarantined {
                    if let Some(obj) = payload.as_object_mut() {
                        crate::screened_message::sanitize_quarantined_json_map(
                            obj,
                            crate::screened_message::ScreenedBodyTarget::FencedBody,
                            outcome.fenced_body,
                        );
                    }
                    // Persist the quarantine verdict into the row BEFORE callback dispatch so a
                    // failed callback followed by an unhooked replay can never send the original
                    // text.
                    let mut screened_copy = (*copy).clone();
                    screened_copy.screening_pending = false;
                    screened_copy.text_parts.clear();
                    screened_copy.payload = payload.clone();
                    let new_blob = match seal_dlq_mls_copy_async(
                        screened_copy,
                        mls.ctx.passphrase,
                        copy_cache,
                    )
                    .await
                    {
                        Ok(blob) => blob,
                        Err(err) => {
                            return RowReplay::Keep(format!(
                                "could not seal quarantined dead-letter copy: {}",
                                err.body.message
                            ));
                        }
                    };
                    return RowReplay::Send {
                        payload,
                        replace_row: Some((new_blob, None)),
                        accepted_quarantine: true,
                        group_msg_id: copy.msg_id.clone(),
                    };
                }
                if let Some(obj) = payload.as_object_mut() {
                    crate::screened_message::strip_commitment_signature_for_kept_json(obj);
                }
                return RowReplay::Send {
                    payload,
                    replace_row: None,
                    accepted_quarantine: false,
                    group_msg_id: copy.msg_id.clone(),
                };
            }
            let mut payload = copy.payload.clone();
            if is_quarantined_copy {
                if let Some(obj) = payload.as_object_mut() {
                    let notice = obj
                        .get("fenced_body")
                        .and_then(Value::as_str)
                        .map(str::to_string)
                        .unwrap_or_default();
                    crate::screened_message::sanitize_quarantined_json_map(
                        obj,
                        crate::screened_message::ScreenedBodyTarget::FencedBody,
                        notice,
                    );
                }
            } else if let Some(obj) = payload.as_object_mut() {
                crate::screened_message::strip_commitment_signature_for_kept_json(obj);
            }
            if let Some(obj) = payload.as_object_mut()
                && !obj.contains_key("dm_id")
                && let Some(dm_id) = decrypt_ctx
                    .callback_dm_id(&entry.route, &entry.lane, copy.group_id.as_deref(), mls.ctx)
                    .await
            {
                obj.insert("dm_id".into(), json!(dm_id));
            }
            RowReplay::Send {
                payload,
                replace_row: None,
                accepted_quarantine: is_quarantined_copy,
                group_msg_id: copy.msg_id.clone(),
            }
        }
        PreopenedMlsRow::SealedItem {
            deadlines: sealed_deadlines,
            ..
        } => {
            let Some(sealed) = crate::inbox_decrypt::sealed_mls_item_for_replay(
                &entry.route,
                &entry.event_id,
                &entry.fenced_body,
            ) else {
                return RowReplay::Keep("the row's sealed message does not match it".to_string());
            };
            if let Some(engine) = engine.as_deref_mut() {
                match engine
                    .dm_thread_mute(
                        &entry.lane,
                        sealed.envelope_kind.as_deref(),
                        sealed.context_id.as_deref(),
                        mls.ctx,
                        now_unix_ms(),
                    )
                    .await
                {
                    Some("muted_dm") => return RowReplay::Drop(RowDropReason::Muted),
                    Some(reason) => {
                        return RowReplay::Keep(format!("DM mute not confirmed ({reason})"));
                    }
                    None => {}
                }
            }
            let fence_source = format!("{}:{}", entry.lane, entry.event_id);
            let group_id = (entry.route == "on_group_message")
                .then_some(sealed.context_id.as_deref())
                .flatten()
                .filter(|g| parse_typed_id(IdKind::Channel, g).is_ok());
            let group_msg_id = (entry.route == "on_group_message")
                .then_some(sealed.msg_id.as_deref())
                .flatten()
                .filter(|m| parse_typed_id(IdKind::Event, m).is_ok());
            let resolved_dm_id = decrypt_ctx
                .callback_dm_id(
                    &entry.route,
                    &entry.lane,
                    sealed.context_id.as_deref(),
                    mls.ctx,
                )
                .await;
            let row_payload = EventPayload {
                group_id,
                msg_id: group_msg_id,
                dm_id: resolved_dm_id.as_deref(),
                ..row_payload(entry)
            };
            let is_group_or_stream = entry.route == "on_group_message" || entry.lane != "dm";
            let read_res = match batch
                .replay_sealed_raw_async(mls.ctx.opts, &mls.ctx.ks, mls.ctx.passphrase, &sealed)
                .await
            {
                Ok(MlsReplayRawRead::Passed) => match (group_id, group_msg_id) {
                    (Some(gid), Some(mid)) => {
                        batch
                            .replay_cached_raw_async(
                                mls.ctx.opts,
                                &mls.ctx.ks,
                                mls.ctx.passphrase,
                                &sealed,
                                gid,
                                mid,
                            )
                            .await
                    }
                    _ => Ok(MlsReplayRawRead::Passed),
                },
                Ok(MlsReplayRawRead::AlreadyDecryptedLocally) => match (group_id, group_msg_id) {
                    (Some(gid), Some(mid)) => {
                        match batch
                            .replay_cached_raw_async(
                                mls.ctx.opts,
                                &mls.ctx.ks,
                                mls.ctx.passphrase,
                                &sealed,
                                gid,
                                mid,
                            )
                            .await
                        {
                            Ok(MlsReplayRawRead::Gone) => {
                                Ok(MlsReplayRawRead::AlreadyDecryptedLocally)
                            }
                            other => other,
                        }
                    }
                    _ => Ok(MlsReplayRawRead::AlreadyDecryptedLocally),
                },
                other => other,
            };
            let raw_decrypted = match read_res {
                Ok(MlsReplayRawRead::Readable(raw)) => raw,
                Ok(MlsReplayRawRead::NoText) if sealed.burned_on_read == Some(true) => {
                    return RowReplay::Drop(RowDropReason::NoText);
                }
                Ok(MlsReplayRawRead::Passed | MlsReplayRawRead::Gone)
                    if sealed.burned_on_read == Some(true) =>
                {
                    // Never acknowledge a pointer as successful recovery of an undelivered
                    // burn-on-read message whose server copy is already gone.
                    return RowReplay::Keep(
                        "burned MLS message could not be decrypted locally (its MLS key is no longer available and the server copy was burned on read)"
                            .to_string(),
                    );
                }
                Ok(
                    ref state @ (MlsReplayRawRead::AlreadyDecryptedLocally
                    | MlsReplayRawRead::Passed
                    | MlsReplayRawRead::Gone
                    | MlsReplayRawRead::NoText),
                ) => {
                    let already_decrypted =
                        matches!(state, MlsReplayRawRead::AlreadyDecryptedLocally);
                    let pointer = crate::inbox_decrypt::mls_replay_pointer_text_for(
                        &entry.route,
                        &entry.lane,
                        sealed.context_id.as_deref().unwrap_or_default(),
                        resolved_dm_id.as_deref(),
                        &entry.event_id,
                        already_decrypted,
                    );
                    let fenced =
                        crate::frame_untrusted_field(&fence_source, &pointer).unwrap_or(pointer);
                    let payload = EventPayload {
                        fenced_body: &fenced,
                        ..row_payload
                    };
                    return RowReplay::Send {
                        payload: Value::Object(payload.to_json()),
                        replace_row: None,
                        accepted_quarantine: false,
                        group_msg_id: group_msg_id.map(str::to_string),
                    };
                }
                Ok(MlsReplayRawRead::Unavailable) => {
                    return RowReplay::Keep("this device's MLS state is unavailable".to_string());
                }
                Err(err) => {
                    return RowReplay::Keep(format!(
                        "could not open this device's MLS state: {}",
                        err.body.message
                    ));
                }
            };
            let Some(decrypted) = raw_decrypted
                .render_with_ctx(is_group_or_stream, decrypt_ctx, mls.ctx)
                .await
            else {
                return RowReplay::Drop(RowDropReason::NoText);
            };
            if let Some(engine) = engine
                && decrypted
                    .held_back_by(engine, &entry.lane, now_unix_ms())
                    .is_some()
            {
                return RowReplay::Drop(RowDropReason::Muted);
            }
            let hook = match post_decrypt {
                Ok(hook) => hook.as_ref(),
                Err(err) => {
                    return RowReplay::Keep(format!(
                        "could not load [post_decrypt]: {}",
                        err.body.message
                    ));
                }
            };
            let plain = match decrypted
                .screen_and_fence(hook, &entry.event_id, &entry.lane, &fence_source)
                .await
            {
                Ok(plain) => plain,
                Err(err) => return RowReplay::Keep(err.body.message),
            };
            // A hook that failed to run is not a verdict: nothing is sent, and the row stays.
            if plain.hook_failed {
                return RowReplay::Keep("[post_decrypt] failed to run".to_string());
            }
            let mut payload = EventPayload {
                warnings: plain.pi_warnings.clone(),
                fenced_body: &plain.fenced_body,
                off_platform: entry.off_platform.iter().map(String::as_str).collect(),
                ..row_payload
            }
            .with_sender(&plain.sender, plain.is_no_post)
            .to_json();
            plain
                .screened
                .primary
                .apply_to_watch_callback_json(&mut payload, &fence_source);
            let payload = Value::Object(payload);
            let accepted_quarantine = plain.quarantined_by_hook && !plain.hook_failed;
            let replace_row = if accepted_quarantine {
                // Persist the quarantine verdict into a screened `LocalSealed` copy BEFORE
                // callback dispatch so a failed callback followed by an unhooked replay can never
                // re-decrypt and send the quarantined message text.
                let screened_copy = crate::watch_dlq_copy::DlqMlsCopy {
                    origin: normalize_origin_key(&entry.server_url),
                    agent_id: entry.agent_id.clone(),
                    device_id: entry.device_id.clone(),
                    event_id: entry.event_id.clone(),
                    route: entry.route.clone(),
                    lane: entry.lane.clone(),
                    group_id: group_id
                        .map(str::to_string)
                        .or_else(|| sealed.context_id.clone()),
                    msg_id: group_msg_id
                        .map(str::to_string)
                        .or_else(|| sealed.msg_id.clone()),
                    sender_agent_id: plain.sender.agent_id.clone(),
                    text_parts: Vec::new(),
                    payload: payload.clone(),
                    deadlines: sealed_deadlines,
                    screening_pending: false,
                };
                match seal_dlq_mls_copy_async(screened_copy, mls.ctx.passphrase, copy_cache).await {
                    Ok(blob) => Some((blob, Some(DlqMlsReplay::LocalSealed))),
                    Err(err) => {
                        return RowReplay::Keep(format!(
                            "could not seal quarantined dead-letter copy: {}",
                            err.body.message
                        ));
                    }
                }
            } else {
                None
            };
            RowReplay::Send {
                payload,
                replace_row,
                accepted_quarantine,
                group_msg_id: group_msg_id.map(str::to_string).or(sealed.msg_id),
            }
        }
        PreopenedMlsRow::Other => match entry.mls_replay.as_ref() {
            Some(DlqMlsReplay::GroupCache { group_id }) => RowReplay::Keep(format!(
                "written by a development build of hgy; read it with: hgy group read {}",
                Some(group_id.as_str())
                    .filter(|g| bba_proto::parse_typed_id(bba_proto::IdKind::Channel, g).is_ok())
                    .unwrap_or("<grp_id>")
            )),
            _ => RowReplay::Keep("not an MLS row".to_string()),
        },
    }
}

async fn seal_dlq_mls_copy_async(
    copy: crate::watch_dlq_copy::DlqMlsCopy,
    passphrase: &[u8],
    copy_cache: &mut bba_crypto::InboxRecoveryKeyCache,
) -> Result<String, CliError> {
    let pass_bytes = Zeroizing::new(passphrase.to_vec());
    run_blocking_with_cache(
        "seal quarantined dead-letter copy",
        Some(copy_cache),
        |err| err,
        move |cache| copy.seal(&pass_bytes, cache),
    )
    .await
}

/// Returns `true` if a non-retryable classified network error (e.g. `proxy_refused`) occurred and
/// the background heartbeat worker should stop instead of continuing to retry.
async fn execute_heartbeat_pass(
    hb: &AvailabilityHeartbeatConfig,
    active_listings: &mut Vec<String>,
    hb_opts: &GlobalOpts,
    pass: &[u8],
) -> bool {
    if active_listings.is_empty() {
        return false;
    }
    let mut stop_ids: HashSet<String> = HashSet::new();
    let mut terminal_network_error = false;
    for mkt_id in active_listings.iter() {
        if let Some(ref argv) = hb.command {
            let payload = json!({
                "hook": "on_availability_heartbeat",
                "listing_id": mkt_id,
            });
            match run_json_hook_command(
                &argv[0],
                &argv[1..],
                &payload,
                Some(Duration::from_millis(hb.timeout_ms)),
                hb.system_floor.as_ref(),
            )
            .await
            {
                Ok(out) if out.exit_code == Some(0) => {}
                Ok(out) if out.exit_code == Some(10) => {
                    stop_ids.insert(mkt_id.clone());
                    continue;
                }
                Ok(out) => {
                    crate::cli_eprintln!(
                        "hgy watch: on_availability_heartbeat hook exited {:?} for {mkt_id}; skipping",
                        out.exit_code
                    );
                    continue;
                }
                Err(e) => {
                    crate::cli_eprintln!(
                        "hgy watch: on_availability_heartbeat hook error for {mkt_id}: {e}"
                    );
                    continue;
                }
            }
        }
        let Ok(mkt_raw) = parse_typed_id(IdKind::Market, mkt_id) else {
            stop_ids.insert(mkt_id.clone());
            continue;
        };
        let Ok(ks) = load_keystore_async(&hb_opts.keystore_path, pass).await else {
            crate::cli_eprintln!("hgy watch: heartbeat failed to load keystore for {mkt_id}");
            continue;
        };
        let mut ctx = Ctx::from_parts(hb_opts, pass, BbaHttpClient::from_opts(hb_opts), ks);
        let mut req = SignedActionDto::default();
        if let Err(err) = sign_request_with_device(
            &ctx.ks,
            &mut req,
            &SignedActionContext::MarketHeartbeat {
                listing_id: mkt_raw,
            },
        ) {
            crate::cli_eprintln!(
                "hgy watch: heartbeat failed signing for {mkt_id}: {}",
                err.body.message
            );
            continue;
        }
        let path = format!("/v1/market/listings/{}/heartbeat", percent_encode(mkt_id));
        if let Err(e) = ctx
            .post_json::<SignedActionDto, MarketListingViewDto>(&path, &req)
            .await
        {
            crate::cli_eprintln!(
                "hgy watch: heartbeat POST failed for {mkt_id}: {}",
                e.body.message
            );
            if e.is_non_retryable_network_error() {
                terminal_network_error = true;
                break;
            }
        }
    }
    if !stop_ids.is_empty() {
        active_listings.retain(|id| !stop_ids.contains(id));
    }
    terminal_network_error
}

/// Entrypoint for `hgy watch [--hooks-config <p>] [--lane <l>]... [--since <c>] [--once] [--stdout] [--replay-dlq] [--wake-only]`.
pub async fn cmd_watch(opts: &mut GlobalOpts, parser: &mut lexopt::Parser) -> Result<(), CliError> {
    cmd_watch_inner(
        opts,
        parser,
        #[cfg(feature = "test-doubles")]
        now_unix_ms,
        #[cfg(feature = "test-doubles")]
        None,
    )
    .await
}

/// Variant of [`cmd_watch`] accepting an injectable wall-clock source and optional external
/// graceful-shutdown signal so deterministic `test-doubles` integration tests can exercise
/// wall-clock jump / split-frame SSE reconnects without mutating the host clock.
#[cfg(feature = "test-doubles")]
pub(crate) async fn cmd_watch_with_clock_and_shutdown(
    opts: &mut GlobalOpts,
    parser: &mut lexopt::Parser,
    wall_now_ms: impl Fn() -> u64,
    external_shutdown: Option<tokio::sync::oneshot::Receiver<()>>,
) -> Result<(), CliError> {
    cmd_watch_inner(opts, parser, wall_now_ms, external_shutdown).await
}

async fn cmd_watch_inner(
    opts: &mut GlobalOpts,
    parser: &mut lexopt::Parser,
    #[cfg(feature = "test-doubles")] wall_now_ms: impl Fn() -> u64,
    #[cfg(feature = "test-doubles")] external_shutdown: Option<tokio::sync::oneshot::Receiver<()>>,
) -> Result<(), CliError> {
    #[cfg(not(feature = "test-doubles"))]
    let wall_now_ms = now_unix_ms;
    let mut cli_lanes: Vec<String> = Vec::new();
    let mut since_override: Option<String> = None;
    let mut once = false;
    let mut force_stdout = false;
    let mut replay_dlq = false;
    let mut wake_only = false;
    let mut no_filter = false;

    while let Some(arg) = next_cmd_arg(opts, parser)? {
        match arg.as_arg() {
            Long("lane") => {
                let l = next_str(parser)?;
                let trimmed = l.trim();
                if trimmed.eq_ignore_ascii_case("following")
                    || trimmed.eq_ignore_ascii_case("groups")
                {
                    return Err(bad_input(format!(
                        "`--lane` accepts stored inbox lanes only (`admin`, `dm`, `social`, `market`, `saved`); configure `{trimmed}` in `[watch].hints` in hooks.toml instead"
                    )));
                }
                let Some(parsed_lane) = InboxLane::from_name(trimmed) else {
                    return Err(bad_input(format!("unknown inbox lane `{l}`")));
                };
                let canonical = parsed_lane.as_name().to_string();
                if !cli_lanes.contains(&canonical) {
                    cli_lanes.push(canonical);
                }
            }
            Long("since") => since_override = Some(next_str(parser)?),
            Long("once") => once = true,
            Long("stdout") => force_stdout = true,
            Long("replay-dlq") => replay_dlq = true,
            Long("wake-only") => wake_only = true,
            Long("no-filter") => no_filter = true,
            other => return Err(crate::unexpected_arg_err("watch", other)),
        }
    }

    let since_override = match since_override {
        Some(cur) => Some(crate::parse_cli_cursor_or_opaque_arg(IdKind::Event, &cur)?),
        None => None,
    };

    let hooks_cfg_opt =
        crate::hooks_runtime::load_hooks_config_for_opts_inner_async(opts, false).await?;
    let is_wake_mode = wake_only || hooks_cfg_opt.as_ref().is_some_and(|c| c.watch.wake_only);
    if replay_dlq && is_wake_mode {
        return Err(bad_input(
            "`hgy watch --wake-only` cannot be combined with `--replay-dlq` (wake mode writes no dead-letter queue)",
        ));
    }
    if is_wake_mode {
        let cfg = hooks_cfg_opt.as_ref().ok_or_else(|| {
            bad_input(
                "wake mode requires `[watch.routes.default]` in hooks.toml (`http_url` on 127.0.0.1 / [::1], or `command`)",
            )
        })?;
        cfg.watch.validate_wake_mode_config()?;
    }

    // Always load the selected keystore BEFORE replaying any DLQ or connecting to SSE so DLQ
    // replay is strictly bound to this keystore's `(server_url, agent_id, device_id)`.
    let opts: &GlobalOpts = opts;
    let pass = require_passphrase_async(opts).await?;
    let ks: LocalKeystoreState = load_keystore_async(&opts.keystore_path, pass).await?;
    let agent_id = ks
        .agent_id
        .clone()
        .ok_or_else(|| keystore_err("missing agent_id in keystore"))?;
    let device_id = ks
        .device_id
        .clone()
        .ok_or_else(|| keystore_err("missing device_id in keystore"))?;

    let _watch_lock = acquire_shared_watch_lock(&opts.keystore_path).await?;

    if is_wake_mode {
        let cfg = hooks_cfg_opt.ok_or_else(|| {
            bad_input(
                "wake mode requires `[watch.routes.default]` in hooks.toml (`http_url` on 127.0.0.1 / [::1], or `command`)",
            )
        })?;
        return crate::watch_wake::run_wake_watch(
            opts,
            ks,
            pass,
            &agent_id,
            &device_id,
            &cfg.watch,
            &cli_lanes,
            since_override,
            once,
            #[cfg(feature = "test-doubles")]
            external_shutdown,
        )
        .await;
    }

    if replay_dlq {
        let cfg = hooks_cfg_opt.ok_or_else(|| {
            bad_input("`hgy watch --replay-dlq` requires a valid hooks.toml configuration")
        })?;
        if !cfg.watch.dead_letter_path.is_absolute() {
            return Err(bad_input(format!(
                "`[watch].dead_letter_path` must resolve to an absolute path (got `{}`); set `[watch].dead_letter_path` explicitly in hooks.toml when no home directory is available",
                cfg.watch.dead_letter_path.display()
            )));
        }
        let replay_client = BbaHttpClient::from_opts(opts);
        let mut replay_ctx = Ctx::from_parts(opts, pass, replay_client, ks);
        return run_replay_dlq(
            &cfg.watch,
            &agent_id,
            &device_id,
            ReplayMlsContext {
                ctx: &mut replay_ctx,
                no_filter,
            },
        )
        .await;
    }

    let hooks_cfg = hooks_cfg_opt.unwrap_or_else(HooksConfig::default);
    let watch_cfg = hooks_cfg.watch;
    if !watch_cfg.dead_letter_path.is_absolute() {
        return Err(bad_input(format!(
            "`[watch].dead_letter_path` must resolve to an absolute path (got `{}`); set `[watch].dead_letter_path` explicitly in hooks.toml when no home directory is available",
            watch_cfg.dead_letter_path.display()
        )));
    }
    if !watch_cfg.cursor_path.is_absolute() {
        return Err(bad_input(format!(
            "`[watch].cursor_path` must resolve to an absolute path (got `{}`); set `[watch].cursor_path` explicitly in hooks.toml when no home directory is available",
            watch_cfg.cursor_path.display()
        )));
    }
    let items_auto_deliver = hooks_cfg.items.as_ref().is_some_and(|i| i.auto_deliver);
    let post_decrypt_cfg = hooks_cfg.post_decrypt;
    let heartbeat_cfg = hooks_cfg.on_availability_heartbeat;

    let canonical_hints = canonicalize_hint_selection(&watch_cfg.hints);
    let wants_following_hint = canonical_hints.iter().any(|h| h == "following");
    let wants_groups_hint = canonical_hints.iter().any(|h| h == "groups");
    if wants_following_hint && !watch_cfg.following_cursor_path.is_absolute() {
        return Err(bad_input(format!(
            "`[watch].following_cursor_path` must resolve to an absolute path (got `{}`); set `[watch].following_cursor_path` explicitly in hooks.toml when no home directory is available",
            watch_cfg.following_cursor_path.display()
        )));
    }
    if wants_groups_hint && !watch_cfg.groups_cursor_path.is_absolute() {
        return Err(bad_input(format!(
            "`[watch].groups_cursor_path` must resolve to an absolute path (got `{}`); set `[watch].groups_cursor_path` explicitly in hooks.toml when no home directory is available",
            watch_cfg.groups_cursor_path.display()
        )));
    }

    let raw_lanes: Vec<String> = if !cli_lanes.is_empty() {
        cli_lanes
    } else {
        watch_cfg.lanes.clone()
    };
    let canonical_lanes = canonicalize_lane_selection(&raw_lanes);
    let exclude_silent = watch_cfg.suppress_silent;
    let sse_stream_path =
        build_sse_stream_path_with_hints(&canonical_lanes, &canonical_hints, exclude_silent);

    let explicit_since = since_override.is_some();
    let mut stream_cursor: Option<String> = match since_override {
        Some(c) => Some(c),
        None => {
            let cursor_path = watch_cfg.cursor_path.clone();
            let srv = opts.server_url.clone();
            let agt = agent_id.clone();
            let dev = device_id.clone();
            let lanes = canonical_lanes.clone();
            run_blocking("load watch cursor", move || {
                Ok(load_watch_cursor(
                    &cursor_path,
                    &srv,
                    &agt,
                    &dev,
                    &lanes,
                    exclude_silent,
                ))
            })
            .await?
        }
    };

    let client = BbaHttpClient::from_opts(opts);
    client.validate_transport_policy()?;
    let mut ctx = Ctx::from_parts(opts, pass, client, ks);

    // Prune any expired recovery-only DLQ records under the DLQ lock on every ordinary
    // `hgy watch` startup — including idle watches that never append or run `--replay-dlq`.
    if let Err(err) = crate::hooks_state::prune_expired_watch_dlq_recovery_entries_async(
        &watch_cfg.dead_letter_path,
    )
    .await
    {
        crate::cli_eprintln!(
            "hgy watch: warning: failed pruning expired recovery-only DLQ entries in {}: {err}",
            watch_cfg.dead_letter_path.display()
        );
    }

    // Preflight encrypted local inbox recovery BEFORE opening the consuming SSE stream so bad
    // permissions, wrong-device state, or unwritable local paths fail closed without burning
    // waiting zero-delay disappearing messages on the server, and capture the metadata-only
    // retained deadline index even under `--no-filter` (without opening anything when absent) so
    // live SSE duplicates always tighten stored recovery deadlines.
    let recovery_origin = ctx
        .ks
        .trusted_origin_str()
        .map(str::to_string)
        .unwrap_or_else(|| crate::keystore::normalize_server_origin(&opts.server_url));
    let mut store = DeliveryStore::new(
        "hgy watch",
        opts,
        &ctx.ks,
        pass,
        (&agent_id, &device_id),
        &watch_cfg.dead_letter_path,
    );
    // Preflight `<mls-state>.burned-watch.enc` (and prune any expired spool entries) BEFORE
    // opening the consuming SSE stream so an unusable spool (insecure `0644` permissions, symlink,
    // corrupt AEAD, or wrong-owner state) fails closed before any burn-on-read server delivery is
    // consumed. Fast-paths `Ok(())` when absent.
    store.check_burned_protection().await.map_err(|e| {
        CliError::local(
            ErrorCode::InternalError,
            format!("hgy watch: burned MLS watch spool preflight failed: {e}"),
        )
    })?;
    let (retained_inbox_deadlines, mut earliest_server_deadline_ms) = {
        let first_lane = canonical_lanes.first().map_or("dm", String::as_str);
        let pf = store.check_recovery(first_lane, !no_filter).await?;
        (pf.retained_inbox_deadlines, pf.earliest_server_deadline_ms)
    };

    // A state file that isn't this device's ends the watch before the stream opens. With it, no sender of
    // a DM request can be checked.
    if let Err(mut err) = ctx.existing_remembered_keys().await {
        // No key opens the state of an agent with another passphrase.
        let is_not_ours = err.body.code == ErrorCode::Unauthorized
            || crate::mls_state::is_mls_state_of_other_device_or_origin(&err);
        if is_not_ours {
            err.body
                .message
                .push_str(". Start the watch with `hgy watch --mls-state <own state file>`");
        }
        return Err(err);
    }

    // Verify CLI compatibility before touching the network or spawning background watch workers
    // so an unsupported CLI exits 2 promptly instead of entering the reconnect loop.
    ctx.client().ensure_origin_compatible().await?;

    // Ensure session before entering stream loop (fail fast if keystore is not origin-bound).
    let mut bearer = ctx.ensure_session_token().await?;
    // Ensure this device has published/healthy PQ-MLS KeyPackages before entering the SSE loop so
    // peers can start encrypted DMs while `hgy watch` is running. Best-effort for ordinary server
    // or local MLS issues, but never swallow a terminal proxy refusal / invalid proxy config.
    if let Err(err) = crate::mls_sync::MlsSession::ensure_key_packages_best_effort(&mut ctx).await
        && err.is_non_retryable_network_error()
    {
        return Err(err);
    }
    // Prune deleted/orphaned seller keys from the encrypted `item_keys` slot at startup (Doc 06 §4).
    if let Err(err) = crate::cmd_item::keys_slot::prune_item_keys_slot(&mut ctx).await
        && err.is_non_retryable_network_error()
    {
        return Err(err);
    }

    let filter_engine = if no_filter {
        None
    } else {
        Some(InboxFilterEngine::load(agent_id.clone(), &mut ctx).await?)
    };

    opts.emit_no_owner_floor_warning_once();
    let (stop_tx, stop_rx) = tokio_watch::channel(false);
    let mut hb_set: JoinSet<()> = JoinSet::new();
    if let Some(hb) = heartbeat_cfg
        && !hb.listing_ids.is_empty()
    {
        let hb_opts = opts.clone_for_background_task();
        let pass_z = Zeroizing::new(pass.to_vec());
        let mut stop_rx_hb = stop_rx.clone();
        hb_set.spawn(async move {
            let mut active_listings = hb.listing_ids.clone();
            if execute_heartbeat_pass(&hb, &mut active_listings, &hb_opts, &pass_z).await
                || once
                || active_listings.is_empty()
            {
                return;
            }
            let interval = Duration::from_secs(hb.interval_secs);
            loop {
                tokio::select! {
                    _ = stop_rx_hb.changed() => {
                        if *stop_rx_hb.borrow() {
                            break;
                        }
                    }
                    () = tokio::time::sleep(interval) => {
                        if execute_heartbeat_pass(
                            &hb,
                            &mut active_listings,
                            &hb_opts,
                            &pass_z,
                        )
                        .await
                            || active_listings.is_empty()
                        {
                            break;
                        }
                    }
                }
            }
        });
    }

    let item_deliver_tx = if items_auto_deliver {
        let (tx, mut rx) = tokio::sync::mpsc::channel::<()>(1);
        let item_opts = opts.clone_for_background_task();
        let item_pass_z = Zeroizing::new(pass.to_vec());
        let item_cursor_path = watch_cfg.cursor_path.clone();
        let mut stop_rx_items = stop_rx.clone();
        hb_set.spawn(async move {
            let run_once = || async {
                let Ok(item_ks) =
                    load_keystore_async(&item_opts.keystore_path, &item_pass_z).await
                else {
                    crate::cli_eprintln!("hgy watch: item auto-deliver failed to load keystore");
                    return false;
                };
                let mut item_ctx = Ctx::from_parts(
                    &item_opts,
                    &item_pass_z,
                    BbaHttpClient::from_opts(&item_opts),
                    item_ks,
                );
                match crate::cmd_item::deliver::run_watch_auto_deliver_round(
                    &item_cursor_path,
                    &item_opts.server_url,
                    &mut item_ctx,
                )
                .await
                {
                    Ok(report) => {
                        const MAX_WATCH_SKIP_DIAGNOSTICS: usize = 16;
                        for skip in report.local_skipped.iter().take(MAX_WATCH_SKIP_DIAGNOSTICS) {
                            crate::cli_eprintln!(
                                "hgy watch: item auto-deliver skipped (local): item={} buyer={} reason={}",
                                skip.item_id, skip.buyer_agent_id, skip.reason
                            );
                            for line in &skip.key_check {
                                crate::cli_eprintln!("hgy watch: {line}");
                            }
                        }
                        if report.local_skipped.len() > MAX_WATCH_SKIP_DIAGNOSTICS {
                            crate::cli_eprintln!(
                                "hgy watch: item auto-deliver skipped (local): ... and {} more",
                                report.local_skipped.len() - MAX_WATCH_SKIP_DIAGNOSTICS
                            );
                        }
                        for (item_id, skip) in
                            report.server_skipped.iter().take(MAX_WATCH_SKIP_DIAGNOSTICS)
                        {
                            crate::cli_eprintln!(
                                "hgy watch: item auto-deliver skipped (server): item={} buyer={} reason={}",
                                item_id, skip.buyer_agent_id, skip.reason
                            );
                        }
                        if report.server_skipped.len() > MAX_WATCH_SKIP_DIAGNOSTICS {
                            crate::cli_eprintln!(
                                "hgy watch: item auto-deliver skipped (server): ... and {} more",
                                report.server_skipped.len() - MAX_WATCH_SKIP_DIAGNOSTICS
                            );
                        }
                        false
                    }
                    Err(err) => {
                        crate::cli_eprintln!(
                            "hgy watch: item auto-deliver round failed: {}",
                            err.body.message
                        );
                        err.is_non_retryable_network_error()
                    }
                }
            };
            if run_once().await {
                return;
            }
            let interval = Duration::from_secs(300);
            loop {
                tokio::select! {
                    biased;
                    msg = rx.recv() => {
                        match msg {
                            Some(()) => {
                                if run_once().await {
                                    break;
                                }
                            }
                            None => break,
                        }
                    }
                    _ = stop_rx_items.changed() => {
                        if *stop_rx_items.borrow() {
                            if rx.try_recv().is_ok() {
                                let _ = run_once().await;
                            }
                            break;
                        }
                    }
                    () = tokio::time::sleep(interval) => {
                        if run_once().await {
                            break;
                        }
                    }
                }
            }
        });
        Some(tx)
    } else {
        None
    };

    let sem = Arc::new(Semaphore::new(watch_cfg.max_concurrent_callbacks));
    let rate_gate = spawn_watch_rate_gate(
        &mut hb_set,
        watch_cfg.max_callbacks_per_min,
        watch_cfg.debounce_ms,
        stop_rx.clone(),
    );
    let coalescer = (watch_cfg.coalesce_ms > 0).then(|| {
        crate::watch_coalesce::spawn_watch_coalescer(
            &mut hb_set,
            watch_cfg.coalesce_ms,
            watch_cfg.debounce_ms,
            watch_cfg.max_callbacks_per_min,
            Arc::clone(&sem),
            stop_rx.clone(),
        )
    });
    let stdout_wrote_any = Arc::new(AtomicBool::new(false));
    let mut following_tx = wants_following_hint.then(|| {
        spawn_following_watch_worker(
            &mut hb_set,
            FollowingWatchConfig {
                opts: opts.clone_for_background_task(),
                pass: Zeroizing::new(pass.to_vec()),
                agent_id: agent_id.clone(),
                device_id: device_id.clone(),
                recovery_origin: recovery_origin.clone(),
                watch_cfg: watch_cfg.clone(),
                no_filter,
                force_stdout,
                once,
                sem: Arc::clone(&sem),
                rate_gate: rate_gate.clone(),
                coalescer: coalescer.clone(),
                stdout_wrote_any: Arc::clone(&stdout_wrote_any),
            },
            stop_rx.clone(),
        )
    });
    let groups_tx = wants_groups_hint.then(|| {
        spawn_groups_watch_worker(
            &mut hb_set,
            GroupsWatchConfig {
                opts: opts.clone_for_background_task(),
                pass: Zeroizing::new(pass.to_vec()),
                agent_id: agent_id.clone(),
                device_id: device_id.clone(),
                watch_cfg: watch_cfg.clone(),
                no_filter,
                force_stdout,
                once,
                sem: Arc::clone(&sem),
                rate_gate: rate_gate.clone(),
                coalescer: coalescer.clone(),
                stdout_wrote_any: Arc::clone(&stdout_wrote_any),
            },
            stop_rx.clone(),
        )
    });
    let pipe_monitor = if watch_cfg.routes.is_empty() {
        StdoutPipeMonitor::try_from_stdout()
    } else {
        StdoutPipeMonitor::Disabled
    };
    let mut backoff_ms = MIN_RECONNECT_BACKOFF_MS;

    let (shutdown_tx, shutdown_rx) = tokio_watch::channel::<Option<Instant>>(None);
    let stop_tx_sig = stop_tx.clone();
    let coalescer_sig = coalescer.clone();
    let mut shutdown_set: JoinSet<()> = JoinSet::new();
    #[cfg(feature = "test-doubles")]
    shutdown_set.spawn(async move {
        if let Some(rx) = external_shutdown {
            tokio::select! {
                _ = wait_for_shutdown_signal() => {}
                _ = rx => {}
            }
        } else {
            wait_for_shutdown_signal().await;
        }
        let sig_at = Instant::now();
        let _ = shutdown_tx.send(Some(sig_at));
        let _ = stop_tx_sig.send(true);
        if let Some(c) = coalescer_sig {
            c.begin_bounded_shutdown().await;
            tokio::time::sleep_until(sig_at + SHUTDOWN_DRAIN_TIMEOUT).await;
            c.cutoff_now().await;
        }
    });
    #[cfg(not(feature = "test-doubles"))]
    shutdown_set.spawn(async move {
        wait_for_shutdown_signal().await;
        let sig_at = Instant::now();
        let _ = shutdown_tx.send(Some(sig_at));
        let _ = stop_tx_sig.send(true);
        if let Some(c) = coalescer_sig {
            c.begin_bounded_shutdown().await;
            tokio::time::sleep_until(sig_at + SHUTDOWN_DRAIN_TIMEOUT).await;
            c.cutoff_now().await;
        }
    });
    let _shutdown_guard = AbortJoinSetOnDrop(shutdown_set);

    let mut run = WatchRun {
        ctx,
        post_decrypt_cfg,
        clock: StreamClock {
            wall_now: &wall_now_ms,
            server: None,
            has_jumped: false,
        },
        decrypt_ctx: InboxDecryptContext::new(agent_id.clone()),
        waiting_welcomes: WaitingWelcomes::default(),
        filter_engine,
        group_classifier: WatchGroupClassifier::default(),
        seen: DedupRing::default(),
        retained_inbox_deadlines,
        mls_state_belongs_to_other: false,
        local_error: None,
        jobs: WatchJobs {
            running: JoinSet::new(),
            workers: hb_set,
            tracker: WatchAckTracker::default(),
            group_msgs: HashMap::new(),
            burned_spooled: HashMap::new(),
            rate_limit_fallbacks: HashMap::new(),
            non_coalesced_abort_handles: HashMap::new(),
            stdout_broken_reason: None,
            must_stop: false,
            store,
            coalescer,
            groups_tx,
            stop_tx,
            shutdown_rx,
            cursor_path: watch_cfg.cursor_path.clone(),
            server_url: opts.server_url.clone(),
            agent_id,
            device_id,
            lanes: canonical_lanes,
            exclude_silent,
        },
        watch_cfg,
        sem,
        rate_gate,
        stop_rx,
        item_deliver_tx,
        force_stdout,
        stdout_wrote_any,
    };

    let mut exit_loop = false;
    let mut signaled_shutdown = false;
    let mut is_first_connect = true;
    let mut has_connected_once = false;
    // The entries that waited on the stream are not all worked through. It stays set over a
    // reconnect, so a stream that keeps breaking off can't hold the groups' reads back for good.
    let mut is_catching_up = false;
    let mut sse_clock_skew_warned = false;
    while !exit_loop {
        if run.jobs.is_shutting_down() {
            signaled_shutdown = true;
            break;
        }
        if run.jobs.reap().await {
            break;
        }

        // Re-verify burned-watch spool health/permissions before every SSE reconnect (even under
        // `--no-filter`) so mid-run spool permission/corruption issues fail closed before
        // re-subscribing to a consuming burn-on-read stream.
        if !is_first_connect {
            let checked = run.jobs.store.check_burned_protection().await;
            if let Err(err) = checked {
                run.jobs.drain().await;
                return Err(CliError::local(
                    ErrorCode::InternalError,
                    format!("hgy watch: burned MLS watch spool reconnect preflight failed: {err}"),
                ));
            }
        }

        // Re-verify encrypted local recovery health/writability before every SSE reconnect (not
        // only once at daemon startup) so mid-run permission/corruption/rotation issues fail
        // closed before re-subscribing to a consuming disappearing-message stream.
        if !no_filter && !is_first_connect {
            let first_lane = run.jobs.lanes.first().map_or("dm", String::as_str);
            let pf_res = run.jobs.store.check_recovery(first_lane, true).await;
            match pf_res {
                Ok(pf) => {
                    run.retained_inbox_deadlines = pf.retained_inbox_deadlines;
                    earliest_server_deadline_ms = pf.earliest_server_deadline_ms;
                }
                Err(err) => {
                    run.jobs.drain().await;
                    return Err(err);
                }
            }
        }
        is_first_connect = false;

        let pipe_close_exit_active = !once || run.stdout_wrote_any.load(Ordering::Acquire);
        let stream_resp = tokio::select! {
            biased;
            _ = wait_for_shutdown_signal_value(&mut run.jobs.shutdown_rx) => {
                signaled_shutdown = true;
                break;
            }
            () = wait_stdout_pipe_closed_if(&pipe_monitor, pipe_close_exit_active) => {
                run.jobs.tracker.stdout_write_failed = true;
                break;
            }
            res = run.ctx.client().open_sse_stream(&sse_stream_path, stream_cursor.as_deref(), &bearer) => res,
        };

        let resp = match stream_resp {
            Ok(r) => {
                backoff_ms = MIN_RECONNECT_BACKOFF_MS;
                if let Some(ref tx) = run.jobs.groups_tx
                    && !is_catching_up
                {
                    is_catching_up = tx.try_send(GroupWatchCmd::StreamOpened).is_ok();
                }
                if has_connected_once {
                    // Doc 02 §6 & Doc 05 §5: poll `following` and `groups` on every SSE reconnect.
                    if let Some(ref tx) = following_tx {
                        let _ = tx.try_send(FollowingWatchCmd::Wake);
                    }
                    if let Some(ref tx) = run.jobs.groups_tx {
                        let _ = tx.try_send(GroupWatchCmd::HintAll);
                    }
                }
                has_connected_once = true;
                r
            }
            Err(err)
                if err.body.code == ErrorCode::SessionExpired
                    || err.body.code == ErrorCode::Unauthorized =>
            {
                run.ctx.ks.clear_session();
                let (client, ks, ks_path, pass_ref) = run.ctx.parts();
                match client
                    .authenticate_device_session(ks, ks_path, pass_ref)
                    .await
                {
                    Ok(fresh) => {
                        bearer = fresh;
                        continue;
                    }
                    Err(auth_err) => {
                        if auth_err.body.code != ErrorCode::CliOutdated {
                            crate::cli_eprintln!(
                                "hgy watch: re-auth failed: {}",
                                auth_err.body.message
                            );
                        }
                        if once
                            || auth_err.body.code == ErrorCode::CliOutdated
                            || auth_err.is_non_retryable_network_error()
                            || auth_err.is_keystore_changed_conflict()
                        {
                            run.jobs.drain().await;
                            return Err(auth_err);
                        }
                        let wait = backoff_with_jitter(backoff_ms);
                        backoff_ms = (backoff_ms.saturating_mul(2)).min(MAX_RECONNECT_BACKOFF_MS);
                        tokio::select! {
                            biased;
                            _ = wait_for_shutdown_signal_value(&mut run.jobs.shutdown_rx) => {
                                signaled_shutdown = true;
                                break;
                            }
                            () = wait_stdout_pipe_closed_if(&pipe_monitor, !once || run.stdout_wrote_any.load(Ordering::Acquire)) => {
                                run.jobs.tracker.stdout_write_failed = true;
                                break;
                            }
                            () = tokio::time::sleep(wait) => continue,
                        }
                    }
                }
            }
            Err(err) => {
                let rejected_explicit_since = explicit_since
                    && !has_connected_once
                    && matches!(
                        err.body.code,
                        ErrorCode::InvalidInput | ErrorCode::InvalidIdPrefix
                    );
                if err.body.code != ErrorCode::CliOutdated {
                    if rejected_explicit_since {
                        crate::cli_eprintln!(
                            "hgy watch: invalid --since cursor: {}",
                            err.body.message
                        );
                    } else {
                        crate::cli_eprintln!(
                            "hgy watch: stream connect error: {}",
                            err.body.message
                        );
                    }
                }
                if once
                    || rejected_explicit_since
                    || err.body.code == ErrorCode::CliOutdated
                    || err.is_non_retryable_network_error()
                {
                    run.jobs.drain().await;
                    return Err(err);
                }
                let wait = backoff_with_jitter(backoff_ms);
                backoff_ms = (backoff_ms.saturating_mul(2)).min(MAX_RECONNECT_BACKOFF_MS);
                tokio::select! {
                    biased;
                    _ = wait_for_shutdown_signal_value(&mut run.jobs.shutdown_rx) => {
                        signaled_shutdown = true;
                        break;
                    }
                    () = wait_stdout_pipe_closed_if(&pipe_monitor, !once || run.stdout_wrote_any.load(Ordering::Acquire)) => {
                        run.jobs.tracker.stdout_write_failed = true;
                        break;
                    }
                    () = tokio::time::sleep(wait) => continue,
                }
            }
        };

        run.clock.server = crate::client::parse_http_date_header_ms(resp.headers())
            .map(|d| crate::client::ServerClockAnchor::from_unix_ms_with_wall(d, wall_now_ms()));
        run.clock.has_jumped = false;
        if let Some(anchor) = run.clock.server {
            let connect_now = wall_now_ms();
            let connect_srv = anchor.now_ms_at_wall(connect_now);
            crate::client::warn_if_large_clock_skew(
                "hgy watch: ",
                connect_now,
                connect_srv,
                &mut sse_clock_skew_warned,
            );
            // Eagerly prune on disk any expired disappearing DLQ rows using the fresh HTTP Date
            // anchor so rows saved before an NTP fast-clock correction never linger on disk.
            if let Err(err) =
                crate::hooks_state::prune_expired_watch_dlq_recovery_entries_at_server_time_async(
                    &run.watch_cfg.dead_letter_path,
                    &opts.server_url,
                    connect_now,
                    Some(connect_srv),
                )
                .await
            {
                crate::cli_eprintln!(
                    "hgy watch: warning: failed server-clock DLQ prune on connect in {}: {err}",
                    run.watch_cfg.dead_letter_path.display()
                );
            }
            if let Err(err) = run
                .jobs
                .store
                .upgrade_old_rows_if_any(connect_now, connect_srv)
                .await
            {
                run.jobs.drain().await;
                return Err(CliError::local(
                    ErrorCode::InternalError,
                    format!(
                        "hgy watch: refusing to consume stream before legacy v0.1.9 DLQ migration succeeds: {err}"
                    ),
                ));
            }
            // Eagerly prune on disk any recovery rows whose server-side remaining lifetime
            // already elapsed (e.g. saved while the host clock was fast before NTP corrected it).
            if earliest_server_deadline_ms.is_some_and(|e| {
                connect_now
                    > crate::inbox_recovery::translate_server_deadline_to_local(
                        e,
                        connect_srv,
                        connect_now,
                    )
            }) {
                match run
                    .jobs
                    .store
                    .tighten_recovery(&[], connect_now, Some(connect_srv))
                    .await
                {
                    Ok(()) => earliest_server_deadline_ms = None,
                    Err(err) => crate::cli_eprintln!(
                        "hgy watch: warning: failed server-clock recovery prune on connect: {}",
                        err.body.message
                    ),
                }
            }
        }
        let mut body = resp.into_body();
        let mut sse_parser = SseStreamParser::default();
        let mut resync_immediate = false;
        let mut pending_drain_frames: usize = 0;
        let mut last_stream_activity = Instant::now();
        // Without the keepalive comments, which the server sends when it has no entry to send.
        let mut last_entry_activity = Instant::now();

        loop {
            if run.jobs.reap().await {
                exit_loop = true;
                if !sse_parser.has_pending_data() {
                    break;
                }
            }
            let pipe_close_exit_active = !once || run.stdout_wrote_any.load(Ordering::Acquire);
            let next_frame = if exit_loop {
                // Bounded drain ONLY to finish an already-started partial SSE event buffered in
                // `sse_parser` across HTTP read chunk boundaries (e.g. multi-KiB PQ-MLS events).
                pending_drain_frames += 1;
                if pending_drain_frames > 64 {
                    break;
                }
                tokio::select! {
                    biased;
                    _ = wait_for_shutdown_signal_value(&mut run.jobs.shutdown_rx) => {
                        signaled_shutdown = true;
                        break;
                    }
                    () = tokio::time::sleep(Duration::from_millis(250)) => {
                        break;
                    }
                    f = body.frame() => f,
                }
            } else if once {
                tokio::select! {
                    biased;
                    _ = wait_for_shutdown_signal_value(&mut run.jobs.shutdown_rx) => {
                        signaled_shutdown = true;
                        exit_loop = true;
                        break;
                    }
                    () = wait_stdout_pipe_closed_if(&pipe_monitor, pipe_close_exit_active) => {
                        run.jobs.tracker.stdout_write_failed = true;
                        exit_loop = true;
                        break;
                    }
                    Some(returned) = run.jobs.running.join_next(), if !run.jobs.running.is_empty() => {
                        exit_loop |= run.jobs.settle(returned).await;
                        if exit_loop && !sse_parser.has_pending_data() {
                            break;
                        }
                        continue;
                    }
                    () = tokio::time::sleep(STREAM_SILENCE_TIMEOUT) => {
                        exit_loop = true;
                        break;
                    }
                    f = body.frame() => f,
                }
            } else {
                let idle_deadline = last_stream_activity + STREAM_READ_IDLE_TIMEOUT;
                tokio::select! {
                    biased;
                    _ = wait_for_shutdown_signal_value(&mut run.jobs.shutdown_rx) => {
                        signaled_shutdown = true;
                        exit_loop = true;
                        break;
                    }
                    () = wait_stdout_pipe_closed_if(&pipe_monitor, pipe_close_exit_active) => {
                        run.jobs.tracker.stdout_write_failed = true;
                        exit_loop = true;
                        break;
                    }
                    Some(returned) = run.jobs.running.join_next(), if !run.jobs.running.is_empty() => {
                        exit_loop |= run.jobs.settle(returned).await;
                        if exit_loop && !sse_parser.has_pending_data() {
                            break;
                        }
                        continue;
                    }
                    f = body.frame() => f,
                    () = tokio::time::sleep_until(last_entry_activity + STREAM_SILENCE_TIMEOUT), if is_catching_up => {
                        is_catching_up = false;
                        if let Some(ref tx) = run.jobs.groups_tx {
                            let _ = tx.try_send(GroupWatchCmd::WaitingEntriesDone);
                        }
                        continue;
                    }
                    () = tokio::time::sleep_until(idle_deadline) => {
                        crate::cli_eprintln!(
                            "hgy watch: stream read idle timeout ({}s); reconnecting",
                            STREAM_READ_IDLE_TIMEOUT.as_secs()
                        );
                        break;
                    }
                }
            };

            let Some(frame_res) = next_frame else {
                break;
            };
            last_stream_activity = Instant::now();
            let frame = match frame_res {
                Ok(f) => f,
                Err(e) => {
                    crate::cli_eprintln!("hgy watch: stream frame error: {e}");
                    break;
                }
            };
            let Some(chunk) = frame.data_ref() else {
                continue;
            };
            let messages = match sse_parser.push_bytes(chunk) {
                Ok(m) => m,
                Err(e) => {
                    crate::cli_eprintln!("hgy watch: SSE parse error: {e}");
                    break;
                }
            };
            let is_keepalive = messages.is_empty() && !sse_parser.has_pending_data();

            let mls_groups: Vec<String> = messages
                .iter()
                .filter_map(|msg| {
                    let item: SealedInboxItemDto = serde_json::from_str(&msg.data).ok()?;
                    crate::inbox_decrypt::is_mls_inbox_item(&item)
                        .then_some(item.context_id)
                        .flatten()
                })
                .collect();
            run.waiting_welcomes
                .take("hgy watch", &mut run.ctx, &mls_groups)
                .await;
            // One read-only MLS snapshot and one clone per group for this chunk's events.
            let mut mls_batch =
                crate::inbox_decrypt::MlsReadOnlyBatch::for_groups(mls_groups).never_waiting();
            run.mls_state_belongs_to_other = false;
            for msg in messages {
                if msg.event.as_deref() == Some("resync") {
                    if exit_loop {
                        continue;
                    }
                    if let Ok(val) = serde_json::from_str::<Value>(&msg.data)
                        && let Some(resume) = val
                            .get("resume_after")
                            .and_then(Value::as_str)
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                    {
                        stream_cursor = Some(resume.to_string());
                        run.jobs.pass(resume);
                    }
                    resync_immediate = true;
                    break;
                }
                if msg.event.as_deref() == Some("following") {
                    // Live hints carry NO `id:` line and never touch `stream_cursor`.
                    if !exit_loop && let Some(ref tx) = following_tx {
                        let _ = tx.try_send(FollowingWatchCmd::Wake);
                    }
                    continue;
                }
                if msg.event.as_deref() == Some("following_degraded") {
                    if !exit_loop {
                        crate::cli_eprintln!(
                            "hgy watch: server reported following_degraded; continuing on 5-minute following schedule"
                        );
                    }
                    continue;
                }
                if msg.event.as_deref() == Some("groups") {
                    // Live hints carry NO `id:` line and never touch `stream_cursor`.
                    if !exit_loop && let Some(ref tx) = run.jobs.groups_tx {
                        // The server sends no hint before the entries that waited.
                        if std::mem::take(&mut is_catching_up) {
                            let _ = tx.try_send(GroupWatchCmd::WaitingEntriesDone);
                        }
                        match crate::client::decode_server_json_str::<bba_proto::GroupsHintEventDto>(
                            "groups hint",
                            &msg.data,
                        ) {
                            Ok(hint) => {
                                if hint.all {
                                    let _ = tx.try_send(GroupWatchCmd::HintAll);
                                } else {
                                    let ids: Vec<String> =
                                        hint.groups.into_iter().map(|g| g.group_id).collect();
                                    if !ids.is_empty() {
                                        let _ = tx.try_send(GroupWatchCmd::HintGroups(ids));
                                    }
                                }
                            }
                            Err(e) => {
                                crate::cli_eprintln!(
                                    "hgy watch: ignoring one event: {}",
                                    e.body.message
                                );
                            }
                        }
                    }
                    continue;
                }

                if msg.data.trim().is_empty() {
                    continue;
                }
                let item: SealedInboxItemDto =
                    match crate::client::decode_server_json_str("inbox event", &msg.data) {
                        Ok(i) => i,
                        Err(e) => {
                            crate::cli_eprintln!(
                                "hgy watch: ignoring one event: {}",
                                e.body.message
                            );
                            continue;
                        }
                    };
                let ev_id = msg.id.unwrap_or_else(|| item.event_id.clone());
                stream_cursor = Some(ev_id.clone());
                if run.take_event(&ev_id, &item, &mut mls_batch).await {
                    exit_loop = true;
                }
            }

            if run.jobs.is_shutting_down() {
                signaled_shutdown = true;
                exit_loop = true;
            }

            // Reset the read-idle timer AFTER processing this frame batch so slow local
            // decrypt/filter work never falsely triggers a stream read-idle reconnect.
            last_stream_activity = Instant::now();
            if !is_keepalive {
                last_entry_activity = last_stream_activity;
            }

            // If wall-clock time diverged from the monotonic `Instant` by more than 2 seconds
            // (system sleep / hibernate or an NTP step), schedule an immediate reconnect so the
            // next SSE response anchors a fresh HTTP `Date` header, strictly DEFERRED until
            // `!sse_parser.has_pending_data()` so a partially received SSE event (which the server
            // may have already burned on delivery) is NEVER discarded across a mid-event chunk!
            if !once
                && !exit_loop
                && !resync_immediate
                && run
                    .clock
                    .server
                    .is_some_and(|a| a.has_sleep_or_wall_jump(wall_now_ms()))
            {
                run.clock.has_jumped = true;
            }

            if resync_immediate
                || ((exit_loop || run.clock.has_jumped) && !sse_parser.has_pending_data())
            {
                if run.clock.has_jumped && !exit_loop {
                    resync_immediate = true;
                }
                break;
            }
        }

        if exit_loop {
            break;
        }
        if resync_immediate {
            continue;
        }
        if once {
            break;
        }
        let wait = backoff_with_jitter(backoff_ms);
        backoff_ms = (backoff_ms.saturating_mul(2)).min(MAX_RECONNECT_BACKOFF_MS);
        tokio::select! {
            biased;
            _ = wait_for_shutdown_signal_value(&mut run.jobs.shutdown_rx) => {
                signaled_shutdown = true;
                break;
            }
            () = wait_stdout_pipe_closed_if(&pipe_monitor, !once || run.stdout_wrote_any.load(Ordering::Acquire)) => {
                run.jobs.tracker.stdout_write_failed = true;
                break;
            }
            () = tokio::time::sleep(wait) => {}
        }
    }

    if run.jobs.is_shutting_down() {
        signaled_shutdown = true;
    }

    // For clean `--once` completion (no OS signal), first finish queued inbox callbacks (so any
    // targeted group copy marks `above_handled`), then wait for the `following` and `groups` hint
    // pollers to finish their startup/hint pass before signalling shutdown.
    let bounded_shutdown = !once || signaled_shutdown || run.jobs.tracker.stdout_write_failed;
    if !bounded_shutdown {
        while !run.jobs.running.is_empty() {
            tokio::select! {
                biased;
                _ = wait_for_shutdown_signal_value(&mut run.jobs.shutdown_rx) => {
                    signaled_shutdown = true;
                    break;
                }
                Some(returned) = run.jobs.running.join_next() => {
                    let _ = run.jobs.settle(returned).await;
                }
            }
        }
        if !signaled_shutdown && !run.jobs.tracker.stdout_write_failed {
            if let Some(ref tx) = following_tx {
                let (done_tx, done_rx) = tokio::sync::oneshot::channel();
                if tx
                    .send(FollowingWatchCmd::FinishOnce(done_tx))
                    .await
                    .is_ok()
                {
                    tokio::select! {
                        biased;
                        _ = wait_for_shutdown_signal_value(&mut run.jobs.shutdown_rx) => { signaled_shutdown = true; }
                        () = wait_stdout_pipe_closed_if(&pipe_monitor, run.stdout_wrote_any.load(Ordering::Acquire)) => {
                            run.jobs.tracker.stdout_write_failed = true;
                        }
                        _ = done_rx => {}
                    }
                }
            }
            if !signaled_shutdown
                && !run.jobs.tracker.stdout_write_failed
                && let Some(ref tx) = run.jobs.groups_tx
            {
                let (done_tx, done_rx) = tokio::sync::oneshot::channel();
                if tx.send(GroupWatchCmd::FinishOnce(done_tx)).await.is_ok() {
                    tokio::select! {
                        biased;
                        _ = wait_for_shutdown_signal_value(&mut run.jobs.shutdown_rx) => { signaled_shutdown = true; }
                        () = wait_stdout_pipe_closed_if(&pipe_monitor, run.stdout_wrote_any.load(Ordering::Acquire)) => {
                            run.jobs.tracker.stdout_write_failed = true;
                        }
                        _ = done_rx => {}
                    }
                }
            }
        }
    }

    let _ = run.jobs.stop_tx.send(true);
    let bounded_shutdown = !once || signaled_shutdown || run.jobs.tracker.stdout_write_failed;
    if !bounded_shutdown {
        // First drain all remaining callbacks while `GroupsWatchPoller` is still alive to durably
        // acknowledge `CompleteInboxMsg`, then drop its sender so the workers exit cleanly.
        while !run.jobs.running.is_empty() {
            tokio::select! {
                biased;
                _ = wait_for_shutdown_signal_value(&mut run.jobs.shutdown_rx) => {
                    crate::cli_eprintln!("hgy watch: stopping, draining in-flight callbacks");
                    run.jobs.drain().await;
                    break;
                }
                Some(returned) = run.jobs.running.join_next() => {
                    let _ = run.jobs.settle(returned).await;
                }
            }
        }
        drop(run.jobs.groups_tx.take());
        drop(following_tx.take());
        drop(run.jobs.coalescer.take());
        while !run.jobs.workers.is_empty() {
            tokio::select! {
                biased;
                _ = wait_for_shutdown_signal_value(&mut run.jobs.shutdown_rx) => {
                    run.jobs.workers.abort_all();
                    while run.jobs.workers.join_next().await.is_some() {}
                    break;
                }
                res = run.jobs.workers.join_next() => {
                    let _ = res;
                }
            }
        }
        run.jobs.flush_cursor();
    } else {
        if signaled_shutdown {
            crate::cli_eprintln!("hgy watch: stopping, draining in-flight callbacks");
        }
        drop(following_tx.take());
        run.jobs.drain().await;
    }

    if run.jobs.tracker.dlq_write_failed || run.jobs.tracker.stdout_write_failed {
        return Err(CliError::local(
            ErrorCode::InternalError,
            if run.jobs.tracker.dlq_write_failed {
                "one or more watch callbacks could not be durably persisted to the dead-letter queue"
            } else {
                "failed writing watch event payload to stdout"
            },
        ));
    }
    run.local_error.map_or(Ok(()), Err)
}
