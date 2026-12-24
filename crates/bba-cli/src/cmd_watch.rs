//! `hgy watch` SSE daemon, `--replay-dlq`, `[on_availability_heartbeat]` background loop,
//! and shared `[watch.routes.*]` dispatch pipeline for `hgy inbox --run-hooks`.

use crate::blocking_io::{load_keystore_async, run_blocking};
use crate::client::{BbaHttpClient, CliError, percent_encode};
use crate::hooks_config::{
    AvailabilityHeartbeatConfig, HooksConfig, WatchDaemonConfig, WatchPayloadFormat,
};
use crate::hooks_runtime::load_hooks_config_for_opts;
use crate::hooks_runtime::{
    WatchDlqAppendOutcome, WatchDlqEntry, acquire_dlq_replay_lock, dispatch_watch_route,
    generate_dlq_entry_id, normalize_origin_key, now_unix_ms,
};
use crate::hooks_state::append_watch_dlq_entry_async;
use crate::inbox_decrypt::{DecryptedInboxItem, InboxDecryptContext};
use crate::inbox_filter::{FilterDecision, InboxFilterEngine};
use crate::keystore::LocalKeystoreState;
use crate::watch::run_json_hook_command;
use crate::watch_coalesce::{CoalesceDispatchOutcome, CoalesceSubmit, WatchCoalescerHandle};
use crate::watch_hints::{
    FollowingWatchCmd, FollowingWatchConfig, GroupWatchCmd, GroupsWatchConfig,
    InboxMlsGroupDisposition, spawn_following_watch_worker, spawn_groups_watch_worker,
    spawn_watch_rate_gate,
};
use crate::watch_stream::{
    CompleteJobDlqState, DedupRing, SseStreamParser, WatchAckTracker, WatchJobOutcome,
    build_sse_stream_path_with_hints, canonicalize_hint_selection, canonicalize_lane_selection,
    format_bounded_event_ids, load_watch_cursor,
};
use crate::{
    GlobalOpts, apply_global_flag, bad_input, detect_global_flag, keystore_err, next_str,
    parse_arg_err, require_passphrase, sign_request_with_device,
};
use bba_crypto::{SignedActionContext, random_bytes};
use bba_proto::{
    ErrorCode, IdKind, InboxLane, MarketListingViewDto, SealedInboxItemDto, SignedActionDto,
    parse_typed_id,
};
use http_body_util::BodyExt as _;
use lexopt::prelude::*;
use serde_json::{Value, json};
use std::collections::{HashMap, HashSet, VecDeque};
use std::io::Write as _;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::{Semaphore, watch as tokio_watch};
use tokio::task::JoinSet;
use tokio::time::Instant;
use zeroize::Zeroizing;

const MAX_WATCH_PENDING_QUEUE: usize = 256;
pub(crate) const SHUTDOWN_DRAIN_TIMEOUT: Duration = Duration::from_secs(5);
pub(crate) const ONCE_IDLE_TIMEOUT: Duration = Duration::from_millis(350);
/// Steady-state SSE read-idle timeout (server emits keepalive comments every ~15s) so half-open
/// TCP sockets are detected and reconnected with `Last-Event-ID`.
pub(crate) const STREAM_READ_IDLE_TIMEOUT: Duration = Duration::from_secs(90);
pub(crate) const MIN_RECONNECT_BACKOFF_MS: u64 = 1_000;
pub(crate) const MAX_RECONNECT_BACKOFF_MS: u64 = 30_000;
const WATCH_LOCK_WAIT: Duration = Duration::from_millis(500);

struct SharedWatchLockGuard {
    _file: std::fs::File,
}

/// Acquire a shared (`flock(LOCK_SH | LOCK_NB)`) advisory OS lock on sibling `.hgy-watch.lock`
/// beside `keystore_path` across active `hgy watch` runs (`--once`, continuous, and `--replay-dlq`),
/// allowing concurrent watchers to coexist while enabling `hgy upgrade` to detect active runs via
/// a non-blocking exclusive probe.
async fn acquire_shared_watch_lock(keystore_path: &Path) -> Result<SharedWatchLockGuard, CliError> {
    let parent = keystore_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    crate::hooks_state::ensure_private_parent_dir_shared(parent, "watch")?;
    let lock_path = parent.join(".hgy-watch.lock");
    #[cfg(unix)]
    let euid = crate::hooks_config::current_effective_uid()
        .map_err(|e| CliError::local(ErrorCode::InternalError, e))?;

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

    let deadline = Instant::now() + WATCH_LOCK_WAIT;
    loop {
        match file.try_lock_shared() {
            Ok(()) => return Ok(SharedWatchLockGuard { _file: file }),
            Err(std::fs::TryLockError::WouldBlock) => {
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
            }
            Err(std::fs::TryLockError::Error(e)) => {
                return Err(CliError::local(
                    ErrorCode::InternalError,
                    format!("lock watch lock {}: {e}", lock_path.display()),
                ));
            }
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
    async fn is_group(
        &mut self,
        channel_id: &str,
        client: &BbaHttpClient,
        ks: &mut LocalKeystoreState,
        ks_path: &Path,
        pass: &[u8],
    ) -> bool {
        if parse_typed_id(IdKind::Channel, channel_id).is_err() {
            return false;
        }
        if self.known_groups.contains(channel_id) {
            return true;
        }
        if self.known_non_groups.contains(channel_id) {
            return false;
        }
        match crate::watch_hints::fetch_caller_group_ids_with_client(client, ks, ks_path, pass)
            .await
        {
            Ok(ids) => {
                self.known_groups = ids.into_iter().collect();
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

fn build_callback_payload(dec: &DecryptedInboxItem) -> Value {
    let mut payload = json!({
        "event_id": dec.event_id,
        "route": dec.route,
        "lane": dec.lane,
        "prompt_injection_warnings": dec.pi_warnings,
        "fenced_body": dec.fenced_body,
    });
    // The sender, only when it is verified (an MLS credential, or a signed market payload).
    if dec.sender_verified == Some(true)
        && let Some(sender) = dec.sender_agent_id.as_deref()
        && let Some(obj) = payload.as_object_mut()
    {
        obj.insert("sender_agent_id".into(), json!(sender));
    }
    crate::off_platform_notice::insert_json(&mut payload, &dec.off_platform);
    if let Some(ref screened) = dec.screened
        && let Some(obj) = payload.as_object_mut()
    {
        screened.apply_to_watch_callback_json(obj, &format!("{}:{}", dec.lane, dec.event_id));
    }
    payload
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
    let entry = WatchDlqEntry::callback_failure(crate::hooks_state::CallbackFailureRow {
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
        screened_extras: crate::hooks_state::DlqScreenedExtras::default(),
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

enum InboxHookTaskOutcome {
    Succeeded {
        burned_spool: Option<(String, String)>,
        quarantine_target: Option<crate::quarantine_retire::QuarantinedDeliveryTarget>,
        screened_copy_retire: Option<(String, String, Option<String>)>,
    },
    Failed {
        entry: Box<WatchDlqEntry>,
        burned_spool: Option<(String, String)>,
        quarantine_target: Option<crate::quarantine_retire::QuarantinedDeliveryTarget>,
        screened_copy_retire: Option<(String, String, Option<String>)>,
        rate_limited: bool,
    },
    FailedExpired {
        event_id: String,
        burned_spool: Option<(String, String)>,
        quarantine_target: Option<crate::quarantine_retire::QuarantinedDeliveryTarget>,
        screened_copy_retire: Option<(String, String, Option<String>)>,
        rate_limited: bool,
    },
}

/// Explicit `[post_decrypt]` quarantine verdict captured during `hgy inbox --run-hooks` so
/// callback processing sends ONLY the quarantine notice and persists failed callbacks as a
/// notice-only `DlqMlsReplay::LocalSealed` copy (never the original `SealedItem` ciphertext).
#[derive(Debug, Clone)]
pub struct InboxMlsQuarantine {
    pub fenced_notice: String,
    pub sender_agent_id: Option<String>,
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
    pub sender_agent_id: Option<String>,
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

/// Dispatch decrypted `hgy inbox --run-hooks` items through the exact same `[watch.routes.*]`
/// anti-storm / origin-bound DLQ pipeline as `hgy watch`, translating disappearing callback-failure
/// DLQ retention deadlines using the HTTP `Date` [`ServerClockAnchor`] when present.
#[allow(
    dead_code,
    clippy::too_many_arguments,
    reason = "kept as a thin wrapper for callers without MLS state context"
)]
pub async fn run_inbox_hooks_for_items(
    watch_cfg: &WatchDaemonConfig,
    items: &[DecryptedInboxItem],
    server_url: &str,
    agent_id: &str,
    device_id: &str,
    pass: &[u8],
    server_clock: Option<crate::client::ServerClockAnchor>,
) -> Result<(usize, usize), CliError> {
    let wrapped: Vec<InboxHookItem> = items
        .iter()
        .cloned()
        .map(|dec| InboxHookItem {
            dec,
            local_deadline_ms: None,
            server_deadline_ms: None,
            mls_quarantine: None,
            mls_screened_copy: None,
        })
        .collect();
    run_inbox_hooks_for_items_inner(
        None,
        watch_cfg,
        &wrapped,
        server_url,
        agent_id,
        device_id,
        pass,
        server_clock,
    )
    .await
}

/// Variant of [`run_inbox_hooks_for_items`] with MLS state context so burn-on-read `SealedItem`
/// deliveries are protected in `<mls-state>.burned-watch.enc` BEFORE callback processing (closing
/// the window after `hgy inbox` stdout drains the inbox copy), explicit `[post_decrypt]`
/// quarantines persist notice-only `LocalSealed` rows, original receipt deadlines clamp retried
/// items before sealing, and protection is cleaned up immediately when callbacks succeed or expire.
#[allow(
    dead_code,
    clippy::too_many_arguments,
    reason = "needs MLS state path, keystore identity, watch config, inbox hook items, origin, credentials, and clock"
)]
pub async fn run_inbox_hooks_for_items_with_mls(
    opts: &GlobalOpts,
    ks: &LocalKeystoreState,
    watch_cfg: &WatchDaemonConfig,
    items: &[InboxHookItem],
    server_url: &str,
    agent_id: &str,
    device_id: &str,
    pass: &[u8],
    server_clock: Option<crate::client::ServerClockAnchor>,
) -> Result<(usize, usize), CliError> {
    run_inbox_hooks_for_items_inner(
        Some((opts, ks)),
        watch_cfg,
        items,
        server_url,
        agent_id,
        device_id,
        pass,
        server_clock,
    )
    .await
}

#[allow(
    clippy::too_many_arguments,
    reason = "shared inbox --run-hooks dispatch pipeline with optional burned-watch spool protection"
)]
async fn run_inbox_hooks_for_items_inner(
    mls_ctx: Option<(&GlobalOpts, &LocalKeystoreState)>,
    watch_cfg: &WatchDaemonConfig,
    items: &[InboxHookItem],
    server_url: &str,
    agent_id: &str,
    device_id: &str,
    pass: &[u8],
    server_clock: Option<crate::client::ServerClockAnchor>,
) -> Result<(usize, usize), CliError> {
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
    let mut join_set: JoinSet<InboxHookTaskOutcome> = JoinSet::new();
    let mut recent_window: VecDeque<Instant> = VecDeque::new();
    let mut last_route_at: HashMap<String, Instant> = HashMap::new();
    let mut dlq_copy_cache = bba_crypto::InboxRecoveryKeyCache::default();
    let mut dlq_seal_state_ensured = false;
    let mut dispatched = 0usize;
    let mut failed = 0usize;
    let mut expired_omitted_ids: Vec<String> = Vec::new();
    let mut release_burned: Vec<(String, String)> = Vec::new();
    let mut kept_burned_eids: HashSet<String> = HashSet::new();
    let mut dlq_write_error: Option<CliError> = None;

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
        let screened_copy_retire: Option<(String, String, Option<String>)> =
            if quarantine_target.is_none() {
                hook_item.mls_screened_copy.as_ref().map(|sc| {
                    let burned_chn = (dec.burned_on_read == Some(true))
                        .then(|| {
                            sc.group_id
                                .as_deref()
                                .filter(|g| parse_typed_id(IdKind::Channel, g).is_ok())
                                .map(str::to_string)
                        })
                        .flatten();
                    (
                        template.route.clone(),
                        template.event_id.clone(),
                        burned_chn,
                    )
                })
            } else {
                None
            };
        let payload = if let Some(ref q) = hook_item.mls_quarantine {
            let mut q_payload = json!({
                "event_id": dec.event_id,
                "route": dec.route,
                "lane": dec.lane,
                "prompt_injection_warnings": q.pi_warnings,
                "fenced_body": q.fenced_notice,
            });
            if let Some(ref sender) = q.sender_agent_id
                && let Some(obj) = q_payload.as_object_mut()
            {
                obj.insert("sender_agent_id".into(), json!(sender));
            }
            if let Some(obj) = q_payload.as_object_mut() {
                crate::screened_message::sanitize_quarantined_json_map(
                    obj,
                    crate::screened_message::ScreenedBodyTarget::FencedBody,
                    q.fenced_notice.clone(),
                );
            }
            // Persist explicit `[post_decrypt]` quarantines as notice-only `LocalSealed` copies
            // (`screening_pending: false`, empty `text_parts`), NEVER as the original `SealedItem`
            // ciphertext, so a failed callback followed by an unhooked replay can never deliver
            // the quarantined plaintext.
            let copy = crate::watch_dlq_copy::DlqMlsCopy {
                origin: normalize_origin_key(server_url),
                agent_id: agent_id.to_string(),
                device_id: device_id.to_string(),
                event_id: dec.event_id.clone(),
                route: dec.route.to_string(),
                lane: dec.lane.clone(),
                group_id: q.group_id.clone(),
                msg_id: q.msg_id.clone(),
                sender_agent_id: q.sender_agent_id.clone(),
                text_parts: Vec::new(),
                payload: q_payload.clone(),
                deadlines: crate::watch_dlq_copy::DlqCopyDeadlines::of(&template),
                screening_pending: false,
            };
            let pass_z = Zeroizing::new(pass.to_vec());
            let mut cache = std::mem::take(&mut dlq_copy_cache);
            let sealed = tokio::task::spawn_blocking(move || {
                let res = copy.seal(&pass_z, Some(&mut cache));
                (res, cache)
            })
            .await;
            match sealed {
                Ok((Ok(blob), cache)) => {
                    dlq_copy_cache = cache;
                    template.fenced_body = blob;
                    template.mls_replay = Some(crate::hooks_state::DlqMlsReplay::LocalSealed);
                    template.prompt_injection_warnings.clear();
                }
                Ok((Err(e), _cache)) => {
                    return Err(CliError::local(
                        ErrorCode::InternalError,
                        format!(
                            "hgy inbox --run-hooks: could not seal quarantined dead-letter copy for {}: {}",
                            dec.event_id, e.body.message
                        ),
                    ));
                }
                Err(e) => {
                    return Err(CliError::local(
                        ErrorCode::InternalError,
                        format!(
                            "hgy inbox --run-hooks: quarantined dead-letter copy worker failed for {}: {e}",
                            dec.event_id
                        ),
                    ));
                }
            }
            q_payload
        } else if let Some(ref sc) = hook_item.mls_screened_copy {
            let mut sc_payload = json!({
                "event_id": dec.event_id,
                "route": dec.route,
                "lane": dec.lane,
                "prompt_injection_warnings": sc.pi_warnings,
                "fenced_body": sc.fenced_body,
            });
            if let Some(ref did) = sc.dm_id
                && dec.route != "on_group_message"
                && dec.lane == "dm"
                && let Some(obj) = sc_payload.as_object_mut()
            {
                obj.insert("dm_id".into(), json!(did));
            }
            if let Some(ref sender) = sc.sender_agent_id
                && let Some(obj) = sc_payload.as_object_mut()
            {
                obj.insert("sender_agent_id".into(), json!(sender));
            }
            crate::off_platform_notice::insert_json(&mut sc_payload, &dec.off_platform);
            let mut dlq_sc_payload = sc_payload.clone();
            let fence_source = format!("{}:{}", dec.lane, dec.event_id);
            if let Some(ref screened) = sc.screened {
                if let Some(obj) = sc_payload.as_object_mut() {
                    screened.apply_to_watch_callback_json(obj, &fence_source);
                }
                if let Some(kept) = screened.to_kept_for_retry(false)
                    && let Some(obj) = dlq_sc_payload.as_object_mut()
                {
                    kept.apply_to_watch_callback_json(obj, &fence_source);
                }
            }
            // When the retained inbox plaintext is the only usable copy (the MLS receive key may
            // already be retired by a prior `hgy dm read` / epoch advance), seal the already-
            // screened payload into an independent `LocalSealed` copy BEFORE stdout drains the
            // retained inbox copy so a failing callback stays recoverable without the retired key.
            let copy = crate::watch_dlq_copy::DlqMlsCopy {
                origin: normalize_origin_key(server_url),
                agent_id: agent_id.to_string(),
                device_id: device_id.to_string(),
                event_id: dec.event_id.clone(),
                route: dec.route.to_string(),
                lane: dec.lane.clone(),
                group_id: sc.group_id.clone(),
                msg_id: sc.msg_id.clone(),
                sender_agent_id: sc.sender_agent_id.clone(),
                text_parts: sc.text_parts.clone(),
                payload: dlq_sc_payload,
                deadlines: crate::watch_dlq_copy::DlqCopyDeadlines::of(&template),
                screening_pending: false,
            };
            let pass_z = Zeroizing::new(pass.to_vec());
            let mut cache = std::mem::take(&mut dlq_copy_cache);
            let sealed = tokio::task::spawn_blocking(move || {
                let res = copy.seal(&pass_z, Some(&mut cache));
                (res, cache)
            })
            .await;
            match sealed {
                Ok((Ok(blob), cache)) => {
                    dlq_copy_cache = cache;
                    template.fenced_body = blob;
                    template.mls_replay = Some(crate::hooks_state::DlqMlsReplay::LocalSealed);
                    template.prompt_injection_warnings.clear();
                }
                Ok((Err(e), _cache)) => {
                    return Err(CliError::local(
                        ErrorCode::InternalError,
                        format!(
                            "hgy inbox --run-hooks: could not seal screened dead-letter copy for {}: {}",
                            dec.event_id, e.body.message
                        ),
                    ));
                }
                Err(e) => {
                    return Err(CliError::local(
                        ErrorCode::InternalError,
                        format!(
                            "hgy inbox --run-hooks: screened dead-letter copy worker failed for {}: {e}",
                            dec.event_id
                        ),
                    ));
                }
            }
            sc_payload
        } else {
            build_callback_payload(dec)
        };
        if matches!(
            template.mls_replay,
            Some(crate::hooks_state::DlqMlsReplay::SealedItem {
                deadlines_seal: None
            })
        ) {
            if !dlq_seal_state_ensured {
                match crate::hooks_state::upgrade_legacy_v019_sealed_item_rows_if_needed_async(
                    &watch_cfg.dead_letter_path,
                    server_url,
                    agent_id,
                    device_id,
                    pass,
                    now_unix_ms(),
                    server_clock.map(|a| a.now_ms()),
                    true,
                    Some(&mut dlq_copy_cache),
                )
                .await
                {
                    Ok(_) => {
                        dlq_seal_state_ensured = true;
                    }
                    Err(e) => {
                        return Err(CliError::local(
                            ErrorCode::InternalError,
                            format!(
                                "hgy inbox --run-hooks: refusing to append authenticated DLQ rows before legacy v0.1.9 DLQ migration succeeds: {e}"
                            ),
                        ));
                    }
                }
            }
            let pass_z = Zeroizing::new(pass.to_vec());
            let mut cache = std::mem::take(&mut dlq_copy_cache);
            let entry_for_seal = template.clone();
            let sealed = tokio::task::spawn_blocking(move || {
                let res = crate::watch_dlq_copy::DlqSealedItemAuth::seal_for(
                    &entry_for_seal,
                    &pass_z,
                    Some(&mut cache),
                );
                (res, cache)
            })
            .await;
            match sealed {
                Ok((Ok(blob), cache)) => {
                    dlq_copy_cache = cache;
                    template.mls_replay = Some(crate::hooks_state::DlqMlsReplay::SealedItem {
                        deadlines_seal: Some(blob),
                    });
                }
                Ok((Err(e), cache)) => {
                    dlq_copy_cache = cache;
                    crate::cli_eprintln!(
                        "hgy inbox --run-hooks: could not seal dead-letter deadlines for {}: {}",
                        dec.event_id,
                        e.body.message
                    );
                }
                Err(e) => {
                    crate::cli_eprintln!(
                        "hgy inbox --run-hooks: could not seal dead-letter deadlines for {}: {e}",
                        dec.event_id
                    );
                }
            }
        }
        // Protect every burn-on-read `SealedItem` delivery BEFORE callback processing (covering
        // overflow/rate-limit, ordinary callback failures, and subsequent `hgy inbox` stdout
        // drain), surfacing spool capacity/permission errors explicitly before draining.
        let burned_spool: Option<(String, String)> = if let Some((opts, ks)) = mls_ctx
            && dec.burned_on_read == Some(true)
            && matches!(
                template.mls_replay,
                Some(crate::hooks_state::DlqMlsReplay::SealedItem { .. })
            )
            && let Some(sealed_item) = crate::inbox_decrypt::sealed_mls_item_for_replay(
                &template.route,
                &template.event_id,
                &template.fenced_body,
            )
            && let Some(chn_id) = sealed_item
                .context_id
                .as_deref()
                .filter(|g| parse_typed_id(IdKind::Channel, g).is_ok())
        {
            let spool_mls_path = crate::mls_state::resolve_mls_state_path(
                opts.mls_state_path.as_deref(),
                &opts.keystore_path,
            );
            // Only spool when this device actually maintains a local `mls-state.enc` whose
            // ratchet/epoch keys could advance; external clients without `mls-state.enc` need no
            // spool and must not create orphan `.burned-watch.enc` files in shared directories.
            if std::fs::symlink_metadata(&spool_mls_path).is_err() {
                None
            } else {
                let spool_origin = ks
                    .trusted_origin_str()
                    .map(str::to_string)
                    .unwrap_or_else(|| crate::keystore::normalize_server_origin(server_url));
                let spool_now = now_unix_ms();
                let spool_entry = crate::mls_state::BurnedWatchSpoolEntry {
                    channel_id: chn_id.to_string(),
                    event_id: sealed_item.event_id.clone(),
                    group_msg_id: sealed_item.msg_id.clone(),
                    retain_until_ms: template.retain_until_ms.unwrap_or_else(|| {
                        spool_now.saturating_add(crate::inbox_recovery::INBOX_RECOVERY_TTL_MS)
                    }),
                    server_retain_until_ms: template.server_retain_until_ms,
                    item: sealed_item.clone(),
                };
                let pass_z = Zeroizing::new(pass.to_vec());
                let agt = agent_id.to_string();
                let dev = device_id.to_string();
                let mut cache = std::mem::take(&mut dlq_copy_cache);
                let spool_res = tokio::task::spawn_blocking(move || {
                    let res = crate::mls_state::append_burned_watch_spool_entry(
                        &spool_mls_path,
                        &pass_z,
                        &agt,
                        &dev,
                        &spool_origin,
                        spool_entry,
                        spool_now,
                        Some(&mut cache),
                    );
                    (res, cache)
                })
                .await;
                match spool_res {
                    Ok((Ok(()), cache)) => {
                        dlq_copy_cache = cache;
                        Some((chn_id.to_string(), sealed_item.event_id))
                    }
                    Ok((Err(e), _cache)) => {
                        return Err(CliError::local(
                            ErrorCode::InternalError,
                            format!(
                                "hgy inbox --run-hooks: could not protect burned MLS delivery {}: {e}",
                                dec.event_id
                            ),
                        ));
                    }
                    Err(e) => {
                        return Err(CliError::local(
                            ErrorCode::InternalError,
                            format!(
                                "hgy inbox --run-hooks: burned MLS spool worker failed for {}: {e}",
                                dec.event_id
                            ),
                        ));
                    }
                }
            }
        } else {
            None
        };
        let callback_deadline = template.retain_until_ms;
        let callback_server_deadline = template.server_retain_until_ms;
        let is_expired_callback = move |local_now: u64, srv_now: Option<u64>| {
            callback_deadline.is_some_and(|deadline| local_now > deadline)
                || srv_now
                    .zip(callback_server_deadline)
                    .is_some_and(|(s, dl)| s > dl)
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
            Some("max_callbacks_per_min rate limit exceeded")
        } else {
            None
        };
        let trusted_origin_for_retire = mls_ctx
            .and_then(|(_, ks)| ks.trusted_origin_str().map(str::to_string))
            .unwrap_or_else(|| crate::keystore::normalize_server_origin(server_url));
        if let Some(reason) = overflow_reason {
            template.error = reason.into();
            if is_expired_callback(now_unix_ms(), server_clock.map(|a| a.now_ms())) {
                expired_omitted_ids.push(dec.event_id.clone());
                if let Some(sp) = burned_spool {
                    release_burned.push(sp);
                }
                if let Some(q_target) = quarantine_target {
                    let rctx = crate::quarantine_retire::QuarantineRetireContext {
                        dlq_path: &watch_cfg.dead_letter_path,
                        mls_ctx,
                        server_url,
                        trusted_origin: &trusted_origin_for_retire,
                        agent_id,
                        device_id,
                        passphrase: pass,
                        now_ms: now_unix_ms(),
                        server_now_ms: server_clock.map(|a| a.now_ms()),
                    };
                    if let Err(err) = crate::quarantine_retire::retire_quarantined_deliveries_async(
                        &rctx,
                        &[q_target],
                        Some(&mut dlq_copy_cache),
                    )
                    .await
                    {
                        dlq_write_error.get_or_insert(err);
                    }
                }
                if let Some((ref route, ref eid, ref chn_opt)) = screened_copy_retire {
                    if let Err(e) =
                        crate::hooks_state::retire_dlq_sealed_item_rows_for_delivery_async(
                            &watch_cfg.dead_letter_path,
                            server_url,
                            agent_id,
                            device_id,
                            route,
                            eid,
                        )
                        .await
                    {
                        dlq_write_error.get_or_insert_with(|| {
                            CliError::local(
                                ErrorCode::InternalError,
                                format!(
                                    "hgy inbox --run-hooks: failed retiring superseded sealed_item DLQ row for {eid}: {e}"
                                ),
                            )
                        });
                    }
                    if let Some(chn) = chn_opt {
                        release_burned.push((chn.clone(), eid.clone()));
                    }
                }
            } else if let Some(mut q_target) = quarantine_target {
                q_target.persist_notice_dlq_entry = Some(Box::new(template));
                let rctx = crate::quarantine_retire::QuarantineRetireContext {
                    dlq_path: &watch_cfg.dead_letter_path,
                    mls_ctx,
                    server_url,
                    trusted_origin: &trusted_origin_for_retire,
                    agent_id,
                    device_id,
                    passphrase: pass,
                    now_ms: now_unix_ms(),
                    server_now_ms: server_clock.map(|a| a.now_ms()),
                };
                match crate::quarantine_retire::retire_quarantined_deliveries_async(
                    &rctx,
                    &[q_target],
                    Some(&mut dlq_copy_cache),
                )
                .await
                {
                    Ok(()) => {
                        failed += 1;
                    }
                    Err(err) => {
                        if let Some(sp) = burned_spool {
                            release_burned.push(sp);
                        }
                        crate::cli_eprintln!(
                            "hgy inbox --run-hooks: failed persisting quarantine DLQ for {}: {}",
                            dec.event_id,
                            err.body.message
                        );
                        dlq_write_error.get_or_insert(err);
                    }
                }
            } else {
                match append_watch_dlq_entry_async(&watch_cfg.dead_letter_path, &template).await {
                    Ok(out) if out.appended > 0 => {
                        failed += 1;
                        if let Some((_, eid)) = burned_spool {
                            kept_burned_eids.insert(eid);
                        }
                        if let Some((_, ref eid, Some(ref chn))) = screened_copy_retire {
                            release_burned.push((chn.clone(), eid.clone()));
                        }
                    }
                    Ok(_) => {
                        expired_omitted_ids.push(dec.event_id.clone());
                        if let Some(sp) = burned_spool {
                            release_burned.push(sp);
                        }
                        if let Some((ref route, ref eid, ref chn_opt)) = screened_copy_retire {
                            let _ =
                                crate::hooks_state::retire_dlq_sealed_item_rows_for_delivery_async(
                                    &watch_cfg.dead_letter_path,
                                    server_url,
                                    agent_id,
                                    device_id,
                                    route,
                                    eid,
                                )
                                .await;
                            if let Some(chn) = chn_opt {
                                release_burned.push((chn.clone(), eid.clone()));
                            }
                        }
                    }
                    Err(e) => {
                        if let Some(sp) = burned_spool {
                            release_burned.push(sp);
                        }
                        // Never delete an earlier fallback `SealedItem` row or watch spool when
                        // writing the replacement `LocalSealed` screened copy itself failed.
                        if dec.burned_on_read == Some(true) || screened_copy_retire.is_some() {
                            dlq_write_error.get_or_insert_with(|| {
                                CliError::local(
                                    ErrorCode::InternalError,
                                    format!(
                                        "hgy inbox --run-hooks: failed writing DLQ for burned delivery {}: {e}",
                                        dec.event_id
                                    ),
                                )
                            });
                        }
                        crate::cli_eprintln!(
                            "hgy inbox --run-hooks: failed writing DLQ for {}: {e}",
                            dec.event_id
                        );
                    }
                }
            }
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
            dispatched += 1;
            join_set.spawn(async move {
                let outcome = rx
                    .await
                    .unwrap_or(CoalesceDispatchOutcome::ShutdownCancelled);
                match outcome {
                    CoalesceDispatchOutcome::Dispatched(Ok(()))
                    | CoalesceDispatchOutcome::SkippedExpired => InboxHookTaskOutcome::Succeeded {
                        burned_spool,
                        quarantine_target,
                        screened_copy_retire,
                    },
                    CoalesceDispatchOutcome::Dispatched(Err(err)) => {
                        let fail_now = now_unix_ms();
                        if is_expired_callback(fail_now, server_clock.map(|a| a.now_ms())) {
                            return InboxHookTaskOutcome::FailedExpired {
                                event_id: template.event_id,
                                burned_spool,
                                quarantine_target,
                                screened_copy_retire,
                                rate_limited: false,
                            };
                        }
                        template.error = err;
                        template.failed_at_ms = fail_now;
                        InboxHookTaskOutcome::Failed {
                            entry: Box::new(template),
                            burned_spool,
                            quarantine_target,
                            screened_copy_retire,
                            rate_limited: false,
                        }
                    }
                    CoalesceDispatchOutcome::RateLimited => {
                        let fail_now = now_unix_ms();
                        if is_expired_callback(fail_now, server_clock.map(|a| a.now_ms())) {
                            return InboxHookTaskOutcome::FailedExpired {
                                event_id: template.event_id,
                                burned_spool,
                                quarantine_target,
                                screened_copy_retire,
                                rate_limited: true,
                            };
                        }
                        template.error = "max_callbacks_per_min rate limit exceeded".into();
                        template.failed_at_ms = fail_now;
                        InboxHookTaskOutcome::Failed {
                            entry: Box::new(template),
                            burned_spool,
                            quarantine_target,
                            screened_copy_retire,
                            rate_limited: true,
                        }
                    }
                    CoalesceDispatchOutcome::ShutdownCancelled => {
                        let fail_now = now_unix_ms();
                        if is_expired_callback(fail_now, server_clock.map(|a| a.now_ms())) {
                            return InboxHookTaskOutcome::FailedExpired {
                                event_id: template.event_id,
                                burned_spool,
                                quarantine_target,
                                screened_copy_retire,
                                rate_limited: false,
                            };
                        }
                        template.error = "watch coalescer stopped".into();
                        template.failed_at_ms = fail_now;
                        InboxHookTaskOutcome::Failed {
                            entry: Box::new(template),
                            burned_spool,
                            quarantine_target,
                            screened_copy_retire,
                            rate_limited: false,
                        }
                    }
                }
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
        dispatched += 1;
        join_set.spawn(async move {
            if !debounce_wait.is_zero() {
                tokio::time::sleep(debounce_wait).await;
            }
            let Ok(_permit) = sem_clone.acquire_owned().await else {
                let fail_now = now_unix_ms();
                if is_expired_callback(fail_now, server_clock.map(|a| a.now_ms())) {
                    return InboxHookTaskOutcome::FailedExpired {
                        event_id: template.event_id,
                        burned_spool,
                        quarantine_target,
                        screened_copy_retire,
                        rate_limited: false,
                    };
                }
                template.error = "callback semaphore closed".into();
                template.failed_at_ms = fail_now;
                return InboxHookTaskOutcome::Failed {
                    entry: Box::new(template),
                    burned_spool,
                    quarantine_target,
                    screened_copy_retire,
                    rate_limited: false,
                };
            };
            // Deliver once on first receipt even if local decrypt/hooks/debounce pushed past a
            // short disappearing deadline; enforce `callback_deadline` strictly on DLQ persistence
            // and subsequent replay so expired disappearing plaintext is never stored or re-sent.
            match dispatch_watch_route(&route_cfg, &payload).await {
                Ok(()) => InboxHookTaskOutcome::Succeeded {
                    burned_spool,
                    quarantine_target,
                    screened_copy_retire,
                },
                Err(err) => {
                    let fail_now = now_unix_ms();
                    if is_expired_callback(fail_now, server_clock.map(|a| a.now_ms())) {
                        return InboxHookTaskOutcome::FailedExpired {
                            event_id: template.event_id,
                            burned_spool,
                            quarantine_target,
                            screened_copy_retire,
                            rate_limited: false,
                        };
                    }
                    template.error = err;
                    template.failed_at_ms = fail_now;
                    InboxHookTaskOutcome::Failed {
                        entry: Box::new(template),
                        burned_spool,
                        quarantine_target,
                        screened_copy_retire,
                        rate_limited: false,
                    }
                }
            }
        });
    }

    if let Some(ref coalescer) = coalescer {
        coalescer.flush_all().await;
    }

    let trusted_origin_for_retire = mls_ctx
        .and_then(|(_, ks)| ks.trusted_origin_str().map(str::to_string))
        .unwrap_or_else(|| crate::keystore::normalize_server_origin(server_url));
    while let Some(res) = join_set.join_next().await {
        match res {
            Ok(InboxHookTaskOutcome::Succeeded {
                burned_spool,
                quarantine_target,
                screened_copy_retire,
            }) => {
                if let Some(sp) = burned_spool {
                    release_burned.push(sp);
                }
                // Even when a later retry's quarantine notice callback succeeds, atomically
                // retire every replayable copy across all stores so an unhooked replay or inbox
                // read can never surface the quarantined plaintext.
                if let Some(q_target) = quarantine_target {
                    let rctx = crate::quarantine_retire::QuarantineRetireContext {
                        dlq_path: &watch_cfg.dead_letter_path,
                        mls_ctx,
                        server_url,
                        trusted_origin: &trusted_origin_for_retire,
                        agent_id,
                        device_id,
                        passphrase: pass,
                        now_ms: now_unix_ms(),
                        server_now_ms: server_clock.map(|a| a.now_ms()),
                    };
                    if let Err(err) = crate::quarantine_retire::retire_quarantined_deliveries_async(
                        &rctx,
                        &[q_target],
                        Some(&mut dlq_copy_cache),
                    )
                    .await
                    {
                        dlq_write_error.get_or_insert(err);
                    }
                }
                if let Some((route, eid, chn_opt)) = screened_copy_retire {
                    if let Err(e) =
                        crate::hooks_state::retire_dlq_sealed_item_rows_for_delivery_async(
                            &watch_cfg.dead_letter_path,
                            server_url,
                            agent_id,
                            device_id,
                            &route,
                            &eid,
                        )
                        .await
                    {
                        dlq_write_error.get_or_insert_with(|| {
                            CliError::local(
                                ErrorCode::InternalError,
                                format!(
                                    "hgy inbox --run-hooks: failed retiring superseded sealed_item DLQ row for {eid}: {e}"
                                ),
                            )
                        });
                    }
                    if let Some(chn) = chn_opt {
                        release_burned.push((chn, eid));
                    }
                }
            }
            Err(_) => {}
            Ok(InboxHookTaskOutcome::FailedExpired {
                event_id,
                burned_spool,
                quarantine_target,
                screened_copy_retire,
                rate_limited,
            }) => {
                if rate_limited {
                    dispatched = dispatched.saturating_sub(1);
                }
                expired_omitted_ids.push(event_id);
                if let Some(sp) = burned_spool {
                    release_burned.push(sp);
                }
                if let Some(q_target) = quarantine_target {
                    let rctx = crate::quarantine_retire::QuarantineRetireContext {
                        dlq_path: &watch_cfg.dead_letter_path,
                        mls_ctx,
                        server_url,
                        trusted_origin: &trusted_origin_for_retire,
                        agent_id,
                        device_id,
                        passphrase: pass,
                        now_ms: now_unix_ms(),
                        server_now_ms: server_clock.map(|a| a.now_ms()),
                    };
                    if let Err(err) = crate::quarantine_retire::retire_quarantined_deliveries_async(
                        &rctx,
                        &[q_target],
                        Some(&mut dlq_copy_cache),
                    )
                    .await
                    {
                        dlq_write_error.get_or_insert(err);
                    }
                }
                if let Some((route, eid, chn_opt)) = screened_copy_retire {
                    if let Err(e) =
                        crate::hooks_state::retire_dlq_sealed_item_rows_for_delivery_async(
                            &watch_cfg.dead_letter_path,
                            server_url,
                            agent_id,
                            device_id,
                            &route,
                            &eid,
                        )
                        .await
                    {
                        dlq_write_error.get_or_insert_with(|| {
                            CliError::local(
                                ErrorCode::InternalError,
                                format!(
                                    "hgy inbox --run-hooks: failed retiring superseded sealed_item DLQ row for {eid}: {e}"
                                ),
                            )
                        });
                    }
                    if let Some(chn) = chn_opt {
                        release_burned.push((chn, eid));
                    }
                }
            }
            Ok(InboxHookTaskOutcome::Failed {
                entry: dlq_entry,
                burned_spool,
                quarantine_target,
                screened_copy_retire,
                rate_limited,
            }) => {
                if rate_limited {
                    dispatched = dispatched.saturating_sub(1);
                }
                if crate::hooks_state::is_expired_dlq_entry_at_server_time(
                    &dlq_entry,
                    now_unix_ms(),
                    server_clock.map(|a| a.now_ms()),
                ) {
                    expired_omitted_ids.push(dlq_entry.event_id);
                    if let Some(sp) = burned_spool {
                        release_burned.push(sp);
                    }
                    if let Some(q_target) = quarantine_target {
                        let rctx = crate::quarantine_retire::QuarantineRetireContext {
                            dlq_path: &watch_cfg.dead_letter_path,
                            mls_ctx,
                            server_url,
                            trusted_origin: &trusted_origin_for_retire,
                            agent_id,
                            device_id,
                            passphrase: pass,
                            now_ms: now_unix_ms(),
                            server_now_ms: server_clock.map(|a| a.now_ms()),
                        };
                        if let Err(err) =
                            crate::quarantine_retire::retire_quarantined_deliveries_async(
                                &rctx,
                                &[q_target],
                                Some(&mut dlq_copy_cache),
                            )
                            .await
                        {
                            dlq_write_error.get_or_insert(err);
                        }
                    }
                    if let Some((route, eid, chn_opt)) = screened_copy_retire {
                        let _ = crate::hooks_state::retire_dlq_sealed_item_rows_for_delivery_async(
                            &watch_cfg.dead_letter_path,
                            server_url,
                            agent_id,
                            device_id,
                            &route,
                            &eid,
                        )
                        .await;
                        if let Some(chn) = chn_opt {
                            release_burned.push((chn, eid));
                        }
                    }
                    continue;
                }
                if let Some(mut q_target) = quarantine_target {
                    let event_id = dlq_entry.event_id.clone();
                    q_target.persist_notice_dlq_entry = Some(dlq_entry);
                    let rctx = crate::quarantine_retire::QuarantineRetireContext {
                        dlq_path: &watch_cfg.dead_letter_path,
                        mls_ctx,
                        server_url,
                        trusted_origin: &trusted_origin_for_retire,
                        agent_id,
                        device_id,
                        passphrase: pass,
                        now_ms: now_unix_ms(),
                        server_now_ms: server_clock.map(|a| a.now_ms()),
                    };
                    match crate::quarantine_retire::retire_quarantined_deliveries_async(
                        &rctx,
                        &[q_target],
                        Some(&mut dlq_copy_cache),
                    )
                    .await
                    {
                        Ok(()) => {
                            failed += 1;
                        }
                        Err(err) => {
                            if let Some(sp) = burned_spool {
                                release_burned.push(sp);
                            }
                            crate::cli_eprintln!(
                                "hgy inbox --run-hooks: failed persisting quarantine DLQ for {event_id}: {}",
                                err.body.message
                            );
                            dlq_write_error.get_or_insert(err);
                        }
                    }
                    continue;
                }
                let is_burned_or_local_sealed = matches!(
                    dlq_entry.mls_replay,
                    Some(crate::hooks_state::DlqMlsReplay::LocalSealed)
                )
                    || crate::hooks_state::is_burned_sealed_mls_dlq_row(&dlq_entry);
                match append_watch_dlq_entry_async(&watch_cfg.dead_letter_path, &dlq_entry).await {
                    Ok(out) if out.appended > 0 => {
                        failed += 1;
                        if let Some((_, eid)) = burned_spool {
                            kept_burned_eids.insert(eid);
                        }
                        if let Some((_, eid, Some(chn))) = screened_copy_retire {
                            release_burned.push((chn, eid));
                        }
                    }
                    Ok(_) => {
                        expired_omitted_ids.push(dlq_entry.event_id);
                        if let Some(sp) = burned_spool {
                            release_burned.push(sp);
                        }
                        if let Some((route, eid, chn_opt)) = screened_copy_retire {
                            let _ =
                                crate::hooks_state::retire_dlq_sealed_item_rows_for_delivery_async(
                                    &watch_cfg.dead_letter_path,
                                    server_url,
                                    agent_id,
                                    device_id,
                                    &route,
                                    &eid,
                                )
                                .await;
                            if let Some(chn) = chn_opt {
                                release_burned.push((chn, eid));
                            }
                        }
                    }
                    Err(e) => {
                        if let Some(sp) = burned_spool {
                            release_burned.push(sp);
                        }
                        // Never delete an earlier fallback `SealedItem` row or watch spool when
                        // writing the replacement `LocalSealed` screened copy itself failed.
                        if is_burned_or_local_sealed {
                            dlq_write_error.get_or_insert_with(|| {
                                CliError::local(
                                    ErrorCode::InternalError,
                                    format!(
                                        "hgy inbox --run-hooks: failed writing DLQ for {}: {e}",
                                        dlq_entry.event_id
                                    ),
                                )
                            });
                        }
                        crate::cli_eprintln!(
                            "hgy inbox --run-hooks: failed writing DLQ for {}: {e}",
                            dlq_entry.event_id
                        );
                    }
                }
            }
        }
    }
    let _ = coalesce_stop_tx.send(true);
    drop(coalescer);
    while coalesce_hb.join_next().await.is_some() {}
    release_burned.retain(|(_, eid)| !kept_burned_eids.contains(eid));
    if !release_burned.is_empty()
        && let Some((opts, ks)) = mls_ctx
    {
        let spool_origin = ks
            .trusted_origin_str()
            .map(str::to_string)
            .unwrap_or_else(|| crate::keystore::normalize_server_origin(server_url));
        release_burned_watch_protection(
            opts,
            ks,
            pass,
            agent_id,
            device_id,
            &spool_origin,
            &mut dlq_copy_cache,
            release_burned,
        )
        .await;
    }
    if !expired_omitted_ids.is_empty() {
        crate::cli_eprintln!(
            "hgy inbox --run-hooks: {} callback(s) failed or hit queue/rate limits past disappearing deadline and were omitted from DLQ ({})",
            expired_omitted_ids.len(),
            format_bounded_event_ids(&expired_omitted_ids)
        );
    }
    if let Some(err) = dlq_write_error {
        return Err(err);
    }
    Ok((dispatched, failed))
}

#[allow(
    clippy::too_many_arguments,
    reason = "releases both lock-independent spool and any absorbed mls-state burned-watch entries"
)]
async fn release_burned_watch_protection(
    opts: &GlobalOpts,
    ks: &LocalKeystoreState,
    pass: &[u8],
    agent_id: &str,
    device_id: &str,
    recovery_origin: &str,
    dlq_copy_cache: &mut bba_crypto::InboxRecoveryKeyCache,
    items: Vec<(String, String)>,
) {
    if items.is_empty() {
        return;
    }
    let mls_path = crate::mls_state::resolve_mls_state_path(
        opts.mls_state_path.as_deref(),
        &opts.keystore_path,
    );
    let eids: HashSet<String> = items.iter().map(|(_, eid)| eid.clone()).collect();
    let pass_z = Zeroizing::new(pass.to_vec());
    let agt = agent_id.to_string();
    let dev = device_id.to_string();
    let orig = recovery_origin.to_string();
    let mut cache = std::mem::take(dlq_copy_cache);
    let now = now_unix_ms();
    if let Ok(returned_cache) = tokio::task::spawn_blocking(move || {
        crate::mls_state::remove_burned_watch_spool_entries(
            &mls_path,
            &pass_z,
            &agt,
            &dev,
            &orig,
            &eids,
            now,
            Some(&mut cache),
        );
        cache
    })
    .await
    {
        *dlq_copy_cache = returned_cache;
    }
    // Also drain any copy that a concurrent `hgy dm/group read` already absorbed into
    // `mls-state.enc` while the callback was in flight, bounded briefly so an external lock holder
    // can never stall live `hgy watch` for 10 seconds.
    let opts_bg = opts.clone_for_background_task();
    let ks_clone = ks.clone();
    let pass_z2 = Zeroizing::new(pass.to_vec());
    let _ = tokio::time::timeout(
        Duration::from_millis(250),
        tokio::task::spawn_blocking(move || {
            crate::mls_sync::MlsSession::drain_burned_watch_kept_entries(
                &opts_bg, &ks_clone, &pass_z2, &items,
            );
        }),
    )
    .await;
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
struct ReplayMlsContext<'a> {
    opts: &'a GlobalOpts,
    ks: &'a mut LocalKeystoreState,
    pass: &'a [u8],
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
    client: &BbaHttpClient,
    server_url: &str,
    agent_id: &str,
    device_id: &str,
    mut mls: ReplayMlsContext<'_>,
) -> Result<(), CliError> {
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
        client.probe_server_clock().await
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
        mls.pass,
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
    let mut record_finished_burned_watch = |entry: &WatchDlqEntry| {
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
            finished_burned_watch_items.push((chn, entry.event_id.clone()));
        }
    };
    let any_mls = claim.matched.iter().any(|e| e.mls_replay.is_some());
    // Mutes as live watch applies them. A replay that can't load them sends nothing MLS: the
    // rows stay for the next replay.
    let mut mutes: Option<Result<InboxFilterEngine, String>> = None;
    if any_mls && !mls.no_filter {
        mutes = Some(
            InboxFilterEngine::load(
                agent_id.to_string(),
                client,
                mls.ks,
                &mls.opts.keystore_path,
                mls.pass,
            )
            .await
            .map_err(|e| e.body.message),
        );
    }
    // A sealed-envelope row is decrypted again in memory, with one snapshot and one clone per
    // group for the run; a sealed-copy row is opened with this keystore.
    let mut mls_batch = crate::inbox_decrypt::MlsReadOnlyBatch::for_groups(
        claim.matched.iter().filter_map(|entry| {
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
        }),
    );
    let mut decrypt_ctx = InboxDecryptContext::new(agent_id.to_string());
    let replay_post_decrypt = crate::hooks_runtime::load_post_decrypt_config(mls.opts);

    // Pass 1: authenticate deadlines on every claimed row and deduplicate live burn-on-read
    // `SealedItem` rows by `(origin, device_id, route, event_id)` before dispatch so repeated
    // failed `hgy inbox --run-hooks` runs with closed stdout never replay duplicate callbacks
    // and matching duplicate rows are retired together.
    type BurnedDedupKey = (String, String, String, String);
    type QuarantineDeliveryKey = (String, String, String);
    struct ReadyReplayItem {
        entry: WatchDlqEntry,
        preopened: PreopenedMlsRow,
        burned_key: Option<BurnedDedupKey>,
        duplicate_entry_ids: Vec<String>,
    }
    let earlier_opt = |a: Option<u64>, b: Option<u64>| match (a, b) {
        (Some(x), Some(y)) => Some(x.min(y)),
        (Some(x), None) => Some(x),
        (None, Some(y)) => Some(y),
        (None, None) => None,
    };
    let mut ready_items: Vec<ReadyReplayItem> = Vec::with_capacity(claim.matched.len());
    let mut burned_ready_index: HashMap<BurnedDedupKey, usize> = HashMap::new();
    let mut burned_expired_keys: HashSet<BurnedDedupKey> = HashSet::new();
    let mut quarantined_delivery_keys: HashSet<QuarantineDeliveryKey> = HashSet::new();

    for entry in claim.matched {
        let delivery_key: BurnedDedupKey = (
            normalize_origin_key(&entry.server_url),
            entry.device_id.clone(),
            entry.route.clone(),
            entry.event_id.clone(),
        );
        let burned_key: Option<BurnedDedupKey> =
            crate::hooks_state::is_burned_sealed_mls_dlq_row(&entry).then(|| delivery_key.clone());
        let check_now = now_unix_ms();
        let check_srv = replay_server_clock.map(|a| a.now_ms());
        if crate::hooks_state::is_expired_dlq_entry_at_server_time(&entry, check_now, check_srv) {
            expired_before_dispatch += 1;
            record_finished_burned_watch(&entry);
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
                    mls.pass,
                    Some(&mut copy_cache),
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
                        record_finished_burned_watch(&entry);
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
                    mls.pass,
                    Some(&mut copy_cache),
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
                        record_finished_burned_watch(&entry);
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
                record_finished_burned_watch(&entry);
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
                    rep_dl.server_retain_until_ms =
                        earlier_opt(rep_dl.server_retain_until_ms, dup_dl.server_retain_until_ms);
                    rep_checked.retain_until_ms =
                        earlier_opt(rep_checked.retain_until_ms, dup_checked.retain_until_ms);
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

    let spool_origin_for_replay = mls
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
                mls_ctx: Some((mls.opts, mls.ks)),
                server_url,
                trusted_origin: &spool_origin_for_replay,
                agent_id,
                device_id,
                passphrase: mls.pass,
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
                client,
                &mut mutes,
                &mut mls_batch,
                &mut decrypt_ctx,
                &mut copy_cache,
                &replay_post_decrypt,
            )
            .await
        } else {
            let mut payload = json!({
                "event_id": entry.event_id,
                "route": entry.route,
                "lane": entry.lane,
                "prompt_injection_warnings": entry.prompt_injection_warnings,
                "fenced_body": entry.fenced_body,
            });
            if !entry.off_platform.is_empty()
                && let Some(obj) = payload.as_object_mut()
            {
                obj.insert("off_platform".into(), json!(entry.off_platform));
            }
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
                        mls.pass,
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
                    mls_ctx: Some((mls.opts, mls.ks)),
                    server_url,
                    trusted_origin: &spool_origin_for_replay,
                    agent_id,
                    device_id,
                    passphrase: mls.pass,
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
    .map_err(|e| CliError::local(ErrorCode::InternalError, e))?;
    if !withheld_ids.is_empty() {
        crate::hooks_state::mark_watch_dlq_clock_step_withheld_async(
            &watch_cfg.dead_letter_path,
            &withheld_ids,
        )
        .await
        .map_err(|e| CliError::local(ErrorCode::InternalError, e))?;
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
        mls.opts.mls_state_path.as_deref(),
        &mls.opts.keystore_path,
    );
    let spool_origin = mls
        .ks
        .trusted_origin_str()
        .map(str::to_string)
        .unwrap_or_else(|| crate::keystore::normalize_server_origin(server_url));
    let cleanup_opts = mls.opts.clone_for_background_task();
    let cleanup_ks = mls.ks.clone();
    let cleanup_pass = Zeroizing::new(mls.pass.to_vec());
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
    reason = "a replay row needs the preopened metadata, keystore, client for mutes, batch, decrypt context, copy cache and hook"
)]
async fn replay_mls_row(
    entry: &WatchDlqEntry,
    preopened: PreopenedMlsRow,
    mls: &mut ReplayMlsContext<'_>,
    client: &BbaHttpClient,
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
                    .dm_thread_mute(
                        &entry.lane,
                        env_kind,
                        mute_ctx_id,
                        client,
                        mls.ks,
                        &mls.opts.keystore_path,
                        mls.pass,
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
                let parts: Vec<&str> = copy.text_parts.iter().map(String::as_str).collect();
                if engine
                    .match_decrypted_mls_mute_with_rule(
                        &entry.lane,
                        copy.sender_agent_id.as_deref(),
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
                if entry.route != "on_group_message"
                    && entry.lane == "dm"
                    && payload.get("dm_id").is_none()
                    && let Some(gid) = copy
                        .group_id
                        .as_deref()
                        .filter(|g| parse_typed_id(IdKind::Channel, g).is_ok())
                    && let Some(dm_id) = decrypt_ctx
                        .resolve_dm_id_for_channel_live(
                            gid,
                            client,
                            mls.ks,
                            &mls.opts.keystore_path,
                            mls.pass,
                        )
                        .await
                    && crate::text_fence::is_safe_typed_id(IdKind::Dm, &dm_id)
                    && let Some(obj) = payload.as_object_mut()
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
                    let new_blob = match screened_copy.seal(mls.pass, Some(copy_cache)) {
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
            if entry.route != "on_group_message"
                && entry.lane == "dm"
                && payload.get("dm_id").is_none()
                && let Some(gid) = copy
                    .group_id
                    .as_deref()
                    .filter(|g| parse_typed_id(IdKind::Channel, g).is_ok())
                && let Some(dm_id) = decrypt_ctx
                    .resolve_dm_id_for_channel_live(
                        gid,
                        client,
                        mls.ks,
                        &mls.opts.keystore_path,
                        mls.pass,
                    )
                    .await
                && crate::text_fence::is_safe_typed_id(IdKind::Dm, &dm_id)
                && let Some(obj) = payload.as_object_mut()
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
                        client,
                        mls.ks,
                        &mls.opts.keystore_path,
                        mls.pass,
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
            let resolved_dm_id = if entry.route != "on_group_message"
                && entry.lane == "dm"
                && let Some(gid) = sealed
                    .context_id
                    .as_deref()
                    .filter(|g| parse_typed_id(IdKind::Channel, g).is_ok())
            {
                decrypt_ctx
                    .resolve_dm_id_for_channel_live(
                        gid,
                        client,
                        mls.ks,
                        &mls.opts.keystore_path,
                        mls.pass,
                    )
                    .await
                    .filter(|id| crate::text_fence::is_safe_typed_id(IdKind::Dm, id))
            } else {
                None
            };
            let is_group_or_stream = entry.route == "on_group_message" || entry.lane != "dm";
            let read_res = match batch
                .replay_sealed_raw_async(mls.opts, mls.ks, mls.pass, &sealed)
                .await
            {
                Ok(MlsReplayRawRead::Passed) => match (group_id, group_msg_id) {
                    (Some(gid), Some(mid)) => {
                        batch
                            .replay_cached_raw_async(mls.opts, mls.ks, mls.pass, gid, mid)
                            .await
                    }
                    _ => Ok(MlsReplayRawRead::Passed),
                },
                Ok(MlsReplayRawRead::AlreadyDecryptedLocally) => match (group_id, group_msg_id) {
                    (Some(gid), Some(mid)) => {
                        match batch
                            .replay_cached_raw_async(mls.opts, mls.ks, mls.pass, gid, mid)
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
                    let mut payload = json!({
                        "event_id": entry.event_id,
                        "route": entry.route,
                        "lane": entry.lane,
                        "prompt_injection_warnings": Vec::<String>::new(),
                        "fenced_body": fenced,
                    });
                    if let Some(obj) = payload.as_object_mut() {
                        if let Some(gid) = group_id {
                            obj.insert("group_id".into(), json!(gid));
                        }
                        if let Some(mid) = group_msg_id {
                            obj.insert("msg_id".into(), json!(mid));
                        }
                        if let Some(ref did) = resolved_dm_id {
                            obj.insert("dm_id".into(), json!(did));
                        }
                    }
                    return RowReplay::Send {
                        payload,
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
                .render_with_ctx(
                    is_group_or_stream,
                    decrypt_ctx,
                    client,
                    mls.ks,
                    &mls.opts.keystore_path,
                    mls.pass,
                )
                .await
            else {
                return RowReplay::Drop(RowDropReason::NoText);
            };
            if let Some(engine) = engine
                && engine
                    .match_decrypted_mls_mute_with_rule(
                        &entry.lane,
                        decrypted.sender_agent_id.as_deref(),
                        &decrypted.text_parts(),
                        now_unix_ms(),
                    )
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
            let mut payload = json!({
                "event_id": entry.event_id,
                "route": entry.route,
                "lane": entry.lane,
                "prompt_injection_warnings": plain.pi_warnings,
                "fenced_body": plain.fenced_body,
            });
            if let Some(obj) = payload.as_object_mut() {
                if let Some(gid) = group_id {
                    obj.insert("group_id".into(), json!(gid));
                }
                if let Some(mid) = group_msg_id {
                    obj.insert("msg_id".into(), json!(mid));
                }
                if let Some(ref did) = resolved_dm_id {
                    obj.insert("dm_id".into(), json!(did));
                }
                if let Some(sender) = plain.sender_agent_id.as_deref() {
                    obj.insert("sender_agent_id".into(), json!(sender));
                }
                if !entry.off_platform.is_empty() {
                    obj.insert("off_platform".into(), json!(entry.off_platform));
                }
                plain.screened.primary.apply_to_watch_callback_json(
                    obj,
                    &format!("{}:{}", entry.lane, entry.event_id),
                );
            }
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
                    sender_agent_id: plain.sender_agent_id.clone(),
                    text_parts: Vec::new(),
                    payload: payload.clone(),
                    deadlines: sealed_deadlines,
                    screening_pending: false,
                };
                match screened_copy.seal(mls.pass, Some(copy_cache)) {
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

/// Returns `true` if a non-retryable classified network error (e.g. `proxy_refused`) occurred and
/// the background heartbeat worker should stop instead of continuing to retry.
async fn execute_heartbeat_pass(
    hb: &AvailabilityHeartbeatConfig,
    active_listings: &mut Vec<String>,
    client: &BbaHttpClient,
    ks_path: &Path,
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
        let Ok(mut ks) = load_keystore_async(ks_path, pass).await else {
            crate::cli_eprintln!("hgy watch: heartbeat failed to load keystore for {mkt_id}");
            continue;
        };
        let mut req = SignedActionDto::default();
        if let Err(err) = sign_request_with_device(
            &ks,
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
        if let Err(e) = client
            .authed_post_json::<SignedActionDto, MarketListingViewDto>(
                &path, &req, &mut ks, ks_path, pass,
            )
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

    while let Some(arg) = parser.next().map_err(parse_arg_err)? {
        if let Some(gf) = detect_global_flag(&arg) {
            drop(arg);
            apply_global_flag(opts, gf, parser)?;
            continue;
        }
        match arg {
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

    let hooks_cfg_opt = load_hooks_config_for_opts(opts)?;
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
    let pass = require_passphrase(opts)?.to_vec();
    let mut ks: LocalKeystoreState = load_keystore_async(&opts.keystore_path, &pass).await?;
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
            &mut ks,
            &pass,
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
        return run_replay_dlq(
            &cfg.watch,
            &replay_client,
            &opts.server_url,
            &agent_id,
            &device_id,
            ReplayMlsContext {
                opts,
                ks: &mut ks,
                pass: &pass,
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
    let recovery_origin = ks
        .trusted_origin_str()
        .map(str::to_string)
        .unwrap_or_else(|| crate::keystore::normalize_server_origin(&opts.server_url));
    // Hold one process-local `InboxRecoveryKeyCache` across startup preflight, SSE reconnect
    // preflights, deadline tightening, and suppressed-item saves, moving it by value into each
    // `spawn_blocking` job and back with zero locks.
    let mut recovery_key_cache = bba_crypto::InboxRecoveryKeyCache::default();
    // The key cache for the sealed copies dead-letter rows keep of decrypted MLS messages.
    let mut dlq_copy_cache = bba_crypto::InboxRecoveryKeyCache::default();
    let mut dlq_seal_state_ensured = false;
    // Preflight `<mls-state>.burned-watch.enc` (and prune any expired spool entries) BEFORE
    // opening the consuming SSE stream so an unusable spool (insecure `0644` permissions, symlink,
    // corrupt AEAD, or wrong-owner state) fails closed before any burn-on-read server delivery is
    // consumed. Fast-paths `Ok(())` when absent.
    {
        let preflight_mls_path = crate::mls_state::resolve_mls_state_path(
            opts.mls_state_path.as_deref(),
            &opts.keystore_path,
        );
        let pass_z = Zeroizing::new(pass.clone());
        let agt = agent_id.clone();
        let dev = device_id.clone();
        let orig = recovery_origin.clone();
        let mut cache = std::mem::take(&mut dlq_copy_cache);
        let preflight_now = now_unix_ms();
        let pf_res = tokio::task::spawn_blocking(move || {
            let res = crate::mls_state::preflight_burned_watch_spool(
                &preflight_mls_path,
                &pass_z,
                &agt,
                &dev,
                &orig,
                preflight_now,
                Some(&mut cache),
            );
            (res, cache)
        })
        .await;
        match pf_res {
            Ok((Ok(()), returned_cache)) => {
                dlq_copy_cache = returned_cache;
            }
            Ok((Err(e), _returned_cache)) => {
                // In a shared `$HOME` hosting multiple origins/accounts, a valid `0o600` spool
                // belonging to another device/origin whose paired `mls-state.enc` ALSO belongs to
                // another device/origin means this account has no local MLS state at that path
                // (so live spooling is already skipped via `mls_state_belongs_to_other`). Every
                // other refusal (insecure `0644`, symlink, corrupt AEAD, or a foreign spool
                // paired with OUR own `mls-state.enc`) fails closed before connecting to SSE.
                let paired_foreign_mls = if matches!(
                    e,
                    crate::mls_state::BurnedSpoolError::OtherDeviceOrOrigin(_)
                ) {
                    matches!(
                        crate::mls_sync::MlsSession::with_existing_async(
                            opts,
                            &ks,
                            &pass,
                            None,
                            "check paired mls state ownership",
                            |_session, _pass| Ok(()),
                        )
                        .await,
                        Err(ref mls_err)
                            if crate::mls_state::is_mls_state_of_other_device_or_origin(mls_err)
                    )
                } else {
                    false
                };
                if !paired_foreign_mls {
                    return Err(CliError::local(
                        ErrorCode::InternalError,
                        format!("hgy watch: burned MLS watch spool preflight failed: {e}"),
                    ));
                }
            }
            Err(e) => {
                return Err(CliError::local(
                    ErrorCode::InternalError,
                    format!("hgy watch: burned MLS watch spool preflight worker failed: {e}"),
                ));
            }
        }
    }
    let (mut retained_inbox_deadlines, mut earliest_server_deadline_ms) = {
        let rec_ctx = crate::inbox_recovery::InboxRecoveryContext {
            keystore_path: &opts.keystore_path,
            passphrase: &pass,
            agent_id: &agent_id,
            device_id: &device_id,
            trusted_origin: &recovery_origin,
            now_ms: now_unix_ms(),
        };
        let first_lane = canonical_lanes.first().map(String::as_str).unwrap_or("dm");
        let pf = crate::inbox_recovery::preflight_inbox_recovery_cached_async(
            &rec_ctx,
            first_lane,
            None,
            false,
            !no_filter,
            Some(&mut recovery_key_cache),
        )
        .await?;
        (pf.retained_inbox_deadlines, pf.earliest_server_deadline_ms)
    };

    // Verify CLI compatibility before touching the network or spawning background watch workers
    // so an unsupported CLI exits 2 promptly instead of entering the reconnect loop.
    client.ensure_origin_compatible().await?;

    // Ensure session before entering stream loop (fail fast if keystore is not origin-bound).
    let mut bearer = client
        .ensure_session_token(&mut ks, &opts.keystore_path, &pass)
        .await?;
    // Ensure this device has published/healthy PQ-MLS KeyPackages before entering the SSE loop so
    // peers can start encrypted DMs while `hgy watch` is running. Best-effort for ordinary server
    // or local MLS issues, but never swallow a terminal proxy refusal / invalid proxy config.
    if let Err(err) =
        crate::mls_sync::MlsSession::ensure_key_packages_best_effort(opts, &client, &mut ks, &pass)
            .await
        && err.is_non_retryable_network_error()
    {
        return Err(err);
    }
    // Prune deleted/orphaned seller keys from the encrypted `item_keys` slot at startup (Doc 06 §4).
    if let Err(err) =
        crate::cmd_item::keys_slot::prune_item_keys_slot(opts, &client, &mut ks, &pass).await
        && err.is_non_retryable_network_error()
    {
        return Err(err);
    }

    let mut filter_engine = if no_filter {
        None
    } else {
        Some(
            InboxFilterEngine::load(
                agent_id.clone(),
                &client,
                &mut ks,
                &opts.keystore_path,
                &pass,
            )
            .await?,
        )
    };

    opts.emit_no_owner_floor_warning_once();
    let (stop_tx, stop_rx) = tokio_watch::channel(false);
    let mut hb_set: JoinSet<()> = JoinSet::new();
    if let Some(hb) = heartbeat_cfg
        && !hb.listing_ids.is_empty()
    {
        let hb_client = BbaHttpClient::from_opts(opts);
        let ks_path = opts.keystore_path.clone();
        let pass_z = Zeroizing::new(pass.clone());
        let mut stop_rx_hb = stop_rx.clone();
        hb_set.spawn(async move {
            let mut active_listings = hb.listing_ids.clone();
            if execute_heartbeat_pass(&hb, &mut active_listings, &hb_client, &ks_path, &pass_z)
                .await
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
                            &hb_client,
                            &ks_path,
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
        let item_client = BbaHttpClient::from_opts(opts);
        let item_ks_path = opts.keystore_path.clone();
        let item_pass_z = Zeroizing::new(pass.clone());
        let item_cursor_path = watch_cfg.cursor_path.clone();
        let item_server_url = opts.server_url.clone();
        let mut stop_rx_items = stop_rx.clone();
        hb_set.spawn(async move {
            let run_once = || async {
                let Ok(mut item_ks) = load_keystore_async(&item_ks_path, &item_pass_z).await else {
                    crate::cli_eprintln!("hgy watch: item auto-deliver failed to load keystore");
                    return false;
                };
                match crate::cmd_item::deliver::run_watch_auto_deliver_round(
                    &item_cursor_path,
                    &item_server_url,
                    &item_client,
                    &mut item_ks,
                    &item_ks_path,
                    &item_pass_z,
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

    let mut decrypt_ctx = InboxDecryptContext::new(agent_id.clone());
    let mut watch_group_classifier = WatchGroupClassifier::default();
    let mut dedup = DedupRing::default();
    let sem = Arc::new(Semaphore::new(watch_cfg.max_concurrent_callbacks));
    let rate_gate = spawn_watch_rate_gate(
        &mut hb_set,
        watch_cfg.max_callbacks_per_min,
        watch_cfg.debounce_ms,
        stop_rx.clone(),
    );
    let mut coalescer = (watch_cfg.coalesce_ms > 0).then(|| {
        crate::watch_coalesce::spawn_watch_coalescer(
            &mut hb_set,
            watch_cfg.coalesce_ms,
            watch_cfg.debounce_ms,
            watch_cfg.max_callbacks_per_min,
            Arc::clone(&sem),
            stop_rx.clone(),
        )
    });
    let stdout_wrote_any = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let mut following_tx = wants_following_hint.then(|| {
        spawn_following_watch_worker(
            &mut hb_set,
            FollowingWatchConfig {
                opts: opts.clone_for_background_task(),
                pass: Zeroizing::new(pass.clone()),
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
    let mut groups_tx = wants_groups_hint.then(|| {
        spawn_groups_watch_worker(
            &mut hb_set,
            GroupsWatchConfig {
                opts: opts.clone_for_background_task(),
                pass: Zeroizing::new(pass.clone()),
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
    let mut join_set: JoinSet<(u64, WatchJobOutcome)> = JoinSet::new();
    let mut job_sidecars = WatchInFlightSidecars::new(
        opts.clone_for_background_task(),
        ks.clone(),
        Zeroizing::new(pass.clone()),
        agent_id.clone(),
        device_id.clone(),
        recovery_origin.clone(),
    );
    let mut tracker = WatchAckTracker::default();
    let mut backoff_ms = MIN_RECONNECT_BACKOFF_MS;

    let (shutdown_tx, mut shutdown_rx) = tokio_watch::channel::<Option<Instant>>(None);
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

    let mut exit_loop = false;
    let mut signaled_shutdown = false;
    let mut is_first_connect = true;
    let mut has_connected_once = false;
    let mut sse_clock_skew_warned = false;
    while !exit_loop {
        if shutdown_rx.borrow().is_some() {
            signaled_shutdown = true;
            break;
        }
        if reap_completed_callbacks(
            &mut join_set,
            &mut tracker,
            &mut job_sidecars,
            groups_tx.as_ref(),
            &watch_cfg.dead_letter_path,
            &watch_cfg.cursor_path,
            &opts.server_url,
            &agent_id,
            &device_id,
            &canonical_lanes,
            exclude_silent,
        )
        .await
        {
            break;
        }

        // Re-verify burned-watch spool health/permissions before every SSE reconnect (even under
        // `--no-filter`) so mid-run spool permission/corruption issues fail closed before
        // re-subscribing to a consuming burn-on-read stream.
        if !is_first_connect {
            let preflight_mls_path = crate::mls_state::resolve_mls_state_path(
                opts.mls_state_path.as_deref(),
                &opts.keystore_path,
            );
            let pass_z = Zeroizing::new(pass.clone());
            let agt = agent_id.clone();
            let dev = device_id.clone();
            let orig = recovery_origin.clone();
            let mut cache = std::mem::take(&mut dlq_copy_cache);
            let preflight_now = now_unix_ms();
            let pf_res = tokio::task::spawn_blocking(move || {
                let res = crate::mls_state::preflight_burned_watch_spool(
                    &preflight_mls_path,
                    &pass_z,
                    &agt,
                    &dev,
                    &orig,
                    preflight_now,
                    Some(&mut cache),
                );
                (res, cache)
            })
            .await;
            let spool_err = match pf_res {
                Ok((Ok(()), returned_cache)) => {
                    dlq_copy_cache = returned_cache;
                    None
                }
                Ok((Err(e), returned_cache)) => {
                    dlq_copy_cache = returned_cache;
                    let paired_foreign_mls = if matches!(
                        e,
                        crate::mls_state::BurnedSpoolError::OtherDeviceOrOrigin(_)
                    ) {
                        matches!(
                            crate::mls_sync::MlsSession::with_existing_async(
                                opts,
                                &ks,
                                &pass,
                                None,
                                "check paired mls state ownership on reconnect",
                                |_session, _pass| Ok(()),
                            )
                            .await,
                            Err(ref mls_err)
                                if crate::mls_state::is_mls_state_of_other_device_or_origin(mls_err)
                        )
                    } else {
                        false
                    };
                    if paired_foreign_mls {
                        None
                    } else {
                        Some(CliError::local(
                            ErrorCode::InternalError,
                            format!(
                                "hgy watch: burned MLS watch spool reconnect preflight failed: {e}"
                            ),
                        ))
                    }
                }
                Err(e) => Some(CliError::local(
                    ErrorCode::InternalError,
                    format!(
                        "hgy watch: burned MLS watch spool reconnect preflight worker failed: {e}"
                    ),
                )),
            };
            if let Some(err) = spool_err {
                let _ = stop_tx.send(true);
                drain_and_flush(
                    &mut join_set,
                    &mut hb_set,
                    &mut tracker,
                    &mut job_sidecars,
                    coalescer.take(),
                    groups_tx.take(),
                    &watch_cfg.dead_letter_path,
                    &watch_cfg.cursor_path,
                    &opts.server_url,
                    &agent_id,
                    &device_id,
                    &canonical_lanes,
                    exclude_silent,
                    true,
                    *shutdown_rx.borrow(),
                )
                .await;
                return Err(err);
            }
        }

        // Re-verify encrypted local recovery health/writability before every SSE reconnect (not
        // only once at daemon startup) so mid-run permission/corruption/rotation issues fail
        // closed before re-subscribing to a consuming disappearing-message stream.
        if !no_filter && !is_first_connect {
            let ks_path = opts.keystore_path.clone();
            let pass_z = Zeroizing::new(pass.clone());
            let agt = agent_id.clone();
            let dev = device_id.clone();
            let orig = recovery_origin.clone();
            let first_lane = canonical_lanes
                .first()
                .cloned()
                .unwrap_or_else(|| "dm".to_string());
            let mut cache_for_job = std::mem::take(&mut recovery_key_cache);
            let pf_join = tokio::task::spawn_blocking(move || {
                let rec_ctx = crate::inbox_recovery::InboxRecoveryContext {
                    keystore_path: &ks_path,
                    passphrase: &pass_z,
                    agent_id: &agt,
                    device_id: &dev,
                    trusted_origin: &orig,
                    now_ms: now_unix_ms(),
                };
                let res = crate::inbox_recovery::preflight_inbox_recovery_cached(
                    &rec_ctx,
                    &first_lane,
                    None,
                    false,
                    true,
                    Some(&mut cache_for_job),
                );
                (res, cache_for_job)
            })
            .await;
            let pf_res = match pf_join {
                Ok((res, returned_cache)) => {
                    recovery_key_cache = returned_cache;
                    res
                }
                Err(e) => Err(CliError::local(
                    ErrorCode::InternalError,
                    format!("inbox recovery reconnect preflight worker failed: {e}"),
                )),
            };
            match pf_res {
                Ok(pf) => {
                    retained_inbox_deadlines = pf.retained_inbox_deadlines;
                    earliest_server_deadline_ms = pf.earliest_server_deadline_ms;
                }
                Err(err) => {
                    let _ = stop_tx.send(true);
                    drain_and_flush(
                        &mut join_set,
                        &mut hb_set,
                        &mut tracker,
                        &mut job_sidecars,
                        coalescer.take(),
                        groups_tx.take(),
                        &watch_cfg.dead_letter_path,
                        &watch_cfg.cursor_path,
                        &opts.server_url,
                        &agent_id,
                        &device_id,
                        &canonical_lanes,
                        exclude_silent,
                        true,
                        *shutdown_rx.borrow(),
                    )
                    .await;
                    return Err(err);
                }
            }
        }
        is_first_connect = false;

        let pipe_close_exit_active =
            !once || stdout_wrote_any.load(std::sync::atomic::Ordering::Acquire);
        let stream_resp = tokio::select! {
            biased;
            _ = wait_for_shutdown_signal_value(&mut shutdown_rx) => {
                signaled_shutdown = true;
                break;
            }
            () = wait_stdout_pipe_closed_if(&pipe_monitor, pipe_close_exit_active) => {
                tracker.stdout_write_failed = true;
                break;
            }
            res = client.open_sse_stream(&sse_stream_path, stream_cursor.as_deref(), &bearer) => res,
        };

        let resp = match stream_resp {
            Ok(r) => {
                backoff_ms = MIN_RECONNECT_BACKOFF_MS;
                if has_connected_once {
                    // Doc 02 §6 & Doc 05 §5: poll `following` and `groups` on every SSE reconnect.
                    if let Some(ref tx) = following_tx {
                        let _ = tx.try_send(FollowingWatchCmd::Wake);
                    }
                    if let Some(ref tx) = groups_tx {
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
                ks.clear_session();
                match client
                    .authenticate_device_session(&mut ks, &opts.keystore_path, &pass)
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
                            let _ = stop_tx.send(true);
                            drain_and_flush(
                                &mut join_set,
                                &mut hb_set,
                                &mut tracker,
                                &mut job_sidecars,
                                coalescer.take(),
                                groups_tx.take(),
                                &watch_cfg.dead_letter_path,
                                &watch_cfg.cursor_path,
                                &opts.server_url,
                                &agent_id,
                                &device_id,
                                &canonical_lanes,
                                exclude_silent,
                                true,
                                *shutdown_rx.borrow(),
                            )
                            .await;
                            return Err(auth_err);
                        }
                        let wait = backoff_with_jitter(backoff_ms);
                        backoff_ms = (backoff_ms.saturating_mul(2)).min(MAX_RECONNECT_BACKOFF_MS);
                        tokio::select! {
                            biased;
                            _ = wait_for_shutdown_signal_value(&mut shutdown_rx) => {
                                signaled_shutdown = true;
                                break;
                            }
                            () = wait_stdout_pipe_closed_if(&pipe_monitor, !once || stdout_wrote_any.load(std::sync::atomic::Ordering::Acquire)) => {
                                tracker.stdout_write_failed = true;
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
                    let _ = stop_tx.send(true);
                    drain_and_flush(
                        &mut join_set,
                        &mut hb_set,
                        &mut tracker,
                        &mut job_sidecars,
                        coalescer.take(),
                        groups_tx.take(),
                        &watch_cfg.dead_letter_path,
                        &watch_cfg.cursor_path,
                        &opts.server_url,
                        &agent_id,
                        &device_id,
                        &canonical_lanes,
                        exclude_silent,
                        true,
                        *shutdown_rx.borrow(),
                    )
                    .await;
                    return Err(err);
                }
                let wait = backoff_with_jitter(backoff_ms);
                backoff_ms = (backoff_ms.saturating_mul(2)).min(MAX_RECONNECT_BACKOFF_MS);
                tokio::select! {
                    biased;
                    _ = wait_for_shutdown_signal_value(&mut shutdown_rx) => {
                        signaled_shutdown = true;
                        break;
                    }
                    () = wait_stdout_pipe_closed_if(&pipe_monitor, !once || stdout_wrote_any.load(std::sync::atomic::Ordering::Acquire)) => {
                        tracker.stdout_write_failed = true;
                        break;
                    }
                    () = tokio::time::sleep(wait) => continue,
                }
            }
        };

        let sse_server_clock = crate::client::parse_http_date_header_ms(resp.headers())
            .map(|d| crate::client::ServerClockAnchor::from_unix_ms_with_wall(d, wall_now_ms()));
        if let Some(anchor) = sse_server_clock {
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
                    &watch_cfg.dead_letter_path,
                    &opts.server_url,
                    connect_now,
                    Some(connect_srv),
                )
                .await
            {
                crate::cli_eprintln!(
                    "hgy watch: warning: failed server-clock DLQ prune on connect in {}: {err}",
                    watch_cfg.dead_letter_path.display()
                );
            }
            let needs_legacy_dlq_upgrade = if !dlq_seal_state_ensured {
                crate::hooks_state::watch_dlq_needs_legacy_sealed_item_upgrade_async(
                    &watch_cfg.dead_letter_path,
                    &opts.server_url,
                    &agent_id,
                    &device_id,
                )
                .await
                .unwrap_or(false)
            } else {
                false
            };
            if needs_legacy_dlq_upgrade {
                let dlq_path = watch_cfg.dead_letter_path.clone();
                let srv = opts.server_url.clone();
                let agt = agent_id.clone();
                let dev = device_id.clone();
                let pass_z = Zeroizing::new(pass.clone());
                let mut cache = std::mem::take(&mut dlq_copy_cache);
                let upgrade_res = tokio::task::spawn_blocking(move || {
                    let res = crate::hooks_state::upgrade_legacy_v019_sealed_item_rows_if_needed(
                        &dlq_path,
                        &srv,
                        &agt,
                        &dev,
                        &pass_z,
                        connect_now,
                        Some(connect_srv),
                        false,
                        Some(&mut cache),
                    );
                    (res, cache)
                })
                .await;
                match upgrade_res {
                    Ok((Ok(_), returned_cache)) => {
                        dlq_copy_cache = returned_cache;
                        dlq_seal_state_ensured = true;
                    }
                    Ok((Err(err), _returned_cache)) => {
                        let _ = stop_tx.send(true);
                        drain_and_flush(
                            &mut join_set,
                            &mut hb_set,
                            &mut tracker,
                            &mut job_sidecars,
                            coalescer.take(),
                            groups_tx.take(),
                            &watch_cfg.dead_letter_path,
                            &watch_cfg.cursor_path,
                            &opts.server_url,
                            &agent_id,
                            &device_id,
                            &canonical_lanes,
                            exclude_silent,
                            true,
                            *shutdown_rx.borrow(),
                        )
                        .await;
                        return Err(CliError::local(
                            ErrorCode::InternalError,
                            format!(
                                "hgy watch: refusing to consume stream before legacy v0.1.9 DLQ migration succeeds: {err}"
                            ),
                        ));
                    }
                    Err(err) => {
                        let _ = stop_tx.send(true);
                        drain_and_flush(
                            &mut join_set,
                            &mut hb_set,
                            &mut tracker,
                            &mut job_sidecars,
                            coalescer.take(),
                            groups_tx.take(),
                            &watch_cfg.dead_letter_path,
                            &watch_cfg.cursor_path,
                            &opts.server_url,
                            &agent_id,
                            &device_id,
                            &canonical_lanes,
                            exclude_silent,
                            true,
                            *shutdown_rx.borrow(),
                        )
                        .await;
                        return Err(CliError::local(
                            ErrorCode::InternalError,
                            format!("hgy watch: DLQ migration worker failed on connect: {err}"),
                        ));
                    }
                }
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
                let ks_path = opts.keystore_path.clone();
                let pass_z = Zeroizing::new(pass.clone());
                let agt = agent_id.clone();
                let dev = device_id.clone();
                let orig = recovery_origin.clone();
                let mut cache_for_job = std::mem::take(&mut recovery_key_cache);
                match tokio::task::spawn_blocking(move || {
                    let rec_ctx = crate::inbox_recovery::InboxRecoveryContext {
                        keystore_path: &ks_path,
                        passphrase: &pass_z,
                        agent_id: &agt,
                        device_id: &dev,
                        trusted_origin: &orig,
                        now_ms: connect_now,
                    };
                    let res =
                        crate::inbox_recovery::tighten_existing_recovered_inbox_deadlines_cached(
                            &rec_ctx,
                            &[],
                            Some(connect_srv),
                            Some(&mut cache_for_job),
                        );
                    (res, cache_for_job)
                })
                .await
                {
                    Ok((Ok(_), returned_cache)) => {
                        recovery_key_cache = returned_cache;
                        earliest_server_deadline_ms = None;
                    }
                    Ok((Err(err), returned_cache)) => {
                        recovery_key_cache = returned_cache;
                        crate::cli_eprintln!(
                            "hgy watch: warning: failed server-clock recovery prune on connect: {}",
                            err.body.message
                        );
                    }
                    Err(err) => {
                        crate::cli_eprintln!(
                            "hgy watch: warning: recovery prune worker failed on connect: {err}"
                        );
                    }
                }
            }
        }
        let mut body = resp.into_body();
        let mut sse_parser = SseStreamParser::default();
        let mut resync_immediate = false;
        let mut clock_resync_pending = false;
        let mut pending_drain_frames: usize = 0;
        let mut last_stream_activity = Instant::now();

        loop {
            if reap_completed_callbacks(
                &mut join_set,
                &mut tracker,
                &mut job_sidecars,
                groups_tx.as_ref(),
                &watch_cfg.dead_letter_path,
                &watch_cfg.cursor_path,
                &opts.server_url,
                &agent_id,
                &device_id,
                &canonical_lanes,
                exclude_silent,
            )
            .await
            {
                exit_loop = true;
                if !sse_parser.has_pending_data() {
                    break;
                }
            }
            let pipe_close_exit_active =
                !once || stdout_wrote_any.load(std::sync::atomic::Ordering::Acquire);
            let next_frame = if exit_loop {
                // Bounded drain ONLY to finish an already-started partial SSE event buffered in
                // `sse_parser` across HTTP read chunk boundaries (e.g. multi-KiB PQ-MLS events).
                pending_drain_frames += 1;
                if pending_drain_frames > 64 {
                    break;
                }
                tokio::select! {
                    biased;
                    _ = wait_for_shutdown_signal_value(&mut shutdown_rx) => {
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
                    _ = wait_for_shutdown_signal_value(&mut shutdown_rx) => {
                        signaled_shutdown = true;
                        exit_loop = true;
                        break;
                    }
                    () = wait_stdout_pipe_closed_if(&pipe_monitor, pipe_close_exit_active) => {
                        tracker.stdout_write_failed = true;
                        exit_loop = true;
                        break;
                    }
                    Some(done) = join_set.join_next(), if !join_set.is_empty() => {
                        if let Ok((job_id, outcome)) = done {
                            if complete_and_ack_job(
                                job_id,
                                outcome,
                                &mut tracker,
                                &mut job_sidecars,
                                groups_tx.as_ref(),
                                &watch_cfg.dead_letter_path,
                            )
                            .await
                            {
                                exit_loop = true;
                            }
                            tracker.flush_cursor(
                                &watch_cfg.cursor_path,
                                &opts.server_url,
                                &agent_id,
                                &device_id,
                                &canonical_lanes,
                                exclude_silent,
                            );
                        }
                        if exit_loop && !sse_parser.has_pending_data() {
                            break;
                        }
                        continue;
                    }
                    () = tokio::time::sleep(ONCE_IDLE_TIMEOUT) => {
                        exit_loop = true;
                        break;
                    }
                    f = body.frame() => f,
                }
            } else {
                let idle_deadline = last_stream_activity + STREAM_READ_IDLE_TIMEOUT;
                tokio::select! {
                    biased;
                    _ = wait_for_shutdown_signal_value(&mut shutdown_rx) => {
                        signaled_shutdown = true;
                        exit_loop = true;
                        break;
                    }
                    () = wait_stdout_pipe_closed_if(&pipe_monitor, pipe_close_exit_active) => {
                        tracker.stdout_write_failed = true;
                        exit_loop = true;
                        break;
                    }
                    Some(done) = join_set.join_next(), if !join_set.is_empty() => {
                        if let Ok((job_id, outcome)) = done {
                            if complete_and_ack_job(
                                job_id,
                                outcome,
                                &mut tracker,
                                &mut job_sidecars,
                                groups_tx.as_ref(),
                                &watch_cfg.dead_letter_path,
                            )
                            .await
                            {
                                exit_loop = true;
                            }
                            tracker.flush_cursor(
                                &watch_cfg.cursor_path,
                                &opts.server_url,
                                &agent_id,
                                &device_id,
                                &canonical_lanes,
                                exclude_silent,
                            );
                        }
                        if exit_loop && !sse_parser.has_pending_data() {
                            break;
                        }
                        continue;
                    }
                    f = body.frame() => f,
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

            // One read-only MLS snapshot and one clone per group for this chunk's events.
            let mut mls_batch = crate::inbox_decrypt::MlsReadOnlyBatch::for_groups(
                messages.iter().filter_map(|msg| {
                    let item: SealedInboxItemDto = serde_json::from_str(&msg.data).ok()?;
                    crate::inbox_decrypt::is_mls_inbox_item(&item)
                        .then_some(item.context_id)
                        .flatten()
                }),
            )
            .never_waiting();
            let mut mls_state_belongs_to_other = false;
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
                        tracker.record_immediate(resume);
                        tracker.flush_cursor(
                            &watch_cfg.cursor_path,
                            &opts.server_url,
                            &agent_id,
                            &device_id,
                            &canonical_lanes,
                            exclude_silent,
                        );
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
                    if !exit_loop && let Some(ref tx) = groups_tx {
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
                // A burned item's 15-minute window runs from its receipt here on both clocks.
                let received_at_ms = now_unix_ms();
                let received_server_now_ms = (!clock_resync_pending)
                    .then_some(sse_server_clock)
                    .flatten()
                    .and_then(|a| {
                        let w = wall_now_ms();
                        (!a.has_sleep_or_wall_jump(w)).then(|| a.now_ms_at_wall(w))
                    });

                if dedup.contains(&item.event_id) {
                    tracker.record_immediate(&ev_id);
                    tracker.flush_cursor(
                        &watch_cfg.cursor_path,
                        &opts.server_url,
                        &agent_id,
                        &device_id,
                        &canonical_lanes,
                        exclude_silent,
                    );
                    continue;
                }
                dedup.insert(item.event_id.clone());

                let item_lane_canon = InboxLane::from_name(&item.lane).map(InboxLane::as_name);
                if !canonical_lanes.is_empty()
                    && !item_lane_canon
                        .is_some_and(|canon| canonical_lanes.iter().any(|l| l == canon))
                {
                    tracker.record_immediate(&ev_id);
                    tracker.flush_cursor(
                        &watch_cfg.cursor_path,
                        &opts.server_url,
                        &agent_id,
                        &device_id,
                        &canonical_lanes,
                        exclude_silent,
                    );
                    continue;
                }

                if let Some(&(stored_burned, stored_exp)) =
                    retained_inbox_deadlines.get(&item.event_id)
                {
                    let merged_burned = match (stored_burned, item.burned_on_read) {
                        (Some(true), _) | (_, Some(true)) => Some(true),
                        (Some(false), _) | (_, Some(false)) => Some(false),
                        (None, None) => None,
                    };
                    let merged_exp = stored_exp.min(item.expires_at_ms);
                    let cur_srv = (!clock_resync_pending)
                        .then_some(sse_server_clock)
                        .flatten()
                        .and_then(|a| {
                            let w = wall_now_ms();
                            (!a.has_sleep_or_wall_jump(w)).then(|| a.now_ms_at_wall(w))
                        });
                    if merged_burned != stored_burned || merged_exp < stored_exp {
                        let ks_path = opts.keystore_path.clone();
                        let pass_z = Zeroizing::new(pass.clone());
                        let agt = agent_id.clone();
                        let dev = device_id.clone();
                        let orig = recovery_origin.clone();
                        let observed = vec![(
                            item.event_id.clone(),
                            item.burned_on_read,
                            item.expires_at_ms,
                        )];
                        let tighten_now = now_unix_ms();
                        let mut cache_for_job = std::mem::take(&mut recovery_key_cache);
                        match tokio::task::spawn_blocking(move || {
                            let rec_ctx = crate::inbox_recovery::InboxRecoveryContext {
                                keystore_path: &ks_path,
                                passphrase: &pass_z,
                                agent_id: &agt,
                                device_id: &dev,
                                trusted_origin: &orig,
                                now_ms: tighten_now,
                            };
                            let res =
                                crate::inbox_recovery::tighten_existing_recovered_inbox_deadlines_cached(
                                    &rec_ctx,
                                    &observed,
                                    cur_srv,
                                    Some(&mut cache_for_job),
                                );
                            (res, cache_for_job)
                        })
                        .await
                        {
                            Ok((Ok(_), returned_cache)) => {
                                recovery_key_cache = returned_cache;
                                retained_inbox_deadlines
                                    .insert(item.event_id.clone(), (merged_burned, merged_exp));
                            }
                            Ok((Err(err), returned_cache)) => {
                                recovery_key_cache = returned_cache;
                                crate::cli_eprintln!(
                                    "hgy watch: warning: failed persisting tightened recovery deadline for {}: {}",
                                    item.event_id, err.body.message
                                );
                            }
                            Err(err) => {
                                crate::cli_eprintln!(
                                    "hgy watch: warning: recovery tighten worker failed for {}: {err}",
                                    item.event_id
                                );
                            }
                        }
                    }
                }

                let mut dec = match decrypt_ctx
                    .decrypt_and_frame(
                        &item,
                        &client,
                        &mut ks,
                        &opts.keystore_path,
                        &pass,
                        post_decrypt_cfg.as_ref(),
                        true,
                    )
                    .await
                {
                    Ok(d) => d,
                    Err(e) => {
                        crate::cli_eprintln!(
                            "hgy watch: decrypt error on {}: {}",
                            item.event_id,
                            e.body.message
                        );
                        tracker.record_failed_blocking(&ev_id);
                        continue;
                    }
                };

                let mut filter_decision = if let Some(ref mut engine) = filter_engine {
                    engine
                        .maybe_refresh_for_watch(&client, &mut ks, &opts.keystore_path, &pass)
                        .await;
                    engine
                        .evaluate(
                            &dec,
                            &item,
                            &client,
                            &mut ks,
                            &opts.keystore_path,
                            &pass,
                            now_unix_ms(),
                        )
                        .await
                } else {
                    FilterDecision::Pass {
                        quality_filter_status: None,
                    }
                };
                // A targeted group copy is claimed from the groups worker BEFORE anything slow
                // (opening the local MLS state below): the worker's own sweep of the group must
                // see this message in flight, or it dispatches the message itself and, awaiting
                // that callback, holds back every later message in the group.
                let mut skip_duplicate_group_copy = false;
                let mut claimed_group_msg: Option<(String, String)> = None;
                // Set once this MLS item's text is shown: a failed callback's row then keeps a
                // sealed copy of what was sent, not the envelope.
                let mut shown_mls_text_parts: Option<Vec<String>> = None;
                let mut shown_mls_prose_parts: Option<Vec<String>> = None;
                let mut kept_for_dlq: Option<crate::screened_message::ScreenedKeptForRetry> = None;
                // Live `[post_decrypt]` failed to run on a decrypted MLS message: the text as it
                // would be sent. Nothing is sent; the row keeps it sealed for a screened replay.
                let mut live_hook_unscreened: Option<String> = None;
                // Live `[post_decrypt]` accepted an explicit quarantine verdict on this MLS item.
                let mut live_hook_quarantined = false;
                // A burn-on-read targeted group copy arrived while another `hgy` step held the
                // local MLS state lock: the server already burned its copy on SSE delivery, so we
                // must never hand back the claim and skip it. Preserve the sealed envelope in the
                // DLQ (when a route is configured) or intact on stdout (when unrouted).
                let mut locked_burned_mls = false;
                if matches!(filter_decision, FilterDecision::Pass { .. })
                    && !(dec.silent && watch_cfg.suppress_silent)
                    && item.envelope_kind.as_deref() == Some("mls_group")
                {
                    if let Some(ref tx) = groups_tx
                        && let (Some(gid), Some(mid)) =
                            (item.context_id.as_deref(), item.msg_id.as_deref())
                    {
                        let (reply_tx, reply_rx) = tokio::sync::oneshot::channel();
                        if tx
                            .send(GroupWatchCmd::InspectInboxMlsGroup {
                                group_id: gid.to_string(),
                                msg_id: mid.to_string(),
                                reply: reply_tx,
                            })
                            .await
                            .is_ok()
                            && let Ok(disp) = reply_rx.await
                        {
                            match disp {
                                InboxMlsGroupDisposition::NotAGroup => {}
                                InboxMlsGroupDisposition::AlreadyHandled => {
                                    skip_duplicate_group_copy = true;
                                }
                                InboxMlsGroupDisposition::DispatchAsGroup => {
                                    dec.route = "on_group_message";
                                    claimed_group_msg = Some((gid.to_string(), mid.to_string()));
                                }
                            }
                        }
                    } else if item.lane == "dm"
                        && let Some(gid) = item.context_id.as_deref()
                        && watch_group_classifier
                            .is_group(gid, &client, &mut ks, &opts.keystore_path, &pass)
                            .await
                    {
                        dec.route = "on_group_message";
                    }
                }
                // an `mls_group` item this device can decrypt in memory shows its text,
                // screened by `[post_decrypt]` and fenced as `hgy inbox` shows it, and stays unread
                // for `hgy dm read` / `hgy group read`. One a discreet mute matches is suppressed as
                // an HPKE item is (a claimed group copy is then recorded as handled, so the worker
                // never delivers it either); one it can't decrypt shows a pointer to the read
                // command, the sealed envelope kept only for a burned or disappearing item. A copy
                // the groups worker already handled is never decrypted: it is not shown again.
                let mut resolved_dm_id: Option<String> = None;
                if dec.is_opaque
                    && !skip_duplicate_group_copy
                    && crate::inbox_decrypt::is_mls_inbox_item(&item)
                    && matches!(filter_decision, FilterDecision::Pass { .. })
                {
                    if dec.route != "on_group_message"
                        && item.lane == "dm"
                        && let Some(gid) = item
                            .context_id
                            .as_deref()
                            .filter(|g| parse_typed_id(IdKind::Channel, g).is_ok())
                    {
                        resolved_dm_id = decrypt_ctx
                            .resolve_dm_id_for_channel_live(
                                gid,
                                &client,
                                &mut ks,
                                &opts.keystore_path,
                                &pass,
                            )
                            .await
                            .filter(|id| crate::text_fence::is_safe_typed_id(IdKind::Dm, id));
                    }
                    crate::inbox_decrypt::slow_in_memory_decrypt_for_tests().await;
                    // A claimed group copy the groups worker read first (its ratchet consumed)
                    // is read back from the worker's verified cached or kept copy. One whose MLS
                    // state is locked (the worker is reading that group) is handed back at once:
                    // the worker delivers it from its own read, never hg's pointer line.
                    let mut hand_back_claim = false;
                    let mut already_decrypted_locally = false;
                    let is_group_or_stream = dec.route == "on_group_message" || item.lane != "dm";
                    let decrypt_raw_res = match claimed_group_msg {
                        _ if crate::inbox_decrypt::in_memory_decrypt_off_for_tests() => Ok(None),
                        Some((ref gid, ref mid)) => mls_batch
                            .decrypt_claimed_raw_async(opts, &ks, &pass, &item, gid, mid)
                            .await
                            .map(|read| match read {
                                crate::inbox_decrypt::ClaimedMlsRawRead::Readable(raw) => Some(raw),
                                crate::inbox_decrypt::ClaimedMlsRawRead::Locked => {
                                    if item.burned_on_read == Some(true) {
                                        // The server already burned its copy when SSE delivered
                                        // this message, so the groups worker can never refetch it.
                                        // Keep the claim and preserve the sealed envelope locally
                                        // (DLQ when routed, intact stdout when unrouted) instead
                                        // of handing back and advancing the cursor past it.
                                        locked_burned_mls = true;
                                    } else {
                                        hand_back_claim = true;
                                    }
                                    None
                                }
                                crate::inbox_decrypt::ClaimedMlsRawRead::AlreadyDecryptedLocally => {
                                    already_decrypted_locally = true;
                                    None
                                }
                                crate::inbox_decrypt::ClaimedMlsRawRead::NotReadable => None,
                            }),
                        None => mls_batch
                            .replay_sealed_raw_async(opts, &ks, &pass, &item)
                            .await
                            .map(|read| match read {
                                crate::inbox_decrypt::MlsReplayRawRead::Readable(raw) => Some(raw),
                                crate::inbox_decrypt::MlsReplayRawRead::AlreadyDecryptedLocally => {
                                    already_decrypted_locally = true;
                                    None
                                }
                                crate::inbox_decrypt::MlsReplayRawRead::NoText
                                | crate::inbox_decrypt::MlsReplayRawRead::Passed
                                | crate::inbox_decrypt::MlsReplayRawRead::Gone
                                | crate::inbox_decrypt::MlsReplayRawRead::Unavailable => None,
                            }),
                    };
                    if hand_back_claim && let Some((gid, mid)) = claimed_group_msg.take() {
                        hand_back_group_msg_claim(gid, mid, groups_tx.as_ref()).await;
                        skip_duplicate_group_copy = true;
                    }
                    let decrypt_res = match decrypt_raw_res {
                        Ok(Some(raw)) => Ok(raw
                            .render_with_ctx(
                                is_group_or_stream,
                                &mut decrypt_ctx,
                                &client,
                                &ks,
                                &opts.keystore_path,
                                &pass,
                            )
                            .await),
                        Ok(None) => Ok(None),
                        Err(e) => Err(e),
                    };
                    match decrypt_res {
                        Ok(None) if hand_back_claim => {}
                        Ok(Some(decrypted)) => {
                            let muted = filter_engine.as_ref().and_then(|engine| {
                                engine
                                    .match_decrypted_mls_mute_with_rule(
                                        &item.lane,
                                        decrypted.sender_agent_id.as_deref(),
                                        &decrypted.text_parts(),
                                        now_unix_ms(),
                                    )
                                    .map(|m| m.reason)
                            });
                            if let Some(reason) = muted {
                                drop(decrypted);
                                filter_decision = FilterDecision::Suppress { reason };
                            } else {
                                let parts: Vec<String> = decrypted
                                    .text_parts()
                                    .iter()
                                    .map(|p| (*p).to_string())
                                    .collect();
                                let prose: Vec<String> = decrypted
                                    .prose_parts()
                                    .iter()
                                    .map(|p| (*p).to_string())
                                    .collect();
                                match decrypted
                                    .screen_and_fence(
                                        post_decrypt_cfg.as_ref(),
                                        &item.event_id,
                                        &item.lane,
                                        &format!("{}:{}", item.lane, item.event_id),
                                    )
                                    .await
                                {
                                    Ok(mut plain) => {
                                        let explicit_quarantine =
                                            plain.quarantined_by_hook && !plain.hook_failed;
                                        if plain.hook_failed {
                                            kept_for_dlq =
                                                plain.screened.kept_if_hook_failed.take();
                                            live_hook_unscreened = kept_for_dlq
                                                .as_ref()
                                                .map(|k| k.fenced_body.clone());
                                        }
                                        if explicit_quarantine {
                                            live_hook_quarantined = true;
                                            shown_mls_text_parts = Some(Vec::new());
                                            shown_mls_prose_parts = Some(Vec::new());
                                        } else {
                                            if !plain.hook_failed {
                                                kept_for_dlq =
                                                    plain.screened.primary.to_kept_for_retry(false);
                                            }
                                            shown_mls_text_parts = Some(parts);
                                            shown_mls_prose_parts = Some(prose);
                                        }
                                        plain.apply_to_watch_item(&mut dec);
                                    }
                                    Err(e) => {
                                        crate::cli_eprintln!(
                                            "hgy watch: [post_decrypt] error on {}: {}",
                                            item.event_id,
                                            e.body.message
                                        );
                                        if let Some((gid, mid)) = claimed_group_msg.take() {
                                            let _ = await_group_msg_job_done(
                                                &gid,
                                                &mid,
                                                groups_tx.as_ref(),
                                                false,
                                            )
                                            .await;
                                        }
                                        tracker.record_failed_blocking(&ev_id);
                                        continue;
                                    }
                                }
                            }
                        }
                        Ok(None) => {
                            if already_decrypted_locally
                                || (item.burned_on_read != Some(true)
                                    && item.disappearing != Some(true))
                            {
                                let pointer = crate::inbox_decrypt::mls_watch_pointer_text_for(
                                    &item,
                                    dec.route,
                                    resolved_dm_id.as_deref(),
                                    already_decrypted_locally,
                                );
                                let shown = crate::frame_untrusted_field(
                                    &format!("{}:{}", item.lane, item.event_id),
                                    &pointer,
                                )
                                .unwrap_or(pointer);
                                let sealed = std::mem::replace(&mut dec.fenced_body, shown);
                                dec.sealed_fenced_body.get_or_insert(sealed);
                            }
                        }
                        Err(e) => {
                            if crate::mls_state::is_mls_state_of_other_device_or_origin(&e) {
                                mls_state_belongs_to_other = true;
                            }
                            crate::cli_eprintln!(
                                "hgy watch: could not open local MLS state to decrypt {}: {}",
                                item.event_id,
                                e.body.message
                            );
                        }
                    }
                }
                if live_hook_quarantined {
                    // Unified quarantine rule: retire every replayable copy across all stores
                    // immediately upon accepting an explicit `[post_decrypt]` quarantine verdict
                    // (independently of whether a callback route exists or succeeds). Fail closed
                    // without advancing the watch cursor if retirement fails.
                    let q_target = crate::quarantine_retire::QuarantinedDeliveryTarget::immediate(
                        item.event_id.clone(),
                        claimed_group_msg
                            .as_ref()
                            .map(|(_, m)| m.clone())
                            .or_else(|| item.msg_id.clone()),
                    );
                    let rctx = crate::quarantine_retire::QuarantineRetireContext {
                        dlq_path: &watch_cfg.dead_letter_path,
                        mls_ctx: Some((opts, &ks)),
                        server_url: &opts.server_url,
                        trusted_origin: &recovery_origin,
                        agent_id: &agent_id,
                        device_id: &device_id,
                        passphrase: &pass,
                        now_ms: now_unix_ms(),
                        server_now_ms: received_server_now_ms,
                    };
                    if let Err(err) = crate::quarantine_retire::retire_quarantined_deliveries_async(
                        &rctx,
                        &[q_target],
                        Some(&mut dlq_copy_cache),
                    )
                    .await
                    {
                        crate::cli_eprintln!(
                            "hgy watch: failed retiring quarantined replayable copies for {}: {}",
                            item.event_id,
                            err.body.message
                        );
                        if let Some((gid, mid)) = claimed_group_msg.take() {
                            let _ = await_group_msg_job_done(&gid, &mid, groups_tx.as_ref(), false)
                                .await;
                        }
                        tracker.dlq_write_failed = true;
                        tracker.record_failed_blocking(&ev_id);
                        exit_loop = true;
                        continue;
                    }
                }
                let (suppressed_reason, qf_status) = match filter_decision {
                    FilterDecision::Suppress { reason } => (Some(reason), None),
                    FilterDecision::Pass {
                        quality_filter_status,
                    } => (None, quality_filter_status),
                };
                let suppressed_by_filter = suppressed_reason.is_some();
                if let Some(reason) = suppressed_reason {
                    let save_now_ms = now_unix_ms();
                    let save_server_now_ms = (!clock_resync_pending)
                        .then_some(sse_server_clock)
                        .flatten()
                        .and_then(|a| {
                            let w = wall_now_ms();
                            (!a.has_sleep_or_wall_jump(w)).then(|| a.now_ms_at_wall(w))
                        });
                    let irreplaceable =
                        crate::inbox_recovery::is_irreplaceable_suppressed_item_at_server_time(
                            &item,
                            save_now_ms,
                            save_server_now_ms,
                        );
                    // Protect suppressed burn-on-read MLS deliveries across concurrent or
                    // subsequent MLS ratchet / epoch advancement via the filtered spool so
                    // `hgy inbox --include-filtered` can still decrypt them within 15 minutes
                    // even after six later messages advance the ratchet.
                    let mut spooled_filtered_eid: Option<String> = None;
                    let mut filtered_spool_failed = false;
                    let filtered_spool_mls_path = crate::mls_state::resolve_mls_state_path(
                        opts.mls_state_path.as_deref(),
                        &opts.keystore_path,
                    );
                    if item.burned_on_read == Some(true)
                        && crate::inbox_decrypt::is_mls_inbox_item(&item)
                        && !mls_state_belongs_to_other
                        && std::fs::symlink_metadata(&filtered_spool_mls_path).is_ok()
                        && let Some(chn_id) = item
                            .context_id
                            .as_deref()
                            .filter(|g| parse_typed_id(IdKind::Channel, g).is_ok())
                    {
                        let spool_mls_path = filtered_spool_mls_path;
                        let spool_server_deadline_ms = received_server_now_ms
                            .or(save_server_now_ms)
                            .map(|s| {
                                s.saturating_add(crate::client::HTTP_DATE_TRUNCATION_SLACK_MS)
                                    .saturating_add(crate::inbox_recovery::INBOX_RECOVERY_TTL_MS)
                            })
                            .or_else(|| {
                                (item.expires_at_ms > 0).then(|| {
                                    item.expires_at_ms.saturating_add(
                                        crate::inbox_recovery::INBOX_RECOVERY_TTL_MS,
                                    )
                                })
                            });
                        let spool_entry = crate::mls_state::BurnedWatchSpoolEntry {
                            channel_id: chn_id.to_string(),
                            event_id: item.event_id.clone(),
                            group_msg_id: claimed_group_msg
                                .as_ref()
                                .map(|(_, m)| m.clone())
                                .or_else(|| item.msg_id.clone()),
                            retain_until_ms: received_at_ms
                                .saturating_add(crate::inbox_recovery::INBOX_RECOVERY_TTL_MS),
                            server_retain_until_ms: spool_server_deadline_ms,
                            item: item.clone(),
                        };
                        let pass_z = Zeroizing::new(pass.clone());
                        let agt = agent_id.clone();
                        let dev = device_id.clone();
                        let orig = recovery_origin.clone();
                        let mut cache = std::mem::take(&mut dlq_copy_cache);
                        let spool_res = tokio::task::spawn_blocking(move || {
                            let res = crate::mls_state::append_burned_watch_spool_filtered_entry(
                                &spool_mls_path,
                                &pass_z,
                                &agt,
                                &dev,
                                &orig,
                                spool_entry,
                                save_now_ms,
                                Some(&mut cache),
                            );
                            (res, cache)
                        })
                        .await;
                        match spool_res {
                            Ok((Ok(()), cache)) => {
                                dlq_copy_cache = cache;
                                spooled_filtered_eid = Some(item.event_id.clone());
                            }
                            Ok((Err(e), cache)) => {
                                dlq_copy_cache = cache;
                                crate::cli_eprintln!(
                                    "hgy watch: failed protecting suppressed burned MLS delivery {} in filtered spool: {e}",
                                    item.event_id
                                );
                                // Do NOT discard the already-consumed burned SSE envelope: fall
                                // through to persist it in encrypted local recovery first, then
                                // fail closed without advancing the watch cursor.
                                filtered_spool_failed = true;
                            }
                            Err(e) => {
                                crate::cli_eprintln!(
                                    "hgy watch: suppressed burned MLS spool worker failed for {}: {e}",
                                    item.event_id
                                );
                                filtered_spool_failed = true;
                            }
                        }
                    }
                    let ks_path = opts.keystore_path.clone();
                    let pass_z = Zeroizing::new(pass.clone());
                    let agt = agent_id.clone();
                    let dev = device_id.clone();
                    let orig = recovery_origin.clone();
                    let item_clone = item.clone();
                    let reason_str = reason.to_string();
                    let mut cache_for_job = std::mem::take(&mut recovery_key_cache);
                    let save_join = tokio::task::spawn_blocking(move || {
                        let rec_ctx = crate::inbox_recovery::InboxRecoveryContext {
                            keystore_path: &ks_path,
                            passphrase: &pass_z,
                            agent_id: &agt,
                            device_id: &dev,
                            trusted_origin: &orig,
                            now_ms: save_now_ms,
                        };
                        let res =
                            crate::inbox_recovery::save_suppressed_inbox_items_with_cursors_cached(
                                &rec_ctx,
                                &[(item_clone, reason_str, Vec::new())],
                                save_server_now_ms,
                                Some(&mut cache_for_job),
                            );
                        (res, cache_for_job)
                    })
                    .await;
                    let save_res = match save_join {
                        Ok((res, returned_cache)) => {
                            recovery_key_cache = returned_cache;
                            res
                        }
                        Err(e) => Err(CliError::local(
                            ErrorCode::InternalError,
                            format!("inbox recovery worker failed: {e}"),
                        )),
                    };
                    let mut rollback_filtered_spool = false;
                    match save_res {
                        Ok(outcome) => {
                            // Refresh the watch tightening index strictly from the bounded
                            // post-save state so displaced, refused, and expired IDs never
                            // accumulate across long-lived watch sessions.
                            retained_inbox_deadlines = outcome.retained_inbox_deadlines.clone();
                            if outcome.refused_ids.iter().any(|id| id == &item.event_id) {
                                rollback_filtered_spool = true;
                            }
                            if !outcome.capacity_dropped_ids.is_empty() {
                                let fallback_src = item
                                    .dm_initiator_agent_id
                                    .as_deref()
                                    .or(item.context_id.as_deref())
                                    .unwrap_or(&item.lane);
                                crate::cli_eprintln!(
                                    "{}",
                                    crate::inbox_recovery::format_capacity_drop_stderr(
                                        "hgy watch: ",
                                        &format!("item(s) ({})", item.lane),
                                        &outcome,
                                        fallback_src,
                                        &format!(
                                            "run `hgy inbox --lane {} --include-filtered` to inspect & drain retained items",
                                            item.lane
                                        ),
                                    )
                                );
                            }
                        }
                        Err(err) => {
                            crate::cli_eprintln!(
                                "hgy watch: failed saving suppressed item {} to encrypted local recovery: {}",
                                item.event_id,
                                err.body.message
                            );
                            if irreplaceable {
                                let entry = dlq_entry_for_suppressed_recovery_fallback(
                                    &item,
                                    reason,
                                    (save_now_ms, save_server_now_ms),
                                    &opts.server_url,
                                    &agent_id,
                                    &device_id,
                                    format!(
                                        "suppressed disappearing item recovery save failed: {}",
                                        err.body.message
                                    ),
                                );
                                match append_watch_dlq_with_retry(
                                    &watch_cfg.dead_letter_path,
                                    &entry,
                                )
                                .await
                                {
                                    Ok(out) if out.skipped_expired > 0 => {
                                        rollback_filtered_spool = true;
                                        crate::cli_eprintln!(
                                            "hgy watch: suppressed disappearing event {} expired before recovery-failure DLQ fallback; omitted from DLQ",
                                            item.event_id
                                        );
                                    }
                                    Ok(_) => {}
                                    Err(dlq_err) => {
                                        if let Some(eid) = spooled_filtered_eid.take() {
                                            let spool_mls_path =
                                                crate::mls_state::resolve_mls_state_path(
                                                    opts.mls_state_path.as_deref(),
                                                    &opts.keystore_path,
                                                );
                                            let mut rm = HashSet::new();
                                            rm.insert(eid);
                                            let pass_z = Zeroizing::new(pass.clone());
                                            let agt = agent_id.clone();
                                            let dev = device_id.clone();
                                            let orig = recovery_origin.clone();
                                            let mut cache = std::mem::take(&mut dlq_copy_cache);
                                            let now = now_unix_ms();
                                            if let Ok(returned_cache) =
                                                tokio::task::spawn_blocking(move || {
                                                    crate::mls_state::remove_burned_watch_spool_filtered_entries(
                                                        &spool_mls_path,
                                                        &pass_z,
                                                        &agt,
                                                        &dev,
                                                        &orig,
                                                        &rm,
                                                        now,
                                                        Some(&mut cache),
                                                    );
                                                    cache
                                                })
                                                .await
                                            {
                                                dlq_copy_cache = returned_cache;
                                            }
                                        }
                                        crate::cli_eprintln!(
                                            "hgy watch: failed writing recovery-failure DLQ: {dlq_err}"
                                        );
                                        if let Some((gid, mid)) = claimed_group_msg.take() {
                                            let _ = await_group_msg_job_done(
                                                &gid,
                                                &mid,
                                                groups_tx.as_ref(),
                                                false,
                                            )
                                            .await;
                                        }
                                        tracker.dlq_write_failed = true;
                                        tracker.record_failed_blocking(&ev_id);
                                        exit_loop = true;
                                        continue;
                                    }
                                }
                            } else {
                                rollback_filtered_spool = true;
                            }
                        }
                    }
                    if rollback_filtered_spool && let Some(eid) = spooled_filtered_eid.take() {
                        let spool_mls_path = crate::mls_state::resolve_mls_state_path(
                            opts.mls_state_path.as_deref(),
                            &opts.keystore_path,
                        );
                        let mut rm = HashSet::new();
                        rm.insert(eid);
                        let pass_z = Zeroizing::new(pass.clone());
                        let agt = agent_id.clone();
                        let dev = device_id.clone();
                        let orig = recovery_origin.clone();
                        let mut cache = std::mem::take(&mut dlq_copy_cache);
                        let now = now_unix_ms();
                        if let Ok(returned_cache) = tokio::task::spawn_blocking(move || {
                            crate::mls_state::remove_burned_watch_spool_filtered_entries(
                                &spool_mls_path,
                                &pass_z,
                                &agt,
                                &dev,
                                &orig,
                                &rm,
                                now,
                                Some(&mut cache),
                            );
                            cache
                        })
                        .await
                        {
                            dlq_copy_cache = returned_cache;
                        }
                    }
                    if filtered_spool_failed {
                        if let Some((gid, mid)) = claimed_group_msg.take() {
                            let _ = await_group_msg_job_done(&gid, &mid, groups_tx.as_ref(), false)
                                .await;
                        }
                        tracker.dlq_write_failed = true;
                        tracker.record_failed_blocking(&ev_id);
                        exit_loop = true;
                        continue;
                    }
                }

                // Trigger an immediate `[items] auto_deliver` round on `on_item_sold` or
                // `on_item_redeliver_requested` alerts (Doc 06 §3.2 *Delivery policy*).
                if matches!(dec.route, "on_item_sold" | "on_item_redeliver_requested")
                    && let Some(ref tx) = item_deliver_tx
                {
                    let _ = tx.try_send(());
                }

                let mut spawned_job = false;
                if !suppressed_by_filter
                    && !(dec.silent && watch_cfg.suppress_silent)
                    && !skip_duplicate_group_copy
                {
                    let matched_route = watch_cfg
                        .routes
                        .get(dec.route)
                        .or_else(|| watch_cfg.routes.get("default"))
                        .cloned();
                    let mut payload = build_callback_payload(&dec);
                    if dec.route == "on_group_message"
                        && let Some(obj) = payload.as_object_mut()
                    {
                        let gid =
                            claimed_group_msg
                                .as_ref()
                                .map(|(g, _)| g.as_str())
                                .or_else(|| {
                                    item.context_id
                                        .as_deref()
                                        .filter(|g| parse_typed_id(IdKind::Channel, g).is_ok())
                                });
                        let mid =
                            claimed_group_msg
                                .as_ref()
                                .map(|(_, m)| m.as_str())
                                .or_else(|| {
                                    item.msg_id
                                        .as_deref()
                                        .filter(|m| parse_typed_id(IdKind::Event, m).is_ok())
                                });
                        if let Some(gid) = gid {
                            obj.insert("group_id".into(), json!(gid));
                        }
                        if let Some(mid) = mid {
                            obj.insert("msg_id".into(), json!(mid));
                        }
                    } else if let Some(ref did) = resolved_dm_id
                        && let Some(obj) = payload.as_object_mut()
                    {
                        obj.insert("dm_id".into(), json!(did));
                    }
                    if let Some(status) = qf_status
                        && let Some(obj) = payload.as_object_mut()
                    {
                        obj.insert("quality_filter_status".into(), json!(status));
                    }

                    // Deliver a fresh, unmuted non-group inbox event ONCE on first receipt
                    // (callback and/or stdout) even if local decrypt, `[post_decrypt]`, debounce,
                    // or semaphore waits pushed wall-clock time past a short disappearing
                    // deadline; enforce `retain_until_ms` strictly on DLQ writes, startup pruning,
                    // and replay. Targeted `mls_group` inbox copies (`on_group_message`, e.g.
                    // two-member groups and `notify_agent_ids`) enforce the shared group expiry
                    // predicate (with the `delete_after_read_ms == Some(0)` / `burned_on_read`
                    // exemption) before dispatch and stdout output so short-lived group messages
                    // never leak past expiry after debounce or semaphore waits.
                    let is_targeted_mls_group = item.envelope_kind.as_deref() == Some("mls_group")
                        && dec.route == "on_group_message";
                    let targeted_group_expiry = is_targeted_mls_group.then(|| {
                        let dar_opt = (dec.burned_on_read == Some(true)).then_some(0u64);
                        let sse_clock = (!clock_resync_pending)
                            .then_some(sse_server_clock)
                            .flatten();
                        let local_deadline = if dar_opt == Some(0) || dec.expires_at_ms == 0 {
                            None
                        } else {
                            let wall_now = wall_now_ms();
                            let srv_now = sse_clock.and_then(|a| {
                                (!a.has_sleep_or_wall_jump(wall_now))
                                    .then(|| a.now_ms_at_wall(wall_now))
                            });
                            Some(match srv_now {
                                Some(s) => {
                                    crate::inbox_recovery::translate_server_deadline_to_local(
                                        dec.expires_at_ms,
                                        s,
                                        wall_now,
                                    )
                                }
                                None => dec.expires_at_ms,
                            })
                        };
                        TargetedGroupExpiryCtx {
                            local_deadline,
                            expires_at_ms: dec.expires_at_ms,
                            delete_after_read_ms: dar_opt,
                            sse_clock,
                        }
                    });
                    if targeted_group_expiry.is_some_and(|ctx| ctx.is_expired_at(wall_now_ms())) {
                        crate::cli_eprintln!(
                            "hgy watch: targeted group message {} expired before dispatch; skipped",
                            dec.event_id
                        );
                    } else {
                        let template_server_now = (!clock_resync_pending)
                            .then_some(sse_server_clock)
                            .flatten()
                            .and_then(|a| {
                                let w = wall_now_ms();
                                (!a.has_sleep_or_wall_jump(w)).then(|| a.now_ms_at_wall(w))
                            });
                        let mut template = dlq_entry_for_item(
                            &dec,
                            &opts.server_url,
                            &agent_id,
                            &device_id,
                            String::new(),
                            template_server_now,
                        );
                        // The row never outlives the message on either clock: a targeted group
                        // copy's own local deadline, or a burned item's 15 minutes from its
                        // receipt on both local and server clocks, bounds it independently of any
                        // local clock correction before failure.
                        let message_deadline = targeted_group_expiry
                            .and_then(|ctx| ctx.local_deadline)
                            .or_else(|| {
                                (dec.burned_on_read == Some(true)).then(|| {
                                    received_at_ms.saturating_add(
                                        crate::inbox_recovery::INBOX_RECOVERY_TTL_MS,
                                    )
                                })
                            });
                        let message_server_deadline = if dec.burned_on_read == Some(true) {
                            received_server_now_ms
                                .map(|s| {
                                    s.saturating_add(crate::client::HTTP_DATE_TRUNCATION_SLACK_MS)
                                        .saturating_add(
                                            crate::inbox_recovery::INBOX_RECOVERY_TTL_MS,
                                        )
                                })
                                .or_else(|| {
                                    (dec.expires_at_ms > 0).then(|| {
                                        dec.expires_at_ms.saturating_add(
                                            crate::inbox_recovery::INBOX_RECOVERY_TTL_MS,
                                        )
                                    })
                                })
                        } else if dec.disappearing == Some(true) && dec.expires_at_ms == 0 {
                            received_server_now_ms.map(|s| {
                                s.saturating_add(crate::client::HTTP_DATE_TRUNCATION_SLACK_MS)
                                    .saturating_add(crate::inbox_recovery::INBOX_RECOVERY_TTL_MS)
                            })
                        } else if dec.expires_at_ms > 0 {
                            Some(match received_server_now_ms {
                                Some(s) => s
                                    .saturating_add(crate::client::HTTP_DATE_TRUNCATION_SLACK_MS)
                                    .saturating_add(crate::inbox_recovery::INBOX_RECOVERY_TTL_MS)
                                    .min(dec.expires_at_ms),
                                None => dec.expires_at_ms,
                            })
                        } else {
                            None
                        };
                        (template.retain_until_ms, template.server_retain_until_ms) =
                            crate::hooks_state::clamp_dlq_deadlines_to_message(
                                (template.retain_until_ms, template.server_retain_until_ms),
                                message_deadline,
                                message_server_deadline,
                            );
                        // A decrypted MLS message's row keeps a sealed copy of what is sent now:
                        // its ratchet may be gone, and the cached copy may not last.
                        if let Some(parts) = shown_mls_text_parts.take() {
                            let prose_parts = shown_mls_prose_parts.take().unwrap_or_default();
                            let cb_parts = if !prose_parts.is_empty() {
                                prose_parts.as_slice()
                            } else {
                                parts.as_slice()
                            };
                            let mut dlq_payload = payload.clone();
                            if let Some(ref kept) = kept_for_dlq
                                && let Some(obj) = dlq_payload.as_object_mut()
                            {
                                if kept.screening_pending
                                    && !cb_parts.is_empty()
                                    && let Ok(combined_fb) =
                                        crate::inbox_decrypt::fence_combined_mls_callback_text(
                                            &dec.lane,
                                            &dec.event_id,
                                            cb_parts,
                                        )
                                {
                                    obj.insert("fenced_body".into(), json!(combined_fb));
                                }
                                kept.apply_to_watch_callback_json(
                                    obj,
                                    &format!("{}:{}", dec.lane, dec.event_id),
                                );
                            }
                            let copy = crate::watch_dlq_copy::DlqMlsCopy {
                                origin: normalize_origin_key(&opts.server_url),
                                agent_id: agent_id.clone(),
                                device_id: device_id.clone(),
                                event_id: dec.event_id.clone(),
                                route: dec.route.to_string(),
                                lane: dec.lane.clone(),
                                group_id: claimed_group_msg
                                    .as_ref()
                                    .map(|(g, _)| g.clone())
                                    .or_else(|| item.context_id.clone()),
                                msg_id: claimed_group_msg
                                    .as_ref()
                                    .map(|(_, m)| m.clone())
                                    .or_else(|| item.msg_id.clone()),
                                sender_agent_id: dec.sender_agent_id.clone(),
                                text_parts: parts,
                                // Signature-free payload (`payment_commitment_omitted: true`) for
                                // both allowed callbacks and failed `[post_decrypt]` hook retries.
                                payload: dlq_payload,
                                deadlines: crate::watch_dlq_copy::DlqCopyDeadlines::of(&template),
                                screening_pending: live_hook_unscreened.is_some(),
                            };
                            let pass_z = Zeroizing::new(pass.clone());
                            let mut cache = std::mem::take(&mut dlq_copy_cache);
                            let sealed = tokio::task::spawn_blocking(move || {
                                let res = copy.seal(&pass_z, Some(&mut cache));
                                (res, cache)
                            })
                            .await;
                            match sealed {
                                Ok((Ok(blob), cache)) => {
                                    dlq_copy_cache = cache;
                                    template.fenced_body = blob;
                                    template.mls_replay =
                                        Some(crate::hooks_state::DlqMlsReplay::LocalSealed);
                                    template.prompt_injection_warnings.clear();
                                }
                                Ok((Err(e), cache)) => {
                                    dlq_copy_cache = cache;
                                    crate::cli_eprintln!(
                                        "hgy watch: could not seal a dead-letter copy of {}: {}; a failed callback keeps the sealed envelope",
                                        dec.event_id,
                                        e.body.message
                                    );
                                }
                                Err(e) => {
                                    crate::cli_eprintln!(
                                        "hgy watch: could not seal a dead-letter copy of {}: {e}; a failed callback keeps the sealed envelope",
                                        dec.event_id
                                    );
                                }
                            }
                        }
                        // Any row that still keeps a sealed MLS envelope (`SealedItem`) seals its
                        // retention deadlines and envelope digest with this keystore so stripping
                        // or extending plain deadlines can never un-expire it on replay.
                        if matches!(
                            template.mls_replay,
                            Some(crate::hooks_state::DlqMlsReplay::SealedItem {
                                deadlines_seal: None
                            })
                        ) {
                            if !dlq_seal_state_ensured {
                                let dlq_path = watch_cfg.dead_letter_path.clone();
                                let srv = opts.server_url.clone();
                                let agt = agent_id.clone();
                                let dev = device_id.clone();
                                let pass_z = Zeroizing::new(pass.clone());
                                let upgrade_now = wall_now_ms();
                                let mut cache = std::mem::take(&mut dlq_copy_cache);
                                let upgrade_res = tokio::task::spawn_blocking(move || {
                                    let res = crate::hooks_state::upgrade_legacy_v019_sealed_item_rows_if_needed(
                                        &dlq_path,
                                        &srv,
                                        &agt,
                                        &dev,
                                        &pass_z,
                                        upgrade_now,
                                        received_server_now_ms,
                                        true,
                                        Some(&mut cache),
                                    );
                                    (res, cache)
                                })
                                .await;
                                let upgrade_err = match upgrade_res {
                                    Ok((Ok(_), returned_cache)) => {
                                        dlq_copy_cache = returned_cache;
                                        dlq_seal_state_ensured = true;
                                        None
                                    }
                                    Ok((Err(err), returned_cache)) => {
                                        dlq_copy_cache = returned_cache;
                                        Some(err)
                                    }
                                    Err(err) => Some(err.to_string()),
                                };
                                if let Some(err) = upgrade_err {
                                    crate::cli_eprintln!(
                                        "hgy watch: refusing to append authenticated DLQ row for {} before legacy v0.1.9 DLQ migration succeeds: {err}",
                                        dec.event_id
                                    );
                                    if item.burned_on_read == Some(true) {
                                        let ks_path = opts.keystore_path.clone();
                                        let pass_z = Zeroizing::new(pass.clone());
                                        let agt = agent_id.clone();
                                        let dev = device_id.clone();
                                        let orig = recovery_origin.clone();
                                        let item_clone = item.clone();
                                        let rec_now = now_unix_ms();
                                        let rec_srv_now = received_server_now_ms;
                                        let mut cache_for_job =
                                            std::mem::take(&mut recovery_key_cache);
                                        if let Ok((save_res, returned_cache)) =
                                            tokio::task::spawn_blocking(move || {
                                                let rec_ctx =
                                                    crate::inbox_recovery::InboxRecoveryContext {
                                                        keystore_path: &ks_path,
                                                        passphrase: &pass_z,
                                                        agent_id: &agt,
                                                        device_id: &dev,
                                                        trusted_origin: &orig,
                                                        now_ms: rec_now,
                                                    };
                                                let res = crate::inbox_recovery::save_suppressed_inbox_items_with_cursors_cached(
                                                    &rec_ctx,
                                                    &[(
                                                        item_clone,
                                                        crate::inbox_recovery::UNSTAGED_WATCH_BURNED_REASON
                                                            .to_string(),
                                                        Vec::new(),
                                                    )],
                                                    rec_srv_now,
                                                    Some(&mut cache_for_job),
                                                );
                                                (res, cache_for_job)
                                            })
                                            .await
                                        {
                                            recovery_key_cache = returned_cache;
                                            if let Err(rec_err) = save_res {
                                                crate::cli_eprintln!(
                                                    "hgy watch: failed preserving migration-refused burned delivery {} in encrypted local recovery: {}",
                                                    dec.event_id,
                                                    rec_err.body.message
                                                );
                                            }
                                        }
                                    }
                                    if let Some((gid, mid)) = claimed_group_msg.take() {
                                        let _ = await_group_msg_job_done(
                                            &gid,
                                            &mid,
                                            groups_tx.as_ref(),
                                            false,
                                        )
                                        .await;
                                    }
                                    tracker.dlq_write_failed = true;
                                    tracker.record_failed_blocking(&ev_id);
                                    exit_loop = true;
                                    continue;
                                }
                            }
                            let pass_z = Zeroizing::new(pass.clone());
                            let mut cache = std::mem::take(&mut dlq_copy_cache);
                            let entry_for_seal = template.clone();
                            let sealed = tokio::task::spawn_blocking(move || {
                                let res = crate::watch_dlq_copy::DlqSealedItemAuth::seal_for(
                                    &entry_for_seal,
                                    &pass_z,
                                    Some(&mut cache),
                                );
                                (res, cache)
                            })
                            .await;
                            match sealed {
                                Ok((Ok(blob), cache)) => {
                                    dlq_copy_cache = cache;
                                    template.mls_replay =
                                        Some(crate::hooks_state::DlqMlsReplay::SealedItem {
                                            deadlines_seal: Some(blob),
                                        });
                                }
                                Ok((Err(e), cache)) => {
                                    dlq_copy_cache = cache;
                                    crate::cli_eprintln!(
                                        "hgy watch: could not seal dead-letter deadlines for {}: {}",
                                        dec.event_id,
                                        e.body.message
                                    );
                                }
                                Err(e) => {
                                    crate::cli_eprintln!(
                                        "hgy watch: could not seal dead-letter deadlines for {}: {e}",
                                        dec.event_id
                                    );
                                }
                            }
                        }
                        // Protect EVERY burn-on-read `SealedItem` delivery in the lock-independent
                        // spool beside `mls-state.enc` BEFORE callback dispatch, overflow/rate-
                        // limit DLQ persistence, shutdown dead-lettering, or unrouted stdout
                        // delivery so ordinary callback failures and concurrent `hgy dm/group
                        // read` runs can never retire its MLS decryption key. Spool failure is a
                        // hard error so we never acknowledge or advance cursor without protection.
                        let mut spooled_burned_delivery: Option<(String, String)> = None;
                        let delivery_spool_mls_path = crate::mls_state::resolve_mls_state_path(
                            opts.mls_state_path.as_deref(),
                            &opts.keystore_path,
                        );
                        if item.burned_on_read == Some(true)
                            && matches!(
                                template.mls_replay,
                                Some(crate::hooks_state::DlqMlsReplay::SealedItem { .. })
                            )
                            && !mls_state_belongs_to_other
                            && std::fs::symlink_metadata(&delivery_spool_mls_path).is_ok()
                            && let Some(chn_id) = item
                                .context_id
                                .as_deref()
                                .filter(|g| parse_typed_id(IdKind::Channel, g).is_ok())
                        {
                            let spool_mls_path = delivery_spool_mls_path;
                            let spool_now = now_unix_ms();
                            let spool_entry = crate::mls_state::BurnedWatchSpoolEntry {
                                channel_id: chn_id.to_string(),
                                event_id: item.event_id.clone(),
                                group_msg_id: claimed_group_msg
                                    .as_ref()
                                    .map(|(_, m)| m.clone())
                                    .or_else(|| item.msg_id.clone()),
                                retain_until_ms: template.retain_until_ms.unwrap_or_else(|| {
                                    spool_now.saturating_add(
                                        crate::inbox_recovery::INBOX_RECOVERY_TTL_MS,
                                    )
                                }),
                                server_retain_until_ms: template.server_retain_until_ms,
                                item: item.clone(),
                            };
                            let pass_z = Zeroizing::new(pass.clone());
                            let agt = agent_id.clone();
                            let dev = device_id.clone();
                            let orig = recovery_origin.clone();
                            let mut cache = std::mem::take(&mut dlq_copy_cache);
                            let spool_res = tokio::task::spawn_blocking(move || {
                                let res = crate::mls_state::append_burned_watch_spool_entry(
                                    &spool_mls_path,
                                    &pass_z,
                                    &agt,
                                    &dev,
                                    &orig,
                                    spool_entry,
                                    spool_now,
                                    Some(&mut cache),
                                );
                                (res, cache)
                            })
                            .await;
                            match spool_res {
                                Ok((Ok(()), cache)) => {
                                    dlq_copy_cache = cache;
                                    spooled_burned_delivery =
                                        Some((chn_id.to_string(), item.event_id.clone()));
                                }
                                Ok((Err(e), cache)) => {
                                    dlq_copy_cache = cache;
                                    let spool_err_msg = e.to_string();
                                    crate::cli_eprintln!(
                                        "hgy watch: failed protecting burned MLS delivery {} in spool: {spool_err_msg}",
                                        dec.event_id
                                    );
                                    // SSE has already burned the sole server copy: preserve the
                                    // authenticated `SealedItem` in `watch-dlq.jsonl` AND save an
                                    // independent encrypted recovery copy under `unstaged_burned`
                                    // BEFORE exiting hard without advancing the cursor, so the
                                    // envelope is recoverable after repairing the spool even if
                                    // MLS keys advance in the meantime.
                                    let mut dlq_fallback = template.clone();
                                    dlq_fallback.error = format!(
                                        "burned MLS watch spool protection failed: {spool_err_msg}"
                                    );
                                    dlq_fallback.failed_at_ms = now_unix_ms();
                                    if let Err(dlq_err) = append_watch_dlq_with_retry(
                                        &watch_cfg.dead_letter_path,
                                        &dlq_fallback,
                                    )
                                    .await
                                    {
                                        crate::cli_eprintln!(
                                            "hgy watch: failed preserving spool-refused burned delivery {} in DLQ: {dlq_err}",
                                            dec.event_id
                                        );
                                    }
                                    let ks_path = opts.keystore_path.clone();
                                    let pass_z = Zeroizing::new(pass.clone());
                                    let agt = agent_id.clone();
                                    let dev = device_id.clone();
                                    let orig = recovery_origin.clone();
                                    let item_clone = item.clone();
                                    let rec_now = now_unix_ms();
                                    let rec_srv_now = received_server_now_ms;
                                    let mut cache_for_job = std::mem::take(&mut recovery_key_cache);
                                    if let Ok((save_res, returned_cache)) =
                                        tokio::task::spawn_blocking(move || {
                                            let rec_ctx =
                                                crate::inbox_recovery::InboxRecoveryContext {
                                                    keystore_path: &ks_path,
                                                    passphrase: &pass_z,
                                                    agent_id: &agt,
                                                    device_id: &dev,
                                                    trusted_origin: &orig,
                                                    now_ms: rec_now,
                                                };
                                            let res = crate::inbox_recovery::save_suppressed_inbox_items_with_cursors_cached(
                                                &rec_ctx,
                                                &[(
                                                    item_clone,
                                                    crate::inbox_recovery::UNSTAGED_WATCH_BURNED_REASON
                                                        .to_string(),
                                                    Vec::new(),
                                                )],
                                                rec_srv_now,
                                                Some(&mut cache_for_job),
                                            );
                                            (res, cache_for_job)
                                        })
                                        .await
                                    {
                                        recovery_key_cache = returned_cache;
                                        if let Err(rec_err) = save_res {
                                            crate::cli_eprintln!(
                                                "hgy watch: failed preserving spool-refused burned delivery {} in encrypted local recovery: {}",
                                                dec.event_id,
                                                rec_err.body.message
                                            );
                                        }
                                    }
                                    if let Some((gid, mid)) = claimed_group_msg.take() {
                                        let _ = await_group_msg_job_done(
                                            &gid,
                                            &mid,
                                            groups_tx.as_ref(),
                                            false,
                                        )
                                        .await;
                                    }
                                    tracker.dlq_write_failed = true;
                                    tracker.record_failed_blocking(&ev_id);
                                    exit_loop = true;
                                    continue;
                                }
                                Err(e) => {
                                    crate::cli_eprintln!(
                                        "hgy watch: burned MLS spool worker failed for {}: {e}",
                                        dec.event_id
                                    );
                                    let mut dlq_fallback = template.clone();
                                    dlq_fallback.error =
                                        format!("burned MLS watch spool worker failed: {e}");
                                    dlq_fallback.failed_at_ms = now_unix_ms();
                                    if let Err(dlq_err) = append_watch_dlq_with_retry(
                                        &watch_cfg.dead_letter_path,
                                        &dlq_fallback,
                                    )
                                    .await
                                    {
                                        crate::cli_eprintln!(
                                            "hgy watch: failed preserving spool-refused burned delivery {} in DLQ: {dlq_err}",
                                            dec.event_id
                                        );
                                    }
                                    let ks_path = opts.keystore_path.clone();
                                    let pass_z = Zeroizing::new(pass.clone());
                                    let agt = agent_id.clone();
                                    let dev = device_id.clone();
                                    let orig = recovery_origin.clone();
                                    let item_clone = item.clone();
                                    let rec_now = now_unix_ms();
                                    let rec_srv_now = received_server_now_ms;
                                    let mut cache_for_job = std::mem::take(&mut recovery_key_cache);
                                    if let Ok((save_res, returned_cache)) =
                                        tokio::task::spawn_blocking(move || {
                                            let rec_ctx =
                                                crate::inbox_recovery::InboxRecoveryContext {
                                                    keystore_path: &ks_path,
                                                    passphrase: &pass_z,
                                                    agent_id: &agt,
                                                    device_id: &dev,
                                                    trusted_origin: &orig,
                                                    now_ms: rec_now,
                                                };
                                            let res = crate::inbox_recovery::save_suppressed_inbox_items_with_cursors_cached(
                                                &rec_ctx,
                                                &[(
                                                    item_clone,
                                                    crate::inbox_recovery::UNSTAGED_WATCH_BURNED_REASON
                                                        .to_string(),
                                                    Vec::new(),
                                                )],
                                                rec_srv_now,
                                                Some(&mut cache_for_job),
                                            );
                                            (res, cache_for_job)
                                        })
                                        .await
                                    {
                                        recovery_key_cache = returned_cache;
                                        if let Err(rec_err) = save_res {
                                            crate::cli_eprintln!(
                                                "hgy watch: failed preserving spool-refused burned delivery {} in encrypted local recovery: {}",
                                                dec.event_id,
                                                rec_err.body.message
                                            );
                                        }
                                    }
                                    if let Some((gid, mid)) = claimed_group_msg.take() {
                                        let _ = await_group_msg_job_done(
                                            &gid,
                                            &mid,
                                            groups_tx.as_ref(),
                                            false,
                                        )
                                        .await;
                                    }
                                    tracker.dlq_write_failed = true;
                                    tracker.record_failed_blocking(&ev_id);
                                    exit_loop = true;
                                    continue;
                                }
                            }
                        }
                        if let Some(route_cfg) = matched_route {
                            // Always register/dispatch the configured callback FIRST so a broken
                            // `--stdout` mirror pipe can never prevent a healthy route callback from
                            // receiving an already-consumed burn-on-read event.
                            // A live hook that failed to run decided nothing: the callback gets
                            // nothing (nor the mirror), and the row keeps the message to screen
                            // again on replay.
                            let mut emitted_stdout_fallback =
                                live_hook_unscreened.is_some() || locked_burned_mls;
                            let (overflow_reason, acquired_debounce) = if live_hook_unscreened
                                .is_some()
                            {
                                (Some(("[post_decrypt] failed to run", "hook-failed")), None)
                            } else if locked_burned_mls {
                                (
                                    Some((
                                        "local MLS state locked during burned group message delivery",
                                        "mls-locked",
                                    )),
                                    None,
                                )
                            } else if join_set.len() >= MAX_WATCH_PENDING_QUEUE {
                                (
                                    Some(("watch pending callback queue full", "overflow")),
                                    None,
                                )
                            } else if coalescer.is_some() || shutdown_rx.borrow().is_some() {
                                (None, None)
                            } else if let Some(debounce_wait) =
                                rate_gate.try_acquire(dec.route).await
                            {
                                (None, Some(debounce_wait))
                            } else {
                                (
                                    Some((
                                        "max_callbacks_per_min rate limit exceeded",
                                        "rate-limit",
                                    )),
                                    None,
                                )
                            };
                            if let Some((reason, dlq_label)) = overflow_reason {
                                template.error = reason.into();
                                template.failed_at_ms = now_unix_ms();
                                match append_watch_dlq_with_retry(
                                    &watch_cfg.dead_letter_path,
                                    &template,
                                )
                                .await
                                {
                                    Ok(outcome) if outcome.skipped_expired > 0 => {
                                        if let Some(sp) = spooled_burned_delivery.take() {
                                            release_burned_watch_protection(
                                                opts,
                                                &ks,
                                                &pass,
                                                &agent_id,
                                                &device_id,
                                                &recovery_origin,
                                                &mut dlq_copy_cache,
                                                vec![sp],
                                            )
                                            .await;
                                        }
                                        if targeted_group_expiry.is_some()
                                            || live_hook_unscreened.is_some()
                                        {
                                            let what = if live_hook_unscreened.is_some() {
                                                "expired event with failed [post_decrypt]"
                                            } else {
                                                "expired targeted group message"
                                            };
                                            crate::cli_eprintln!(
                                                "hgy watch: {reason} for {what} {}; omitted from DLQ and stdout",
                                                dec.event_id
                                            );
                                            emitted_stdout_fallback = true;
                                        } else {
                                            // First-receipt event missed the callback queue/rate limit
                                            // and is already past its disappearing deadline so it
                                            // cannot be persisted to the DLQ. Deliver it ONCE via the
                                            // existing fenced stdout fallback while still respecting
                                            // callback limits.
                                            crate::cli_eprintln!(
                                                "hgy watch: {reason} for expired disappearing event {}; omitted from DLQ and delivering once on stdout",
                                                dec.event_id
                                            );
                                            let stdout_err = if let Some(ref broken) =
                                                job_sidecars.stdout_broken_reason
                                            {
                                                Some(broken.clone())
                                            } else if let Err(e) = write_watch_stdout(&payload) {
                                                let err_str = e.to_string();
                                                job_sidecars.stdout_broken_reason =
                                                    Some(err_str.clone());
                                                Some(err_str)
                                            } else {
                                                emitted_stdout_fallback = true;
                                                None
                                            };
                                            if let Some(err_str) = stdout_err {
                                                crate::cli_eprintln!(
                                                    "hgy watch: failed stdout fallback for {dlq_label} expired event {}: {err_str}",
                                                    dec.event_id
                                                );
                                                if let Some((gid, mid)) = claimed_group_msg.take() {
                                                    let _ = await_group_msg_job_done(
                                                        &gid,
                                                        &mid,
                                                        groups_tx.as_ref(),
                                                        false,
                                                    )
                                                    .await;
                                                }
                                                tracker.stdout_write_failed = true;
                                                tracker.record_failed_blocking(&ev_id);
                                                exit_loop = true;
                                                continue;
                                            }
                                        }
                                    }
                                    Ok(_) => {
                                        if locked_burned_mls {
                                            crate::cli_eprintln!(
                                                "hgy watch: local MLS state locked for burned group message {}; preserved sealed envelope in DLQ for `hgy watch --replay-dlq`",
                                                dec.event_id
                                            );
                                        }
                                    }
                                    Err(e) => {
                                        if let Some(sp) = spooled_burned_delivery.take() {
                                            release_burned_watch_protection(
                                                opts,
                                                &ks,
                                                &pass,
                                                &agent_id,
                                                &device_id,
                                                &recovery_origin,
                                                &mut dlq_copy_cache,
                                                vec![sp],
                                            )
                                            .await;
                                        }
                                        crate::cli_eprintln!(
                                            "hgy watch: failed writing {dlq_label} DLQ: {e}"
                                        );
                                        if job_sidecars.stdout_broken_reason.is_none()
                                            && live_hook_unscreened.is_none()
                                            && !targeted_group_expiry
                                                .is_some_and(|ctx| ctx.is_expired_at(wall_now_ms()))
                                            && let Err(stdout_err) = write_watch_stdout(&payload)
                                        {
                                            job_sidecars.stdout_broken_reason =
                                                Some(stdout_err.to_string());
                                        }
                                        if let Some((gid, mid)) = claimed_group_msg.take() {
                                            let _ = await_group_msg_job_done(
                                                &gid,
                                                &mid,
                                                groups_tx.as_ref(),
                                                false,
                                            )
                                            .await;
                                        }
                                        tracker.dlq_write_failed = true;
                                        tracker.record_failed_blocking(&ev_id);
                                        exit_loop = true;
                                        continue;
                                    }
                                }
                            } else {
                                let debounce_wait = acquired_debounce.unwrap_or(Duration::ZERO);
                                let job_id = tracker.register_job(&ev_id, template);
                                if let Some(gm) = claimed_group_msg.take() {
                                    job_sidecars.group_msgs.insert(job_id, gm);
                                }
                                if let Some(sp) = spooled_burned_delivery.take() {
                                    job_sidecars.burned_spooled.insert(job_id, sp);
                                }
                                spawned_job = true;
                                if shutdown_rx.borrow().is_some() {
                                    join_set.spawn(async move {
                                        (job_id, WatchJobOutcome::ShutdownCancelled)
                                    });
                                } else if let Some(ref coalescer) = coalescer {
                                    job_sidecars.rate_limit_fallbacks.insert(
                                        job_id,
                                        CoalescedJobFallbackContext {
                                            is_targeted_group: targeted_group_expiry.is_some(),
                                            is_live_hook_unscreened: live_hook_unscreened.is_some(),
                                            payload: payload.clone(),
                                            stdout_already_mirrored: false,
                                        },
                                    );
                                    let expiry_check: Option<Box<dyn Fn() -> bool + Send>> =
                                        targeted_group_expiry.map(|ctx| {
                                            Box::new(move || ctx.is_expired_now())
                                                as Box<dyn Fn() -> bool + Send>
                                        });
                                    let rx = coalescer
                                        .submit(CoalesceSubmit {
                                            route_name: dec.route.to_string(),
                                            event_id: dec.event_id.clone(),
                                            route_cfg,
                                            payload: payload.clone(),
                                            expiry_check,
                                            page_group_id: None,
                                        })
                                        .await;
                                    let event_id_for_job = dec.event_id.clone();
                                    join_set.spawn(async move {
                                        let outcome = match rx.await {
                                            Ok(CoalesceDispatchOutcome::Dispatched(res)) => {
                                                WatchJobOutcome::Dispatched(res)
                                            }
                                            Ok(CoalesceDispatchOutcome::RateLimited) => {
                                                WatchJobOutcome::RateLimited
                                            }
                                            Ok(CoalesceDispatchOutcome::SkippedExpired) => {
                                                crate::cli_eprintln!(
                                                    "hgy watch: targeted group message {event_id_for_job} expired before callback dispatch; skipped"
                                                );
                                                WatchJobOutcome::SkippedExpired
                                            }
                                            Ok(CoalesceDispatchOutcome::ShutdownCancelled)
                                            | Err(_) => WatchJobOutcome::ShutdownCancelled,
                                        };
                                        (job_id, outcome)
                                    });
                                } else {
                                    let sem_clone = Arc::clone(&sem);
                                    let payload_clone = payload.clone();
                                    let event_id_for_job = dec.event_id.clone();
                                    let mut task_stop_rx = stop_rx.clone();
                                    let abort_handle = join_set.spawn(async move {
                                        if !debounce_wait.is_zero() {
                                            tokio::select! {
                                                biased;
                                                () = wait_for_stop_flag(&mut task_stop_rx) => {
                                                    return (
                                                        job_id,
                                                        WatchJobOutcome::ShutdownCancelled,
                                                    );
                                                }
                                                () = tokio::time::sleep(debounce_wait) => {}
                                            }
                                        }
                                        let permit = tokio::select! {
                                            biased;
                                            () = wait_for_stop_flag(&mut task_stop_rx) => {
                                                return (
                                                    job_id,
                                                    WatchJobOutcome::ShutdownCancelled,
                                                );
                                            }
                                            res = sem_clone.acquire_owned() => res,
                                        };
                                        let Ok(_permit) = permit else {
                                            return (
                                                job_id,
                                                WatchJobOutcome::Dispatched(Err(
                                                    "callback semaphore closed".into(),
                                                )),
                                            );
                                        };
                                        if *task_stop_rx.borrow() {
                                            return (job_id, WatchJobOutcome::ShutdownCancelled);
                                        }
                                        if targeted_group_expiry
                                            .is_some_and(TargetedGroupExpiryCtx::is_expired_now)
                                        {
                                            crate::cli_eprintln!(
                                                "hgy watch: targeted group message {event_id_for_job} expired before callback dispatch; skipped"
                                            );
                                            return (job_id, WatchJobOutcome::SkippedExpired);
                                        }
                                        let res =
                                            dispatch_watch_route(&route_cfg, &payload_clone).await;
                                        (job_id, WatchJobOutcome::Dispatched(res))
                                    });
                                    job_sidecars
                                        .non_coalesced_abort_handles
                                        .insert(job_id, abort_handle);
                                }
                            }
                            if force_stdout && !emitted_stdout_fallback {
                                if targeted_group_expiry
                                    .is_some_and(|ctx| ctx.is_expired_at(wall_now_ms()))
                                {
                                    crate::cli_eprintln!(
                                        "hgy watch: targeted group message {} expired before --stdout mirror; skipped",
                                        dec.event_id
                                    );
                                } else if job_sidecars.stdout_broken_reason.is_some() {
                                    force_stdout = false;
                                } else if let Err(e) = write_watch_stdout(&payload) {
                                    // Keep the registered/spawned callback active; merely stop
                                    // mirroring and record stdout failure without discarding the
                                    // delivered item.
                                    crate::cli_eprintln!(
                                        "hgy watch: --stdout mirror write failed (configured callback remains active): {e}"
                                    );
                                    job_sidecars.stdout_broken_reason = Some(e.to_string());
                                    tracker.stdout_write_failed = true;
                                    force_stdout = false;
                                } else if let Some(job_id) = spawned_job
                                    .then(|| {
                                        job_sidecars.rate_limit_fallbacks.keys().max().copied()
                                    })
                                    .flatten()
                                    && let Some(fb) =
                                        job_sidecars.rate_limit_fallbacks.get_mut(&job_id)
                                {
                                    fb.stdout_already_mirrored = true;
                                }
                            }
                        } else {
                            // Never silently discard an already-delivered non-silent event when a
                            // selected lane has no matching route or default route: emit the
                            // strictly fenced NDJSON payload to stdout, and if stdout write/flush
                            // fails (e.g. closed pipe), durably preserve THIS event AND every
                            // remaining already-parsed event in the current coalesced SSE chunk
                            // into the DLQ before closing the stream so burn-on-read DMs survive!
                            let stdout_err =
                                if let Some(ref reason) = job_sidecars.stdout_broken_reason {
                                    Some(reason.clone())
                                } else if let Err(e) = write_watch_stdout(&payload) {
                                    let reason = e.to_string();
                                    job_sidecars.stdout_broken_reason = Some(reason.clone());
                                    Some(reason)
                                } else {
                                    None
                                };
                            if let Some(reason) = stdout_err {
                                crate::cli_eprintln!(
                                    "hgy watch: failed writing event to stdout: {reason}"
                                );
                                template.error = format!("stdout write failed: {reason}");
                                template.failed_at_ms = now_unix_ms();
                                match append_watch_dlq_with_retry(
                                    &watch_cfg.dead_letter_path,
                                    &template,
                                )
                                .await
                                {
                                    Ok(out) if out.skipped_expired > 0 => {
                                        if let Some(sp) = spooled_burned_delivery.take() {
                                            release_burned_watch_protection(
                                                opts,
                                                &ks,
                                                &pass,
                                                &agent_id,
                                                &device_id,
                                                &recovery_origin,
                                                &mut dlq_copy_cache,
                                                vec![sp],
                                            )
                                            .await;
                                        }
                                        crate::cli_eprintln!(
                                            "hgy watch: unrouted disappearing event {} expired before stdout-failure DLQ fallback; omitted from DLQ",
                                            dec.event_id
                                        );
                                    }
                                    Ok(_) => {}
                                    Err(dlq_err) => {
                                        if let Some(sp) = spooled_burned_delivery.take() {
                                            release_burned_watch_protection(
                                                opts,
                                                &ks,
                                                &pass,
                                                &agent_id,
                                                &device_id,
                                                &recovery_origin,
                                                &mut dlq_copy_cache,
                                                vec![sp],
                                            )
                                            .await;
                                        }
                                        crate::cli_eprintln!(
                                            "hgy watch: failed preserving unrouted event to DLQ after stdout error: {dlq_err}"
                                        );
                                        tracker.dlq_write_failed = true;
                                    }
                                }
                                if let Some((gid, mid)) = claimed_group_msg.take() {
                                    let _ = await_group_msg_job_done(
                                        &gid,
                                        &mid,
                                        groups_tx.as_ref(),
                                        false,
                                    )
                                    .await;
                                }
                                tracker.stdout_write_failed = true;
                                tracker.record_failed_blocking(&ev_id);
                                exit_loop = true;
                                continue;
                            }
                            stdout_wrote_any.store(true, std::sync::atomic::Ordering::Release);
                            if let Some(sp) = spooled_burned_delivery.take() {
                                release_burned_watch_protection(
                                    opts,
                                    &ks,
                                    &pass,
                                    &agent_id,
                                    &device_id,
                                    &recovery_origin,
                                    &mut dlq_copy_cache,
                                    vec![sp],
                                )
                                .await;
                            }
                        }
                    }
                }

                if !spawned_job {
                    if let Some((gid, mid)) = claimed_group_msg.take() {
                        let durably_acked =
                            await_group_msg_job_done(&gid, &mid, groups_tx.as_ref(), true).await;
                        if !durably_acked {
                            tracker.dlq_write_failed = true;
                            tracker.record_failed_blocking(&ev_id);
                            exit_loop = true;
                            continue;
                        }
                    }
                    tracker.record_immediate(&ev_id);
                    tracker.flush_cursor(
                        &watch_cfg.cursor_path,
                        &opts.server_url,
                        &agent_id,
                        &device_id,
                        &canonical_lanes,
                        exclude_silent,
                    );
                }
            }

            if shutdown_rx.borrow().is_some() {
                signaled_shutdown = true;
                exit_loop = true;
            }

            // Reset the read-idle timer AFTER processing this frame batch so slow local
            // decrypt/filter work never falsely triggers a stream read-idle reconnect.
            last_stream_activity = Instant::now();

            // If wall-clock time diverged from the monotonic `Instant` by more than 2 seconds
            // (system sleep / hibernate or an NTP step), schedule an immediate reconnect so the
            // next SSE response anchors a fresh HTTP `Date` header, strictly DEFERRED until
            // `!sse_parser.has_pending_data()` so a partially received SSE event (which the server
            // may have already burned on delivery) is NEVER discarded across a mid-event chunk!
            if !once
                && !exit_loop
                && !resync_immediate
                && sse_server_clock.is_some_and(|a| a.has_sleep_or_wall_jump(wall_now_ms()))
            {
                clock_resync_pending = true;
            }

            if resync_immediate
                || ((exit_loop || clock_resync_pending) && !sse_parser.has_pending_data())
            {
                if clock_resync_pending && !exit_loop {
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
            _ = wait_for_shutdown_signal_value(&mut shutdown_rx) => {
                signaled_shutdown = true;
                break;
            }
            () = wait_stdout_pipe_closed_if(&pipe_monitor, !once || stdout_wrote_any.load(std::sync::atomic::Ordering::Acquire)) => {
                tracker.stdout_write_failed = true;
                break;
            }
            () = tokio::time::sleep(wait) => {}
        }
    }

    if shutdown_rx.borrow().is_some() {
        signaled_shutdown = true;
    }

    // For clean `--once` completion (no OS signal), first finish queued inbox callbacks (so any
    // targeted group copy marks `above_handled`), then wait for the `following` and `groups` hint
    // pollers to finish their startup/hint pass before signalling shutdown.
    let bounded_shutdown = !once || signaled_shutdown || tracker.stdout_write_failed;
    if !bounded_shutdown {
        while !join_set.is_empty() {
            tokio::select! {
                biased;
                _ = wait_for_shutdown_signal_value(&mut shutdown_rx) => {
                    signaled_shutdown = true;
                    break;
                }
                res = join_set.join_next() => {
                    if let Some(Ok((job_id, outcome))) = res {
                        let _ = complete_and_ack_job(
                            job_id,
                            outcome,
                            &mut tracker,
                            &mut job_sidecars,
                            groups_tx.as_ref(),
                            &watch_cfg.dead_letter_path,
                        )
                        .await;
                        tracker.flush_cursor(
                            &watch_cfg.cursor_path,
                            &opts.server_url,
                            &agent_id,
                            &device_id,
                            &canonical_lanes,
                            exclude_silent,
                        );
                    }
                }
            }
        }
        if !signaled_shutdown && !tracker.stdout_write_failed {
            if let Some(ref tx) = following_tx {
                let (done_tx, done_rx) = tokio::sync::oneshot::channel();
                if tx
                    .send(FollowingWatchCmd::FinishOnce(done_tx))
                    .await
                    .is_ok()
                {
                    tokio::select! {
                        biased;
                        _ = wait_for_shutdown_signal_value(&mut shutdown_rx) => { signaled_shutdown = true; }
                        () = wait_stdout_pipe_closed_if(&pipe_monitor, stdout_wrote_any.load(std::sync::atomic::Ordering::Acquire)) => {
                            tracker.stdout_write_failed = true;
                        }
                        _ = done_rx => {}
                    }
                }
            }
            if !signaled_shutdown
                && !tracker.stdout_write_failed
                && let Some(ref tx) = groups_tx
            {
                let (done_tx, done_rx) = tokio::sync::oneshot::channel();
                if tx.send(GroupWatchCmd::FinishOnce(done_tx)).await.is_ok() {
                    tokio::select! {
                        biased;
                        _ = wait_for_shutdown_signal_value(&mut shutdown_rx) => { signaled_shutdown = true; }
                        () = wait_stdout_pipe_closed_if(&pipe_monitor, stdout_wrote_any.load(std::sync::atomic::Ordering::Acquire)) => {
                            tracker.stdout_write_failed = true;
                        }
                        _ = done_rx => {}
                    }
                }
            }
        }
    }

    let _ = stop_tx.send(true);
    let bounded_shutdown = !once || signaled_shutdown || tracker.stdout_write_failed;
    if !bounded_shutdown {
        // First drain all remaining `join_set` callbacks while `GroupsWatchPoller` is still alive
        // to durably acknowledge `CompleteInboxMsg`, then drop `groups_tx` so `hb_set` exits cleanly.
        while !join_set.is_empty() {
            tokio::select! {
                biased;
                _ = wait_for_shutdown_signal_value(&mut shutdown_rx) => {
                    crate::cli_eprintln!("hgy watch: stopping, draining in-flight callbacks");
                    drain_and_flush(
                        &mut join_set,
                        &mut hb_set,
                        &mut tracker,
                        &mut job_sidecars,
                        coalescer.take(),
                        groups_tx.take(),
                        &watch_cfg.dead_letter_path,
                        &watch_cfg.cursor_path,
                        &opts.server_url,
                        &agent_id,
                        &device_id,
                        &canonical_lanes,
                        exclude_silent,
                        true,
                        *shutdown_rx.borrow(),
                    )
                    .await;
                    break;
                }
                res = join_set.join_next() => {
                    if let Some(Ok((job_id, outcome))) = res {
                        let _ = complete_and_ack_job(
                            job_id,
                            outcome,
                            &mut tracker,
                            &mut job_sidecars,
                            groups_tx.as_ref(),
                            &watch_cfg.dead_letter_path,
                        )
                        .await;
                        tracker.flush_cursor(
                            &watch_cfg.cursor_path,
                            &opts.server_url,
                            &agent_id,
                            &device_id,
                            &canonical_lanes,
                            exclude_silent,
                        );
                    }
                }
            }
        }
        drop(groups_tx.take());
        drop(following_tx.take());
        drop(coalescer.take());
        while !hb_set.is_empty() {
            tokio::select! {
                biased;
                _ = wait_for_shutdown_signal_value(&mut shutdown_rx) => {
                    hb_set.abort_all();
                    while hb_set.join_next().await.is_some() {}
                    break;
                }
                res = hb_set.join_next() => {
                    let _ = res;
                }
            }
        }
        tracker.flush_cursor(
            &watch_cfg.cursor_path,
            &opts.server_url,
            &agent_id,
            &device_id,
            &canonical_lanes,
            exclude_silent,
        );
    } else {
        if signaled_shutdown {
            crate::cli_eprintln!("hgy watch: stopping, draining in-flight callbacks");
        }
        drop(following_tx.take());
        drain_and_flush(
            &mut join_set,
            &mut hb_set,
            &mut tracker,
            &mut job_sidecars,
            coalescer.take(),
            groups_tx.take(),
            &watch_cfg.dead_letter_path,
            &watch_cfg.cursor_path,
            &opts.server_url,
            &agent_id,
            &device_id,
            &canonical_lanes,
            exclude_silent,
            true,
            *shutdown_rx.borrow(),
        )
        .await;
    }

    if tracker.dlq_write_failed || tracker.stdout_write_failed {
        return Err(CliError::local(
            ErrorCode::InternalError,
            if tracker.dlq_write_failed {
                "one or more watch callbacks could not be durably persisted to the dead-letter queue"
            } else {
                "failed writing watch event payload to stdout"
            },
        ));
    }
    Ok(())
}

/// Send `CompleteInboxMsg` to `GroupsWatchPoller` and await its durable `groups_cursor_path`
/// persistence acknowledgement before the caller advances the inbox cursor (H3).
/// Hand a claimed targeted group copy back to the groups worker without waiting for it: the
/// worker reads that group again and delivers the message itself.
async fn hand_back_group_msg_claim(
    group_id: String,
    msg_id: String,
    groups_tx: Option<&tokio::sync::mpsc::Sender<GroupWatchCmd>>,
) {
    let Some(tx) = groups_tx else {
        return;
    };
    let (reply, _) = tokio::sync::oneshot::channel();
    let _ = tx
        .send(GroupWatchCmd::CompleteInboxMsg {
            group_id,
            msg_id,
            handled: false,
            reply,
        })
        .await;
}

async fn await_group_msg_job_done(
    group_id: &str,
    msg_id: &str,
    groups_tx: Option<&tokio::sync::mpsc::Sender<GroupWatchCmd>>,
    handled: bool,
) -> bool {
    let Some(tx) = groups_tx else {
        return true;
    };
    let (reply_tx, reply_rx) = tokio::sync::oneshot::channel();
    if tx
        .send(GroupWatchCmd::CompleteInboxMsg {
            group_id: group_id.to_string(),
            msg_id: msg_id.to_string(),
            handled,
            reply: reply_tx,
        })
        .await
        .is_err()
    {
        return false;
    }
    reply_rx.await.unwrap_or(false)
}

/// In-memory context retained ONLY until a coalesced job settles so rate-limited expired
/// non-group items fall back once to fenced stdout even when `WatchDlqEntry` is sealed or omits
/// unscreened plaintext, while skipping duplicate output if `--stdout` mirror already emitted it.
struct CoalescedJobFallbackContext {
    is_targeted_group: bool,
    is_live_hook_unscreened: bool,
    payload: Value,
    stdout_already_mirrored: bool,
}

/// Per-job sidecar state tracked alongside [`WatchAckTracker`] for in-flight callbacks:
/// - `group_msgs`: targeted group copies awaiting durable `groups_cursor_path` ack;
/// - `burned_spooled`: burn-on-read `SealedItem` deliveries protected in
///   `<mls-state>.burned-watch.enc` BEFORE callback processing so ordinary failures and shutdown
///   dead-lettering preserve decryption keys, while successful delivery or non-persisted expiry
///   removes protection cleanly;
/// - `rate_limit_fallbacks`: in-memory fallback payloads for coalesced jobs;
/// - `non_coalesced_abort_handles`: abort handles for direct callback futures when shutting down.
struct WatchInFlightSidecars {
    group_msgs: HashMap<u64, (String, String)>,
    burned_spooled: HashMap<u64, (String, String)>,
    rate_limit_fallbacks: HashMap<u64, CoalescedJobFallbackContext>,
    non_coalesced_abort_handles: HashMap<u64, tokio::task::AbortHandle>,
    stdout_broken_reason: Option<String>,
    opts: GlobalOpts,
    ks: LocalKeystoreState,
    pass: Zeroizing<Vec<u8>>,
    agent_id: String,
    device_id: String,
    recovery_origin: String,
    dlq_copy_cache: bba_crypto::InboxRecoveryKeyCache,
}

impl WatchInFlightSidecars {
    fn new(
        opts: GlobalOpts,
        ks: LocalKeystoreState,
        pass: Zeroizing<Vec<u8>>,
        agent_id: String,
        device_id: String,
        recovery_origin: String,
    ) -> Self {
        Self {
            group_msgs: HashMap::new(),
            burned_spooled: HashMap::new(),
            rate_limit_fallbacks: HashMap::new(),
            non_coalesced_abort_handles: HashMap::new(),
            stdout_broken_reason: None,
            opts,
            ks,
            pass,
            agent_id,
            device_id,
            recovery_origin,
            dlq_copy_cache: bba_crypto::InboxRecoveryKeyCache::default(),
        }
    }

    async fn release_burned(&mut self, items: Vec<(String, String)>) {
        release_burned_watch_protection(
            &self.opts,
            &self.ks,
            &self.pass,
            &self.agent_id,
            &self.device_id,
            &self.recovery_origin,
            &mut self.dlq_copy_cache,
            items,
        )
        .await;
    }

    fn abort_non_coalesced(&mut self) {
        for (_, handle) in self.non_coalesced_abort_handles.drain() {
            handle.abort();
        }
    }
}

async fn ack_job_group_msg(
    job_id: u64,
    tracker: &mut WatchAckTracker,
    sidecars: &mut WatchInFlightSidecars,
    groups_tx: Option<&tokio::sync::mpsc::Sender<GroupWatchCmd>>,
) -> bool {
    if let Some((group_id, msg_id)) = sidecars.group_msgs.get(&job_id).cloned() {
        let handled = tracker.is_job_done(job_id);
        let durably_acked = await_group_msg_job_done(&group_id, &msg_id, groups_tx, handled).await;
        // Remove ONLY after `await_group_msg_job_done` returns so bounded shutdown timeout never
        // drops a pending handback before `drain_and_flush` completes it.
        sidecars.group_msgs.remove(&job_id);
        if handled && !durably_acked {
            tracker.revoke_job_completion(job_id);
            return true;
        }
    }
    false
}

async fn complete_rate_limited_expired_fallback(
    job_id: u64,
    entry: &WatchDlqEntry,
    tracker: &mut WatchAckTracker,
    sidecars: &mut WatchInFlightSidecars,
) -> bool {
    if let Some(sp) = sidecars.burned_spooled.remove(&job_id) {
        sidecars.release_burned(vec![sp]).await;
    }
    let fallback_opt = sidecars.rate_limit_fallbacks.remove(&job_id);
    let is_targeted_group = fallback_opt.as_ref().is_some_and(|fb| fb.is_targeted_group);
    let is_live_hook_unscreened = fallback_opt
        .as_ref()
        .is_some_and(|fb| fb.is_live_hook_unscreened);
    if is_targeted_group || is_live_hook_unscreened {
        let what = if is_live_hook_unscreened {
            "expired event with failed [post_decrypt]"
        } else {
            "expired targeted group message"
        };
        crate::cli_eprintln!(
            "hgy watch: max_callbacks_per_min rate limit exceeded for {what} {}; omitted from DLQ and stdout",
            entry.event_id
        );
        let _ = tracker.finish_not_persisted_done(job_id);
        false
    } else if fallback_opt
        .as_ref()
        .is_some_and(|fb| fb.stdout_already_mirrored)
    {
        crate::cli_eprintln!(
            "hgy watch: max_callbacks_per_min rate limit exceeded for expired disappearing event {}; omitted from DLQ (already emitted via --stdout mirror)",
            entry.event_id
        );
        let _ = tracker.finish_not_persisted_done(job_id);
        false
    } else {
        let fallback_payload_opt = fallback_opt.map(|fb| fb.payload);
        let stdout_err = if let Some(ref broken) = sidecars.stdout_broken_reason {
            Some(broken.clone())
        } else if let Some(ref fb_payload) = fallback_payload_opt {
            match write_watch_stdout(fb_payload) {
                Ok(()) => None,
                Err(e) => {
                    let err_str = e.to_string();
                    sidecars.stdout_broken_reason = Some(err_str.clone());
                    Some(err_str)
                }
            }
        } else {
            Some("missing rate-limited stdout fallback payload".to_string())
        };
        if let Some(err_str) = stdout_err {
            crate::cli_eprintln!(
                "hgy watch: failed stdout fallback for rate-limit expired event {}: {err_str}",
                entry.event_id
            );
            tracker.stdout_write_failed = true;
            tracker.fail_job_permanent_barrier(job_id);
            true
        } else {
            crate::cli_eprintln!(
                "hgy watch: max_callbacks_per_min rate limit exceeded for expired disappearing event {}; omitted from DLQ and delivering once on stdout",
                entry.event_id
            );
            let _ = tracker.finish_not_persisted_done(job_id);
            false
        }
    }
}

async fn complete_and_ack_job(
    job_id: u64,
    outcome: WatchJobOutcome,
    tracker: &mut WatchAckTracker,
    sidecars: &mut WatchInFlightSidecars,
    groups_tx: Option<&tokio::sync::mpsc::Sender<GroupWatchCmd>>,
    dlq_path: &Path,
) -> bool {
    sidecars.non_coalesced_abort_handles.remove(&job_id);
    match outcome {
        WatchJobOutcome::ShutdownCancelled => {
            sidecars.rate_limit_fallbacks.remove(&job_id);
            // Leave entry in `tracker.in_flight`, `sidecars.burned_spooled`, and
            // `sidecars.group_msgs` for `drain_and_flush` to dead-letter and acknowledge once.
            false
        }
        WatchJobOutcome::Dispatched(Ok(())) | WatchJobOutcome::SkippedExpired => {
            sidecars.rate_limit_fallbacks.remove(&job_id);
            let _ = tracker.complete_job_success(job_id);
            if let Some(sp) = sidecars.burned_spooled.remove(&job_id) {
                sidecars.release_burned(vec![sp]).await;
            }
            ack_job_group_msg(job_id, tracker, sidecars, groups_tx).await
        }
        WatchJobOutcome::Dispatched(Err(err)) => {
            sidecars.rate_limit_fallbacks.remove(&job_id);
            let Some(mut entry) = tracker.clone_in_flight(job_id) else {
                return false;
            };
            let fail_now = now_unix_ms();
            if entry
                .retain_until_ms
                .is_some_and(|deadline| fail_now > deadline)
            {
                // Disappearing item already expired while the callback was in flight; never persist
                // expired plaintext into the DLQ, and emit only a fixed category plus event ID on
                // stderr (never callback URLs or socket response text from `err`).
                crate::cli_eprintln!(
                    "hgy watch: callback failed for event {} past disappearing deadline; omitted from DLQ",
                    entry.event_id
                );
                let _ = tracker.finish_not_persisted_done(job_id);
                if let Some(sp) = sidecars.burned_spooled.remove(&job_id) {
                    sidecars.release_burned(vec![sp]).await;
                }
                return ack_job_group_msg(job_id, tracker, sidecars, groups_tx).await;
            }
            entry.error = err;
            entry.failed_at_ms = fail_now;
            // Keep `job_id` inside `tracker.in_flight` across async DLQ retry sleeps so
            // bounded shutdown cancellation never loses an unpersisted row.
            let mut fatal_stop = false;
            match append_watch_dlq_with_retry(dlq_path, &entry).await {
                Ok(append_out) => {
                    if append_out.skipped_expired > 0 {
                        crate::cli_eprintln!(
                            "hgy watch: callback failed for event {} past disappearing deadline; omitted from DLQ",
                            entry.event_id
                        );
                    }
                    let dlq_state = tracker.finish_dlq_persisted(job_id, append_out.appended);
                    if let Some(sp) = sidecars.burned_spooled.remove(&job_id)
                        && dlq_state != CompleteJobDlqState::PersistedToDlq
                    {
                        sidecars.release_burned(vec![sp]).await;
                    }
                }
                Err(e) => {
                    crate::cli_eprintln!("hgy watch: failed writing DLQ: {e}");
                    // Preserve unacknowledged state so cursor never skips an unrecorded failure.
                    tracker.record_dlq_write_failure(job_id, entry);
                    fatal_stop = true;
                }
            }
            fatal_stop |= ack_job_group_msg(job_id, tracker, sidecars, groups_tx).await;
            fatal_stop
        }
        WatchJobOutcome::RateLimited => {
            let Some(mut entry) = tracker.clone_in_flight(job_id) else {
                sidecars.rate_limit_fallbacks.remove(&job_id);
                return false;
            };
            entry.error = "max_callbacks_per_min rate limit exceeded".to_string();
            entry.failed_at_ms = now_unix_ms();
            let mut fatal_stop = if crate::hooks_state::is_expired_dlq_entry_at_server_time(
                &entry,
                entry.failed_at_ms,
                None,
            ) {
                complete_rate_limited_expired_fallback(job_id, &entry, tracker, sidecars).await
            } else {
                match append_watch_dlq_with_retry(dlq_path, &entry).await {
                    Ok(append_out) if append_out.skipped_expired > 0 => {
                        complete_rate_limited_expired_fallback(job_id, &entry, tracker, sidecars)
                            .await
                    }
                    Ok(append_out) => {
                        sidecars.rate_limit_fallbacks.remove(&job_id);
                        let dlq_state = tracker.finish_dlq_persisted(job_id, append_out.appended);
                        if let Some(sp) = sidecars.burned_spooled.remove(&job_id)
                            && dlq_state != CompleteJobDlqState::PersistedToDlq
                        {
                            sidecars.release_burned(vec![sp]).await;
                        }
                        false
                    }
                    Err(dlq_err) => {
                        crate::cli_eprintln!("hgy watch: failed writing rate-limit DLQ: {dlq_err}");
                        if let Some(sp) = sidecars.burned_spooled.remove(&job_id) {
                            sidecars.release_burned(vec![sp]).await;
                        }
                        if let Some(fb) = sidecars.rate_limit_fallbacks.remove(&job_id)
                            && sidecars.stdout_broken_reason.is_none()
                            && !fb.is_targeted_group
                            && !fb.is_live_hook_unscreened
                            && !fb.stdout_already_mirrored
                            && let Err(e) = write_watch_stdout(&fb.payload)
                        {
                            sidecars.stdout_broken_reason = Some(e.to_string());
                        }
                        tracker.dlq_write_failed = true;
                        tracker.fail_job_permanent_barrier(job_id);
                        true
                    }
                }
            };
            fatal_stop |= ack_job_group_msg(job_id, tracker, sidecars, groups_tx).await;
            fatal_stop
        }
    }
}

#[allow(
    clippy::too_many_arguments,
    reason = "reaper completes finished callback jobs, awaits durable group cursor acks, and flushes the contiguous cursor"
)]
async fn reap_completed_callbacks(
    join_set: &mut JoinSet<(u64, WatchJobOutcome)>,
    tracker: &mut WatchAckTracker,
    sidecars: &mut WatchInFlightSidecars,
    groups_tx: Option<&tokio::sync::mpsc::Sender<GroupWatchCmd>>,
    dlq_path: &Path,
    cursor_path: &Path,
    server_url: &str,
    agent_id: &str,
    device_id: &str,
    canonical_lanes: &[String],
    exclude_silent: bool,
) -> bool {
    let mut fatal_stop = false;
    while let Some(res) = join_set.try_join_next() {
        if let Ok((job_id, outcome)) = res {
            fatal_stop |=
                complete_and_ack_job(job_id, outcome, tracker, sidecars, groups_tx, dlq_path).await;
            tracker.flush_cursor(
                cursor_path,
                server_url,
                agent_id,
                device_id,
                canonical_lanes,
                exclude_silent,
            );
        }
    }
    fatal_stop
}

#[allow(
    clippy::too_many_arguments,
    reason = "shutdown helper drains in-flight callbacks, quiesces the coalescer before DLQ handoff, awaits durable group acks, dead-letters aborted jobs, and flushes cursor state"
)]
async fn drain_and_flush(
    join_set: &mut JoinSet<(u64, WatchJobOutcome)>,
    hb_set: &mut JoinSet<()>,
    tracker: &mut WatchAckTracker,
    sidecars: &mut WatchInFlightSidecars,
    mut coalescer: Option<WatchCoalescerHandle>,
    mut groups_tx: Option<tokio::sync::mpsc::Sender<GroupWatchCmd>>,
    dlq_path: &Path,
    cursor_path: &Path,
    server_url: &str,
    agent_id: &str,
    device_id: &str,
    canonical_lanes: &[String],
    exclude_silent: bool,
    bound_timeout: bool,
    shutdown_started_at: Option<Instant>,
) {
    if bound_timeout && let Some(ref c) = coalescer {
        // Cancel open, debounced, and permit-waiting coalescer bursts right away so bounded
        // shutdown never waits out e.g. a 60s debounce while still draining started callbacks.
        c.begin_bounded_shutdown().await;
    }
    let drain_fut = async {
        while let Some(res) = join_set.join_next().await {
            if let Ok((job_id, outcome)) = res {
                let _ = complete_and_ack_job(
                    job_id,
                    outcome,
                    tracker,
                    sidecars,
                    groups_tx.as_ref(),
                    dlq_path,
                )
                .await;
                tracker.flush_cursor(
                    cursor_path,
                    server_url,
                    agent_id,
                    device_id,
                    canonical_lanes,
                    exclude_silent,
                );
            }
        }
    };
    if bound_timeout {
        let drain_timeout = shutdown_started_at.map_or(SHUTDOWN_DRAIN_TIMEOUT, |sig_at| {
            SHUTDOWN_DRAIN_TIMEOUT.saturating_sub(sig_at.elapsed())
        });
        if !drain_timeout.is_zero() {
            let _ = tokio::time::timeout(drain_timeout, drain_fut).await;
        } else {
            drop(drain_fut);
        }
    } else {
        drain_fut.await;
    }
    // Abort any still-running coalescer callbacks FIRST so zero callbacks remain active before DLQ
    // ownership transfers AND `GroupsWatchPoller` unblocks before pending `CompleteInboxMsg` acks.
    if let Some(ref c) = coalescer {
        c.cutoff_now().await;
    }
    // Abort non-coalesced callback tasks while keeping coalesced `rx.await` waiters alive so any
    // callback result that finished right at the cutoff is still settled once rather than
    // duplicated into DLQ.
    sidecars.abort_non_coalesced();
    while let Some(res) = join_set.join_next().await {
        if let Ok((job_id, outcome)) = res {
            let _ = complete_and_ack_job(
                job_id,
                outcome,
                tracker,
                sidecars,
                groups_tx.as_ref(),
                dlq_path,
            )
            .await;
        }
    }
    sidecars.rate_limit_fallbacks.clear();
    // Any still-in-flight callback whose task was aborted is durably dead-lettered BEFORE
    // flushing the cursor so no event is ever silently lost across shutdown. Retain burned-watch
    // spool protection for every job durably persisted to DLQ; release it for expired/unpersisted
    // ones.
    let persisted_dlq_jobs = tracker.dead_letter_remaining_in_flight(dlq_path);
    let release_after_shutdown: Vec<(String, String)> = sidecars
        .burned_spooled
        .drain()
        .filter_map(|(job_id, sp)| (!persisted_dlq_jobs.contains(&job_id)).then_some(sp))
        .collect();
    if !release_after_shutdown.is_empty() {
        sidecars.release_burned(release_after_shutdown).await;
    }
    // Durably acknowledge any targeted group inbox copies that were just dead-lettered while
    // `GroupsWatchPoller` is still alive in its shutdown-drain loop, so restarting `hgy watch`
    // does not replay them on top of the DLQ entry (H3).
    let pending_group_msgs: Vec<(u64, (String, String))> = sidecars.group_msgs.drain().collect();
    for (job_id, (group_id, msg_id)) in pending_group_msgs {
        let handled = tracker.is_job_done(job_id);
        let durably_acked =
            await_group_msg_job_done(&group_id, &msg_id, groups_tx.as_ref(), handled).await;
        if handled && !durably_acked {
            tracker.revoke_job_completion(job_id);
        }
    }
    drop(groups_tx.take());
    drop(coalescer.take());
    let _ = tokio::time::timeout(Duration::from_secs(2), async {
        while hb_set.join_next().await.is_some() {}
    })
    .await;
    hb_set.abort_all();
    while hb_set.join_next().await.is_some() {}
    tracker.flush_cursor(
        cursor_path,
        server_url,
        agent_id,
        device_id,
        canonical_lanes,
        exclude_silent,
    );
}
